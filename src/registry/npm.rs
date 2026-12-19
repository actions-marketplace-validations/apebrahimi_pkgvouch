use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{
    compute_age_hours, parse_rfc3339_epoch, sanitize_repo_url, RegistryError, RegistryMetadata,
};

pub async fn fetch_npm(
    http: &Client,
    base_url: &str,
    coord: &PackageCoord,
    is_top_package: bool,
) -> Result<RegistryMetadata, RegistryError> {
    let encoded = encode_npm_name(&coord.name);

    // For packages already verified in the Top-6,000 npm corpus (such as `next`,
    // `typescript`, `@types/node`, or `lodash`), query the lightweight single-version
    // endpoint (`/<pkg>/<ver_or_latest>`, ~3 KB instead of a 30+ MB full packument).
    // Falls back seamlessly to the full packument if a registry/mock lacks `/latest`.
    if is_top_package {
        if let Some(meta) = try_fetch_npm_single_version(http, base_url, &encoded, coord).await? {
            return Ok(meta);
        }
    }

    let url = format!("{base_url}/{encoded}");
    let resp = http
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(RegistryMetadata {
            exists: false,
            ..Default::default()
        });
    }
    if status >= 400 {
        return Err(RegistryError::HttpStatus(
            status,
            format!("npm lookup failed for {}", coord.name),
        ));
    }

    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let body: Value = resp
        .json()
        .await
        .map_err(|e| RegistryError::Parse(format!("npm invalid json: {e}")))?;

    let mut meta = RegistryMetadata {
        exists: true,
        etag,
        ..Default::default()
    };

    if let Some(time_obj) = body.get("time").and_then(Value::as_object) {
        let created = time_obj
            .get("created")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_epoch);
        let earliest = time_obj
            .iter()
            .filter(|(k, _)| k.as_str() != "modified")
            .filter_map(|(_, v)| v.as_str().and_then(parse_rfc3339_epoch))
            .min();
        meta.first_published_epoch = created.or(earliest);
        meta.age_hours = compute_age_hours(meta.first_published_epoch);
    }

    let target_ver = resolve_npm_version(&body, &coord.version_spec);
    meta.latest_version = target_ver.clone();

    if let (Some(ver), Some(versions)) = (
        target_ver.as_deref(),
        body.get("versions").and_then(Value::as_object),
    ) {
        if let Some(ver_obj) = versions.get(ver) {
            extract_version_signals(http, base_url, &encoded, ver, ver_obj, &mut meta).await;
        }
    }

    Ok(meta)
}

async fn try_fetch_npm_single_version(
    http: &Client,
    base_url: &str,
    encoded: &str,
    coord: &PackageCoord,
) -> Result<Option<RegistryMetadata>, RegistryError> {
    let tag = clean_version_tag(&coord.version_spec);
    let url = format!("{base_url}/{encoded}/{tag}");
    let resp = http
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 404 {
        // Registry or mock server does not serve `/<pkg>/<tag>`; fall back to packument.
        return Ok(None);
    }
    if status >= 400 {
        return Err(RegistryError::HttpStatus(
            status,
            format!("npm version lookup failed for {}", coord.name),
        ));
    }

    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let ver_obj: Value = resp
        .json()
        .await
        .map_err(|e| RegistryError::Parse(format!("npm version invalid json: {e}")))?;

    let Some(ver) = ver_obj.get("version").and_then(Value::as_str) else {
        return Ok(None);
    };

    let mut meta = RegistryMetadata {
        exists: true,
        latest_version: Some(ver.to_string()),
        etag,
        ..Default::default()
    };

    extract_version_signals(http, base_url, encoded, ver, &ver_obj, &mut meta).await;
    Ok(Some(meta))
}

async fn extract_version_signals(
    http: &Client,
    base_url: &str,
    encoded: &str,
    ver: &str,
    ver_obj: &Value,
    meta: &mut RegistryMetadata,
) {
    if let Some(scripts) = ver_obj.get("scripts").and_then(Value::as_object) {
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(cmd) = scripts.get(hook).and_then(Value::as_str) {
                if !cmd.trim().is_empty() {
                    meta.has_install_script = true;
                    meta.inline_install_scripts
                        .push((hook.to_string(), cmd.to_string()));
                }
            }
        }
    }
    if ver_obj
        .get("hasInstallScript")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        meta.has_install_script = true;
    }
    if let Some(dist) = ver_obj.get("dist") {
        if let Some(tb) = dist.get("tarball").and_then(Value::as_str) {
            meta.artifact_url = Some(tb.to_string());
        }
        // Only query the npm attestation endpoint when `dist.attestations` is declared
        // so non-attested packages avoid a wasted HTTP 404 round-trip.
        if dist.get("attestations").is_some() {
            if let Some(repo) = verify_npm_attestation(http, base_url, encoded, ver).await {
                meta.provenance_verified = true;
                meta.provenance_repo = repo;
            }
        }
    }
}

fn clean_version_tag(spec: &str) -> &str {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "latest" {
        return "latest";
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        trimmed
    } else {
        "latest"
    }
}

fn encode_npm_name(name: &str) -> String {
    if name.starts_with('@') {
        name.replace('/', "%2f")
    } else {
        name.to_string()
    }
}

fn resolve_npm_version(body: &Value, requested: &str) -> Option<String> {
    let cleaned = requested.trim().trim_start_matches(['^', '~', '=']);
    if !cleaned.is_empty() && cleaned != "*" && cleaned != "latest" {
        if let Some(versions) = body.get("versions").and_then(Value::as_object) {
            if versions.contains_key(cleaned) {
                return Some(cleaned.to_string());
            }
        }
    }
    body.get("dist-tags")
        .and_then(|dt| dt.get("latest"))
        .and_then(Value::as_str)
        .map(String::from)
}

/// Fetches and parses npm Sigstore/SLSA DSSE provenance attestations.
async fn verify_npm_attestation(
    http: &Client,
    base_url: &str,
    encoded_pkg: &str,
    version: &str,
) -> Option<Option<String>> {
    let url = format!("{base_url}/-/npm/v1/attestations/{encoded_pkg}@{version}");
    let resp = http.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let attestations = body.get("attestations")?.as_array()?;
    for att in attestations {
        let pred_type = att
            .get("predicateType")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !pred_type.contains("slsa.dev/provenance") {
            continue;
        }
        let payload_b64 = att
            .pointer("/bundle/dsseEnvelope/payload")
            .and_then(Value::as_str)?;
        let decoded = BASE64_STD.decode(payload_b64).ok()?;
        let stmt: Value = serde_json::from_slice(&decoded).ok()?;
        let repo = stmt
            .pointer("/predicate/buildDefinition/externalParameters/workflow/repository")
            .and_then(Value::as_str)
            .or_else(|| {
                stmt.pointer("/predicate/buildDefinition/resolvedDependencies/0/uri")
                    .and_then(Value::as_str)
            })
            .and_then(sanitize_repo_url);
        return Some(repo);
    }
    None
}
