use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{
    compute_age_hours, parse_rfc3339_epoch, sanitize_repo_url, RegistryError, RegistryMetadata,
};

pub async fn fetch_pypi(
    http: &Client,
    base_url: &str,
    coord: &PackageCoord,
) -> Result<RegistryMetadata, RegistryError> {
    let url = format!("{base_url}/pypi/{}/json", coord.normalized_name);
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
            format!("PyPI lookup failed for {}", coord.normalized_name),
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
        .map_err(|e| RegistryError::Parse(format!("pypi invalid json: {e}")))?;

    let mut meta = RegistryMetadata {
        exists: true,
        etag,
        ..Default::default()
    };

    // Intentionally read ONLY version, release upload timestamps, and artifact URLs;
    // ignore `info.summary` and `info.description` to prevent prompt injection.
    let latest_ver = body
        .pointer("/info/version")
        .and_then(Value::as_str)
        .map(String::from);
    meta.latest_version = latest_ver.clone();

    let mut earliest_epoch: Option<u64> = None;
    if let Some(releases) = body.get("releases").and_then(Value::as_object) {
        for files in releases.values() {
            if let Some(arr) = files.as_array() {
                for f in arr {
                    let ts = f
                        .get("upload_time_iso_8601")
                        .and_then(Value::as_str)
                        .or_else(|| f.get("upload_time").and_then(Value::as_str));
                    if let Some(ep) = ts.and_then(parse_rfc3339_epoch) {
                        earliest_epoch = Some(match earliest_epoch {
                            Some(cur) => cur.min(ep),
                            None => ep,
                        });
                    }
                }
            }
        }
    }
    meta.first_published_epoch = earliest_epoch;
    meta.age_hours = compute_age_hours(earliest_epoch);

    let mut has_wheel = false;
    let mut sdist_url: Option<String> = None;
    let mut pure_wheel: Option<String> = None;
    let mut any_wheel: Option<String> = None;
    let mut sdist_name: Option<String> = None;

    if let Some(urls) = body.get("urls").and_then(Value::as_array) {
        for item in urls {
            let ptype = item
                .get("packagetype")
                .and_then(Value::as_str)
                .unwrap_or("");
            let fname = item.get("filename").and_then(Value::as_str);
            if ptype == "bdist_wheel" {
                has_wheel = true;
                if let Some(f) = fname {
                    if pure_wheel.is_none() && f.ends_with("py3-none-any.whl") {
                        pure_wheel = Some(f.to_string());
                    }
                    if any_wheel.is_none() {
                        any_wheel = Some(f.to_string());
                    }
                }
            } else if ptype == "sdist" {
                if let Some(u) = item.get("url").and_then(Value::as_str) {
                    sdist_url = Some(u.to_string());
                }
                if let Some(f) = fname {
                    sdist_name = Some(f.to_string());
                }
            }
        }
    }

    meta.sdist_only = !has_wheel && sdist_url.is_some();
    if meta.sdist_only {
        meta.has_install_script = true;
    }
    meta.artifact_url = sdist_url;

    // Verify PEP 740 cryptographic digital attestations via the official endpoint:
    // `GET /integrity/<project>/<version>/<filename>/provenance`.
    let mut candidates: Vec<String> = Vec::new();
    for cand in [pure_wheel, any_wheel, sdist_name].into_iter().flatten() {
        if !candidates.contains(&cand) {
            candidates.push(cand);
        }
    }
    if let Some(ver) = latest_ver.as_deref() {
        for fname in candidates.into_iter().take(2) {
            if let Some(repo) =
                verify_pep740(http, base_url, &coord.normalized_name, ver, &fname).await
            {
                meta.provenance_verified = true;
                meta.provenance_repo = repo;
                break;
            }
        }
    }

    Ok(meta)
}

async fn verify_pep740(
    http: &Client,
    base_url: &str,
    norm_name: &str,
    version: &str,
    filename: &str,
) -> Option<Option<String>> {
    let url = format!("{base_url}/integrity/{norm_name}/{version}/{filename}/provenance");
    let resp = http
        .get(&url)
        .header("Accept", "application/vnd.pypi.integrity.v1+json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let bundles = body.get("attestation_bundles")?.as_array()?;
    for b in bundles {
        let publisher = b.get("publisher")?;
        let kind = publisher.get("kind").and_then(Value::as_str).unwrap_or("");
        let has_atts = b
            .get("attestations")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        if !has_atts || kind.is_empty() {
            continue;
        }
        let repo = publisher
            .get("repository")
            .and_then(Value::as_str)
            .map(|r| {
                if r.starts_with("http://") || r.starts_with("https://") {
                    r.to_string()
                } else if kind.eq_ignore_ascii_case("GitHub") {
                    format!("https://github.com/{r}")
                } else if kind.eq_ignore_ascii_case("GitLab") {
                    format!("https://gitlab.com/{r}")
                } else {
                    format!("https://{r}")
                }
            })
            .and_then(|u| sanitize_repo_url(&u));
        return Some(repo);
    }
    None
}
