use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{compute_age_hours, parse_rfc3339_epoch, RegistryError, RegistryMetadata};

pub async fn fetch_go(
    http: &Client,
    goproxy_base: &str,
    gosumdb_base: &str,
    coord: &PackageCoord,
) -> Result<RegistryMetadata, RegistryError> {
    let escaped = escape_go_module(&coord.name);
    let endpoint = if coord.version_spec == "latest" || coord.version_spec == "*" {
        format!("{}/{}/@latest", goproxy_base.trim_end_matches('/'), escaped)
    } else {
        format!(
            "{}/{}/@v/{}.info",
            goproxy_base.trim_end_matches('/'),
            escaped,
            coord.version_spec
        )
    };

    let resp = http
        .get(&endpoint)
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 404 || status == 410 {
        return Ok(RegistryMetadata {
            exists: false,
            ..Default::default()
        });
    }
    if status >= 400 {
        return Err(RegistryError::HttpStatus(
            status,
            format!("Go proxy lookup failed for {}", coord.name),
        ));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| RegistryError::Parse(format!("goproxy invalid json: {e}")))?;

    let ver = body
        .get("Version")
        .and_then(Value::as_str)
        .map(String::from);
    let published = body
        .get("Time")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_epoch);

    let mut meta = RegistryMetadata {
        exists: true,
        latest_version: ver.clone(),
        first_published_epoch: published,
        age_hours: compute_age_hours(published),
        ..Default::default()
    };

    // Verify inclusion in the Go transparency checksum database (`sum.golang.org`).
    if let Some(v) = ver.as_deref() {
        let sum_url = format!(
            "{}/lookup/{}@{}",
            gosumdb_base.trim_end_matches('/'),
            escaped,
            v
        );
        if let Ok(sum_resp) = http.get(&sum_url).send().await {
            if sum_resp.status().is_success() {
                if let Ok(txt) = sum_resp.text().await {
                    if txt.contains("h1:") {
                        meta.provenance_verified = true;
                        meta.provenance_repo = Some(format!("https://{}", coord.name));
                    }
                }
            }
        }
    }

    Ok(meta)
}

/// Applies Go module proxy case-encoding (uppercase `A` -> `!a`).
pub fn escape_go_module(module: &str) -> String {
    let mut out = String::with_capacity(module.len());
    for ch in module.chars() {
        if ch.is_ascii_uppercase() {
            out.push('!');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
