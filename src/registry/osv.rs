use reqwest::Client;
use serde::Serialize;
use serde_json::Value;

use crate::parser::{Ecosystem, PackageCoord};
use crate::registry::RegistryError;

#[derive(Serialize)]
struct OsvBatchRequest {
    queries: Vec<OsvQuery>,
}

#[derive(Serialize)]
struct OsvQuery {
    package: OsvPackage,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

#[derive(Serialize)]
struct OsvPackage {
    name: String,
    ecosystem: &'static str,
}

fn osv_ecosystem(eco: Ecosystem) -> &'static str {
    match eco {
        Ecosystem::Npm => "npm",
        Ecosystem::Pypi => "PyPI",
        Ecosystem::Cargo => "crates.io",
        Ecosystem::Go => "Go",
    }
}

pub async fn query_batch(
    http: &Client,
    osv_base: &str,
    coords: &[PackageCoord],
) -> Result<Vec<Vec<String>>, RegistryError> {
    if coords.is_empty() {
        return Ok(Vec::new());
    }

    let queries = coords
        .iter()
        .map(|c| {
            let exact_ver = clean_exact_version(&c.version_spec);
            OsvQuery {
                package: OsvPackage {
                    name: c.name.clone(),
                    ecosystem: osv_ecosystem(c.ecosystem),
                },
                version: exact_ver,
            }
        })
        .collect();

    let url = format!("{}/v1/querybatch", osv_base.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .json(&OsvBatchRequest { queries })
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(RegistryError::HttpStatus(
            resp.status().as_u16(),
            "OSV querybatch failed".to_string(),
        ));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| RegistryError::Parse(format!("OSV invalid json: {e}")))?;

    let mut out = vec![Vec::new(); coords.len()];
    if let Some(results) = body.get("results").and_then(Value::as_array) {
        for (idx, item) in results.iter().enumerate() {
            if idx >= out.len() {
                break;
            }
            if let Some(vulns) = item.get("vulns").and_then(Value::as_array) {
                for v in vulns {
                    if let Some(id) = v.get("id").and_then(Value::as_str) {
                        out[idx].push(id.to_string());
                    }
                }
            }
        }
    }
    Ok(out)
}

fn clean_exact_version(spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "latest" {
        return None;
    }
    if let Some(v) = trimmed.strip_prefix("==") {
        return Some(v.trim().to_string());
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return Some(trimmed.to_string());
    }
    None
}
