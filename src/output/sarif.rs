use serde_json::{json, Value};

use crate::output::envelope::{Envelope, Severity};
use crate::version::VERSION;

/// Converts an Envelope into a SARIF 2.1.0 report accepted by GitHub Code Scanning.
pub fn to_sarif_json(env: &Envelope) -> Result<String, serde_json::Error> {
    let mut rules: Vec<Value> = Vec::new();
    let mut seen_rule_ids = std::collections::HashSet::new();
    let mut results: Vec<Value> = Vec::new();

    for f in &env.findings {
        if seen_rule_ids.insert(f.id.clone()) {
            rules.push(json!({
                "id": f.id,
                "shortDescription": { "text": f.title },
                "help": {
                    "text": f.remediation.as_deref().unwrap_or("Verify package provenance and coordinates before installation.")
                },
                "defaultConfiguration": {
                    "level": sarif_level(f.severity)
                }
            }));
        }

        let uri = f
            .location
            .as_deref()
            .unwrap_or("package-manifest")
            .split(':')
            .next()
            .unwrap_or("package-manifest");

        results.push(json!({
            "ruleId": f.id,
            "level": sarif_level(f.severity),
            "message": {
                "text": match &f.remediation {
                    Some(rem) => format!("{} Remediation: {}", f.title, rem),
                    None => f.title.clone(),
                }
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri }
                }
            }]
        }));
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pkgvouch",
                    "version": VERSION,
                    "informationUri": "https://github.com/apebrahimi/pkgvouch",
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif)
}

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::envelope::{Finding, Status};

    #[test]
    fn emits_valid_sarif_2_1_0() {
        let mut env = Envelope::new(Status::Fail, "Blocked 1 package");
        env.findings.push(Finding {
            id: "PV-SLOP-001".to_string(),
            severity: Severity::Critical,
            title: "Suspected slopsquatted PyPI package".to_string(),
            location: Some("requirements.txt:12".to_string()),
            remediation: Some("Verify intended package name.".to_string()),
        });
        let raw = to_sarif_json(&env).expect("sarif serialize");
        let parsed: Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["results"][0]["ruleId"], "PV-SLOP-001");
        assert_eq!(parsed["runs"][0]["results"][0]["level"], "error");
    }
}
