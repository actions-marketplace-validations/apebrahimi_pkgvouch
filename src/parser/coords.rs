use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    Pypi,
    Cargo,
    Go,
}

impl Ecosystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::Pypi => "pypi",
            Ecosystem::Cargo => "cargo",
            Ecosystem::Go => "go",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "npm" | "node" | "js" | "ts" | "pnpm" | "yarn" | "bun" => Some(Ecosystem::Npm),
            "pypi" | "python" | "pip" | "uv" | "poetry" => Some(Ecosystem::Pypi),
            "cargo" | "rust" | "crates" | "crates.io" => Some(Ecosystem::Cargo),
            "go" | "golang" => Some(Ecosystem::Go),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Registry,
    GitUrl,
    DirectUrl,
    LocalPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageCoord {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub normalized_name: String,
    pub version_spec: String,
    pub source_kind: SourceKind,
    pub raw_spec: String,
    pub ephemeral_runner: Option<String>,
}

/// Normalizes a PyPI package name according to PEP 503 (`[-_.]+` -> `-`, lowercase).
pub fn normalize_pypi_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !last_dash && !out.is_empty() {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    out.trim_end_matches('-').to_string()
}

pub fn parse_coord(
    ecosystem: Ecosystem,
    raw: &str,
    ephemeral_runner: Option<String>,
) -> Option<PackageCoord> {
    let spec = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if spec.is_empty() || spec.starts_with('-') {
        return None;
    }

    if spec.starts_with("./")
        || spec.starts_with("../")
        || spec.starts_with('/')
        || spec == "."
        || spec.starts_with("file:")
        || spec.starts_with("workspace:")
    {
        return Some(PackageCoord {
            ecosystem,
            name: spec.to_string(),
            normalized_name: spec.to_string(),
            version_spec: "*".to_string(),
            source_kind: SourceKind::LocalPath,
            raw_spec: spec.to_string(),
            ephemeral_runner,
        });
    }

    let lower = spec.to_ascii_lowercase();
    if lower.starts_with("git+")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.ends_with(".git")
    {
        return Some(PackageCoord {
            ecosystem,
            name: spec.to_string(),
            normalized_name: spec.to_string(),
            version_spec: "unpinned-git".to_string(),
            source_kind: SourceKind::GitUrl,
            raw_spec: spec.to_string(),
            ephemeral_runner,
        });
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(PackageCoord {
            ecosystem,
            name: spec.to_string(),
            normalized_name: spec.to_string(),
            version_spec: "direct-url".to_string(),
            source_kind: SourceKind::DirectUrl,
            raw_spec: spec.to_string(),
            ephemeral_runner,
        });
    }

    match ecosystem {
        Ecosystem::Npm => parse_npm_coord(spec, ephemeral_runner),
        Ecosystem::Pypi => parse_pypi_coord(spec, ephemeral_runner),
        Ecosystem::Cargo => parse_cargo_coord(spec, ephemeral_runner),
        Ecosystem::Go => parse_go_coord(spec, ephemeral_runner),
    }
}

fn parse_npm_coord(spec: &str, ephemeral_runner: Option<String>) -> Option<PackageCoord> {
    let (name, version) = if let Some(rest) = spec.strip_prefix('@') {
        if let Some(at_idx) = rest.find('@') {
            (&spec[..at_idx + 1], &rest[at_idx + 1..])
        } else {
            (spec, "*")
        }
    } else if let Some(at_idx) = spec.find('@') {
        (&spec[..at_idx], &spec[at_idx + 1..])
    } else {
        (spec, "*")
    };

    if name.is_empty() {
        return None;
    }
    Some(PackageCoord {
        ecosystem: Ecosystem::Npm,
        name: name.to_string(),
        normalized_name: name.to_ascii_lowercase(),
        version_spec: if version.is_empty() {
            "*".to_string()
        } else {
            version.to_string()
        },
        source_kind: SourceKind::Registry,
        raw_spec: spec.to_string(),
        ephemeral_runner,
    })
}

fn parse_pypi_coord(spec: &str, ephemeral_runner: Option<String>) -> Option<PackageCoord> {
    // Strip environment markers (`pkg>=1.0; python_version >= "3.10"`).
    let before_marker = spec.split(';').next().unwrap_or(spec).trim();
    // Handle PEP 508 direct URL syntax (`pkg @ https://...`).
    if let Some((pkg_part, url_part)) = before_marker.split_once(" @ ") {
        let name = pkg_part.split('[').next().unwrap_or(pkg_part).trim();
        let norm = normalize_pypi_name(name);
        let lower_u = url_part.trim().to_ascii_lowercase();
        let sk = if lower_u.starts_with("git+") {
            SourceKind::GitUrl
        } else {
            SourceKind::DirectUrl
        };
        return Some(PackageCoord {
            ecosystem: Ecosystem::Pypi,
            name: name.to_string(),
            normalized_name: norm,
            version_spec: url_part.trim().to_string(),
            source_kind: sk,
            raw_spec: spec.to_string(),
            ephemeral_runner,
        });
    }

    let mut split_idx = before_marker.len();
    for (i, ch) in before_marker.char_indices() {
        if matches!(ch, '=' | '<' | '>' | '!' | '~' | '@') {
            split_idx = i;
            break;
        }
    }
    let name_with_extras = before_marker[..split_idx].trim();
    let version = before_marker[split_idx..]
        .trim()
        .trim_start_matches('@')
        .to_string();
    let base_name = name_with_extras
        .split('[')
        .next()
        .unwrap_or(name_with_extras)
        .trim();
    if base_name.is_empty() {
        return None;
    }
    Some(PackageCoord {
        ecosystem: Ecosystem::Pypi,
        name: base_name.to_string(),
        normalized_name: normalize_pypi_name(base_name),
        version_spec: if version.is_empty() {
            "*".to_string()
        } else {
            version
        },
        source_kind: SourceKind::Registry,
        raw_spec: spec.to_string(),
        ephemeral_runner,
    })
}

fn parse_cargo_coord(spec: &str, ephemeral_runner: Option<String>) -> Option<PackageCoord> {
    let (name, version) = match spec.split_once('@') {
        Some((n, v)) => (n, v),
        None => (spec, "*"),
    };
    if name.is_empty() {
        return None;
    }
    Some(PackageCoord {
        ecosystem: Ecosystem::Cargo,
        name: name.to_string(),
        normalized_name: name.to_ascii_lowercase().replace('_', "-"),
        version_spec: if version.is_empty() {
            "*".to_string()
        } else {
            version.to_string()
        },
        source_kind: SourceKind::Registry,
        raw_spec: spec.to_string(),
        ephemeral_runner,
    })
}

fn parse_go_coord(spec: &str, ephemeral_runner: Option<String>) -> Option<PackageCoord> {
    let (name, version) = match spec.split_once('@') {
        Some((n, v)) => (n, v),
        None => (spec, "latest"),
    };
    if name.is_empty() || !name.contains('.') {
        return None;
    }
    Some(PackageCoord {
        ecosystem: Ecosystem::Go,
        name: name.to_string(),
        normalized_name: name.to_string(),
        version_spec: if version.is_empty() {
            "latest".to_string()
        } else {
            version.to_string()
        },
        source_kind: SourceKind::Registry,
        raw_spec: spec.to_string(),
        ephemeral_runner,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_pep503_and_scoped_npm() {
        let py = parse_coord(Ecosystem::Pypi, "HuggingFace_Hub[cli]>=0.24.0", None).unwrap();
        assert_eq!(py.normalized_name, "huggingface-hub");
        assert_eq!(py.version_spec, ">=0.24.0");

        let npm = parse_coord(Ecosystem::Npm, "@types/node@22.10.0", None).unwrap();
        assert_eq!(npm.name, "@types/node");
        assert_eq!(npm.version_spec, "22.10.0");
    }
}
