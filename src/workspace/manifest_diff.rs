use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::parser::{parse_coord, Ecosystem, PackageCoord};

/// Extracts newly added or modified dependency coordinates from working-tree
/// manifests compared against Git `HEAD` (or full manifest if not yet tracked),
/// defeating the manifest-edit + bare-install (`npm install` / `uv sync`) bypass.
pub fn extract_diffed_manifest_packages(
    workspace_root: &Path,
    ecosystems: &[Ecosystem],
) -> Vec<(String, PackageCoord)> {
    let want_all = ecosystems.is_empty();
    let has = |e: Ecosystem| want_all || ecosystems.contains(&e);
    let mut added = Vec::new();

    if has(Ecosystem::Npm) {
        let rel = "package.json";
        if let Ok(cur_raw) = fs::read_to_string(workspace_root.join(rel)) {
            let cur = parse_package_json_deps(&cur_raw);
            let base = git_show_head(workspace_root, rel)
                .map(|r| parse_package_json_deps(&r))
                .unwrap_or_default();
            diff_coords(rel, cur, base, &mut added);
        }
    }

    if has(Ecosystem::Pypi) {
        for rel in ["pyproject.toml", "requirements.txt", "requirements-dev.txt"] {
            let full = workspace_root.join(rel);
            if let Ok(cur_raw) = fs::read_to_string(&full) {
                let cur = if rel.ends_with(".toml") {
                    parse_pyproject_deps(&cur_raw)
                } else {
                    parse_requirements_str(&cur_raw)
                };
                let base = git_show_head(workspace_root, rel)
                    .map(|r| {
                        if rel.ends_with(".toml") {
                            parse_pyproject_deps(&r)
                        } else {
                            parse_requirements_str(&r)
                        }
                    })
                    .unwrap_or_default();
                diff_coords(rel, cur, base, &mut added);
            }
        }
    }

    if has(Ecosystem::Cargo) {
        let rel = "Cargo.toml";
        if let Ok(cur_raw) = fs::read_to_string(workspace_root.join(rel)) {
            let cur = parse_cargo_toml_deps(&cur_raw);
            let base = git_show_head(workspace_root, rel)
                .map(|r| parse_cargo_toml_deps(&r))
                .unwrap_or_default();
            diff_coords(rel, cur, base, &mut added);
        }
    }

    if has(Ecosystem::Go) {
        let rel = "go.mod";
        if let Ok(cur_raw) = fs::read_to_string(workspace_root.join(rel)) {
            let cur = parse_go_mod_deps(&cur_raw);
            let base = git_show_head(workspace_root, rel)
                .map(|r| parse_go_mod_deps(&r))
                .unwrap_or_default();
            diff_coords(rel, cur, base, &mut added);
        }
    }

    added
}

pub fn parse_requirements_file(path: &Path) -> Vec<PackageCoord> {
    match fs::read_to_string(path) {
        Ok(raw) => parse_requirements_str(&raw),
        Err(_) => Vec::new(),
    }
}

fn diff_coords(
    rel_file: &str,
    current: Vec<PackageCoord>,
    baseline: Vec<PackageCoord>,
    out: &mut Vec<(String, PackageCoord)>,
) {
    let base_keys: HashSet<(String, String)> = baseline
        .into_iter()
        .map(|c| (c.normalized_name, c.version_spec))
        .collect();
    for coord in current {
        let key = (coord.normalized_name.clone(), coord.version_spec.clone());
        if !base_keys.contains(&key) {
            out.push((rel_file.to_string(), coord));
        }
    }
}

fn git_show_head(root: &Path, rel: &str) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("show")
        .arg(format!("HEAD:{}", rel))
        .output()
        .ok()?;
    if output.status.success() {
        String::from_utf8(output.stdout).ok()
    } else {
        None
    }
}

pub fn parse_package_json_deps(raw: &str) -> Vec<PackageCoord> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(map) = val.get(section).and_then(|v| v.as_object()) {
            for (name, ver_v) in map {
                let ver = ver_v.as_str().unwrap_or("*");
                if ver.starts_with("workspace:") || ver.starts_with("file:") {
                    continue;
                }
                let combined = format!("{}@{}", name, ver);
                if let Some(c) = parse_coord(Ecosystem::Npm, &combined, None) {
                    out.push(c);
                }
            }
        }
    }
    out
}

pub fn parse_requirements_str(raw: &str) -> Vec<PackageCoord> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let cleaned = line.split('#').next().unwrap_or("").trim();
        if cleaned.is_empty() || cleaned.starts_with('-') {
            continue;
        }
        if let Some(c) = parse_coord(Ecosystem::Pypi, cleaned, None) {
            out.push(c);
        }
    }
    out
}

pub fn parse_pyproject_deps(raw: &str) -> Vec<PackageCoord> {
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut specs: Vec<String> = Vec::new();
    if let Some(arr) = doc
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|v| v.as_array())
    {
        for s in arr.iter().filter_map(|v| v.as_str()) {
            specs.push(s.to_string());
        }
    }
    if let Some(opt) = doc
        .get("project")
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(|v| v.as_table())
    {
        for (_, arr_v) in opt {
            if let Some(arr) = arr_v.as_array() {
                for s in arr.iter().filter_map(|v| v.as_str()) {
                    specs.push(s.to_string());
                }
            }
        }
    }
    if let Some(groups) = doc.get("dependency-groups").and_then(|v| v.as_table()) {
        for (_, arr_v) in groups {
            if let Some(arr) = arr_v.as_array() {
                for s in arr.iter().filter_map(|v| v.as_str()) {
                    specs.push(s.to_string());
                }
            }
        }
    }
    specs
        .into_iter()
        .filter_map(|s| parse_coord(Ecosystem::Pypi, &s, None))
        .collect()
}

pub fn parse_cargo_toml_deps(raw: &str) -> Vec<PackageCoord> {
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = doc.get(section).and_then(|v| v.as_table()) {
            for (name, val) in tbl {
                let ver = match val {
                    toml::Value::String(s) => s.clone(),
                    toml::Value::Table(t) => {
                        if t.get("path").is_some()
                            || t.get("workspace").and_then(|v| v.as_bool()) == Some(true)
                        {
                            continue;
                        }
                        t.get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("*")
                            .to_string()
                    }
                    _ => "*".to_string(),
                };
                if let Some(c) = parse_coord(Ecosystem::Cargo, &format!("{}@{}", name, ver), None) {
                    out.push(c);
                }
            }
        }
    }
    out
}

pub fn parse_go_mod_deps(raw: &str) -> Vec<PackageCoord> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in raw.lines() {
        let t = line.split("//").next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("require (") || t == "require(" {
            in_block = true;
            continue;
        }
        if in_block && t == ")" {
            in_block = false;
            continue;
        }
        let dep_line = if let Some(rest) = t.strip_prefix("require ") {
            rest.trim()
        } else if in_block {
            t
        } else {
            continue;
        };
        let mut parts = dep_line.split_whitespace();
        if let (Some(mod_path), Some(ver)) = (parts.next(), parts.next()) {
            if let Some(c) = parse_coord(Ecosystem::Go, &format!("{}@{}", mod_path, ver), None) {
                out.push(c);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_newly_added_dependency_in_package_json_diff() {
        let dir = std::env::temp_dir().join(format!("pv-mdiff-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@localhost")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@localhost")
                .status()
                .unwrap();
            assert!(st.success());
        };

        run_git(&["init", "-b", "main"]);
        fs::write(
            dir.join("package.json"),
            r#"{"dependencies":{"express":"^4.19.0"}}"#,
        )
        .unwrap();
        run_git(&["add", "package.json"]);
        run_git(&["commit", "-m", "init"]);

        // Simulate agent editing package.json to inject a slopsquatted package before `npm install`.
        fs::write(
            dir.join("package.json"),
            r#"{"dependencies":{"express":"^4.19.0","react-router-v7-helper":"^1.0.0"}}"#,
        )
        .unwrap();

        let diffed = extract_diffed_manifest_packages(&dir, &[Ecosystem::Npm]);
        assert_eq!(diffed.len(), 1);
        assert_eq!(diffed[0].1.normalized_name, "react-router-v7-helper");

        let _ = fs::remove_dir_all(&dir);
    }
}
