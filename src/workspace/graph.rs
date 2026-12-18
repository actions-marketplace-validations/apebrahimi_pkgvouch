use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::parser::{normalize_pypi_name, Ecosystem};

#[derive(Debug, Clone, Default)]
pub struct WorkspaceGraph {
    pub root: PathBuf,
    pub npm_packages: HashSet<String>,
    pub pypi_packages: HashSet<String>,
    pub cargo_packages: HashSet<String>,
    pub go_modules: HashSet<String>,
}

impl WorkspaceGraph {
    pub fn discover(start_dir: &Path) -> Self {
        let root = find_workspace_root(start_dir);
        let mut graph = WorkspaceGraph {
            root: root.clone(),
            ..Default::default()
        };
        graph.index_npm(&root);
        graph.index_cargo(&root);
        graph.index_python(&root);
        graph.index_go(&root);
        graph
    }

    pub fn is_local_workspace_package(&self, eco: Ecosystem, normalized_name: &str) -> bool {
        match eco {
            Ecosystem::Npm => self
                .npm_packages
                .contains(&normalized_name.to_ascii_lowercase()),
            Ecosystem::Pypi => self
                .pypi_packages
                .contains(&normalize_pypi_name(normalized_name)),
            Ecosystem::Cargo => self
                .cargo_packages
                .contains(&normalized_name.to_ascii_lowercase().replace('_', "-")),
            Ecosystem::Go => self.go_modules.contains(normalized_name),
        }
    }

    fn index_npm(&mut self, root: &Path) {
        let mut globs: Vec<String> = Vec::new();
        if let Ok(raw) = fs::read_to_string(root.join("package.json")) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                    self.npm_packages.insert(name.to_ascii_lowercase());
                }
                if let Some(ws) = val.get("workspaces") {
                    if let Some(arr) = ws.as_array() {
                        for item in arr.iter().filter_map(|v| v.as_str()) {
                            globs.push(item.to_string());
                        }
                    } else if let Some(arr) = ws.get("packages").and_then(|v| v.as_array()) {
                        for item in arr.iter().filter_map(|v| v.as_str()) {
                            globs.push(item.to_string());
                        }
                    }
                }
            }
        }

        if let Ok(raw) = fs::read_to_string(root.join("pnpm-workspace.yaml")) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if let Some(item) = trimmed.strip_prefix("- ") {
                    let clean = item.trim().trim_matches(|c| c == '\'' || c == '"');
                    if !clean.is_empty() && !clean.starts_with('!') {
                        globs.push(clean.to_string());
                    }
                }
            }
        }

        for dir in expand_member_dirs(root, &globs) {
            if let Ok(raw) = fs::read_to_string(dir.join("package.json")) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                        self.npm_packages.insert(name.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    fn index_cargo(&mut self, root: &Path) {
        let Ok(raw) = fs::read_to_string(root.join("Cargo.toml")) else {
            return;
        };
        let Ok(doc) = raw.parse::<toml::Value>() else {
            return;
        };
        if let Some(name) = doc
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
        {
            self.cargo_packages
                .insert(name.to_ascii_lowercase().replace('_', "-"));
        }
        let mut globs = Vec::new();
        if let Some(members) = doc
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(|v| v.as_array())
        {
            for m in members.iter().filter_map(|v| v.as_str()) {
                globs.push(m.to_string());
            }
        }
        for dir in expand_member_dirs(root, &globs) {
            if let Ok(mraw) = fs::read_to_string(dir.join("Cargo.toml")) {
                if let Ok(mdoc) = mraw.parse::<toml::Value>() {
                    if let Some(name) = mdoc
                        .get("package")
                        .and_then(|p| p.get("name"))
                        .and_then(|v| v.as_str())
                    {
                        self.cargo_packages
                            .insert(name.to_ascii_lowercase().replace('_', "-"));
                    }
                }
            }
        }
    }

    fn index_python(&mut self, root: &Path) {
        let Ok(raw) = fs::read_to_string(root.join("pyproject.toml")) else {
            return;
        };
        let Ok(doc) = raw.parse::<toml::Value>() else {
            return;
        };
        if let Some(name) = doc
            .get("project")
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
        {
            self.pypi_packages.insert(normalize_pypi_name(name));
        }
        let mut globs = Vec::new();
        if let Some(members) = doc
            .get("tool")
            .and_then(|t| t.get("uv"))
            .and_then(|u| u.get("workspace"))
            .and_then(|w| w.get("members"))
            .and_then(|v| v.as_array())
        {
            for m in members.iter().filter_map(|v| v.as_str()) {
                globs.push(m.to_string());
            }
        }
        for dir in expand_member_dirs(root, &globs) {
            if let Ok(mraw) = fs::read_to_string(dir.join("pyproject.toml")) {
                if let Ok(mdoc) = mraw.parse::<toml::Value>() {
                    if let Some(name) = mdoc
                        .get("project")
                        .and_then(|p| p.get("name"))
                        .and_then(|v| v.as_str())
                    {
                        self.pypi_packages.insert(normalize_pypi_name(name));
                    }
                }
            }
        }
    }

    fn index_go(&mut self, root: &Path) {
        let mut dirs = vec![root.to_path_buf()];
        if let Ok(raw) = fs::read_to_string(root.join("go.work")) {
            for line in raw.lines() {
                let t = line.trim();
                if t.starts_with("./") || t.starts_with("../") {
                    dirs.push(root.join(t));
                } else if let Some(rest) = t.strip_prefix("use ") {
                    let p = rest.trim().trim_matches('"');
                    if !p.is_empty() && p != "(" {
                        dirs.push(root.join(p));
                    }
                }
            }
        }
        for dir in dirs {
            if let Ok(raw) = fs::read_to_string(dir.join("go.mod")) {
                for line in raw.lines() {
                    if let Some(rest) = line.trim().strip_prefix("module ") {
                        let m = rest.trim().trim_matches('"');
                        if !m.is_empty() {
                            self.go_modules.insert(m.to_string());
                        }
                        break;
                    }
                }
            }
        }
    }
}

fn find_workspace_root(start_dir: &Path) -> PathBuf {
    let abs = fs::canonicalize(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    let mut best = abs.clone();
    let mut curr = Some(abs.as_path());
    while let Some(dir) = curr {
        if dir.join(".git").exists()
            || dir.join("pnpm-workspace.yaml").exists()
            || dir.join("go.work").exists()
        {
            return dir.to_path_buf();
        }
        if dir.join("Cargo.toml").exists()
            || dir.join("package.json").exists()
            || dir.join("pyproject.toml").exists()
        {
            best = dir.to_path_buf();
        }
        curr = dir.parent();
    }
    best
}

fn expand_member_dirs(root: &Path, patterns: &[String]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for pat in patterns {
        let clean = pat.trim().trim_end_matches('/');
        if clean.is_empty() {
            continue;
        }
        if let Some(prefix) = clean.strip_suffix("/*") {
            let parent = root.join(prefix);
            if let Ok(rd) = fs::read_dir(parent) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        dirs.push(p);
                    }
                }
            }
        } else {
            let p = root.join(clean);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }
    dirs
}
