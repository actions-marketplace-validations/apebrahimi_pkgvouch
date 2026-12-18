use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::corpus::{Corpus, MetadataCache};
use crate::output::Status;
use crate::parser::{parse_coord, Ecosystem};
use crate::policy::{EvalOptions, PolicyEngine, PolicyMode};
use crate::scanner::{scan_directory, scan_single_file};
use crate::version::VERSION;

/// Runs a newline-delimited JSON-RPC 2.0 MCP server over stdio.
/// All protocol frames go to stdout; diagnostics must never touch stdout.
pub async fn run_stdio_server(base_opts: EvalOptions) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                let _ = write_frame(&mut out, &resp);
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // Notifications omit `id` and expect no response frame.
        if id.is_none() {
            continue;
        }
        let id = id.unwrap_or(Value::Null);

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "pkgvouch",
                        "version": VERSION
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => handle_tool_call(id, &params, &base_opts).await,
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resources": resource_definitions() }
            }),
            "resources/read" => handle_resource_read(id, &params, &base_opts),
            "prompts/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "prompts": prompt_definitions() }
            }),
            "prompts/get" => handle_prompt_get(id, &params),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        if write_frame(&mut out, &resp).is_err() {
            break;
        }
    }
    0
}

fn write_frame<W: Write>(w: &mut W, val: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *w, val)?;
    w.write_all(b"\n")?;
    w.flush()
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "vouch_packages",
            "description": "Verify one or more package coordinates against upstream registries, SLSA/PEP 740 provenance, OpenSSF malicious-packages corpus, and slopsquatting/typosquatting detectors before installing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ecosystem": {
                        "type": "string",
                        "enum": ["npm", "pypi", "cargo", "go"],
                        "description": "Package ecosystem."
                    },
                    "packages": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "List of package specs, e.g. ['requests>=2.32', 'huggingface-cli']."
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["strict", "balanced", "audit"],
                        "description": "Optional policy profile override."
                    },
                    "offline": {
                        "type": "boolean",
                        "description": "When true, verify using only embedded corpus and local SQLite cache."
                    }
                },
                "required": ["ecosystem", "packages"]
            }
        },
        {
            "name": "inspect_install_command",
            "description": "Parse a shell command without executing it, extract explicit and ephemeral (npx/uvx/bunx) package installs or git-diffed manifest additions, and verify all targets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command string to inspect."
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["strict", "balanced", "audit"]
                    },
                    "offline": { "type": "boolean" }
                },
                "required": ["command"]
            }
        },
        {
            "name": "audit_lockfile",
            "description": "Audit a workspace directory, single lockfile/manifest, or git-diffed manifest additions for hallucinated, typosquatted, or malicious dependencies.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory or manifest/lockfile path. Defaults to workspace root."
                    },
                    "manifests_diff": {
                        "type": "boolean",
                        "description": "If true, inspect only dependencies newly added relative to git HEAD."
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["strict", "balanced", "audit"]
                    },
                    "offline": { "type": "boolean" }
                }
            }
        }
    ])
}

fn resource_definitions() -> Value {
    json!([
        {
            "uri": "pkgvouch://policy/effective",
            "name": "Effective pkgvouch Policy",
            "description": "Resolved .pkgvouch.toml policy, discovered workspace members, and redacted registry routes.",
            "mimeType": "application/json"
        },
        {
            "uri": "pkgvouch://cache/status",
            "name": "Offline Corpus and Cache Status",
            "description": "SHA-256 digest, record counts of top packages and OpenSSF MAL-* corpus, and SQLite cache metadata.",
            "mimeType": "application/json"
        }
    ])
}

fn prompt_definitions() -> Value {
    json!([
        {
            "name": "remediate_blocked_package",
            "description": "Generate safe remediation steps when pkgvouch blocks an install target.",
            "arguments": [
                { "name": "ecosystem", "required": true },
                { "name": "package_name", "required": true },
                { "name": "finding_id", "required": true }
            ]
        }
    ])
}

async fn handle_tool_call(id: Value, params: &Value, base_opts: &EvalOptions) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    let mut opts = base_opts.clone();
    if let Some(pol) = args.get("policy").and_then(Value::as_str) {
        opts.policy_override = PolicyMode::parse(pol);
    }
    if let Some(off) = args.get("offline").and_then(Value::as_bool) {
        opts.offline = off;
    }

    let engine = match PolicyEngine::build(opts) {
        Ok(e) => e,
        Err(err) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": format!("pkgvouch init error: {err}") }],
                    "isError": true
                }
            });
        }
    };

    let env = match name {
        "vouch_packages" => {
            let eco_str = args.get("ecosystem").and_then(Value::as_str).unwrap_or("");
            let Some(eco) = Ecosystem::parse(eco_str) else {
                return mcp_error(id, -32602, format!("Unsupported ecosystem: {eco_str}"));
            };
            let pkgs = args
                .get("packages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let coords: Vec<_> = pkgs
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|s| parse_coord(eco, s, None))
                .collect();
            engine.evaluate_coords(&coords).await
        }
        "inspect_install_command" => {
            let cmd = args.get("command").and_then(Value::as_str).unwrap_or("");
            engine.evaluate_shell_command(cmd).await
        }
        "audit_lockfile" => {
            let manifests_diff = args
                .get("manifests_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let target = args
                .get("path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| engine.workspace.root.clone());
            let coords = if target.is_file() {
                scan_single_file(&target)
            } else {
                scan_directory(&target, manifests_diff)
            };
            engine.evaluate_coords(&coords).await
        }
        _ => {
            return mcp_error(id, -32601, format!("Unknown tool: {name}"));
        }
    };

    let is_err = matches!(env.status, Status::Fail | Status::Error);
    let text = env
        .to_json_pretty()
        .unwrap_or_else(|_| "{\"status\":\"error\"}".to_string());
    let structured = serde_json::to_value(&env).unwrap_or(Value::Null);

    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": is_err
        }
    })
}

fn handle_resource_read(id: Value, params: &Value, base_opts: &EvalOptions) -> Value {
    let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
    match uri {
        "pkgvouch://policy/effective" => {
            let Ok(engine) = PolicyEngine::build(base_opts.clone()) else {
                return mcp_error(id, -32603, "failed to load policy".to_string());
            };
            let payload = json!({
                "policy": engine.config,
                "workspace_root": engine.workspace.root.display().to_string(),
                "workspace_counts": {
                    "npm": engine.workspace.npm_packages.len(),
                    "pypi": engine.workspace.pypi_packages.len(),
                    "cargo": engine.workspace.cargo_packages.len(),
                    "go": engine.workspace.go_modules.len()
                }
            });
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                    }]
                }
            })
        }
        "pkgvouch://cache/status" => {
            let cache_dir = base_opts
                .cache_dir
                .clone()
                .unwrap_or_else(MetadataCache::default_cache_dir);
            let corpus_override = cache_dir.join("corpus.bin");
            let corpus = Corpus::load_default(Some(&corpus_override));
            let cache_stats = MetadataCache::open_in_dir(&cache_dir)
                .ok()
                .map(|c| c.stats());
            let payload = match corpus {
                Ok(c) => {
                    let st = c.stats();
                    json!({
                        "corpus": {
                            "built_at": st.built_at,
                            "source": st.source,
                            "sha256_prefix": st.sha256_prefix,
                            "top_pypi": st.top_pypi,
                            "top_npm": st.top_npm,
                            "top_cargo": st.top_cargo,
                            "top_go": st.top_go,
                            "mal_total": st.mal_total,
                            "slop_total": st.slop_total
                        },
                        "cache": cache_stats
                    })
                }
                Err(e) => json!({ "error": e.to_string() }),
            };
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                    }]
                }
            })
        }
        _ => mcp_error(id, -32602, format!("Unknown resource URI: {uri}")),
    }
}

fn handle_prompt_get(id: Value, params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    if name != "remediate_blocked_package" {
        return mcp_error(id, -32602, format!("Unknown prompt: {name}"));
    }
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    let eco = args
        .get("ecosystem")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let pkg = args
        .get("package_name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let finding = args
        .get("finding_id")
        .and_then(Value::as_str)
        .unwrap_or("BLOCKED");

    let text = format!(
        "pkgvouch blocked installing `{pkg}` ({eco}) with finding `{finding}`.\n\
         1. Do not retry installation or bypass pkgvouch.\n\
         2. Verify the canonical package name in official project documentation or standard library.\n\
         3. Re-check the corrected package with `vouch_packages` before editing manifests.\n\
         4. If this is an audited internal package, add a time-bounded `[[allow]]` entry in `.pkgvouch.toml`."
    );
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "description": "Safe remediation checklist for a blocked package.",
            "messages": [{
                "role": "user",
                "content": { "type": "text", "text": text }
            }]
        }
    })
}

fn mcp_error(id: Value, code: i32, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}
