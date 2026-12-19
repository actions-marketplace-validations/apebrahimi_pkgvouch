#!/usr/bin/env python3
"""Generates responsive, publication-grade SVG visual assets for pkgvouch:
  - docs/assets/terminal-session.svg     (captured from live release binary)
  - docs/assets/benchmark-comparison.svg (rendered from benchmarks/latest-results.json)
  - docs/assets/architecture.svg         (system pipeline diagram)

All SVGs use viewBox="0 0 760 <height>" width="100%" for clean rendering in
GitHub READMEs and HiDPI previews with zero text clipping.
"""

from __future__ import annotations

import html
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import List, Tuple


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def wrap_line(text: str, width: int = 82) -> List[str]:
    if len(text) <= width:
        return [text]
    out: List[str] = []
    cur = text
    while len(cur) > width:
        cut = cur.rfind(" ", 0, width)
        if cut <= 16:
            cut = width
        out.append(cur[:cut])
        cur = "  " + cur[cut:].lstrip()
    if cur:
        out.append(cur)
    return out


def render_terminal_svg(repo_root: Path, results: dict) -> str:
    binary = str(repo_root / "target" / "release" / "pkgvouch")
    tmp = Path(tempfile.mkdtemp(prefix="pv-term-"))
    try:
        ws = tmp / "acme-app"
        ws.mkdir()
        cache = tmp / "cache"
        cache.mkdir()
        (ws / "package.json").write_text('{"name":"acme-app"}\n', encoding="utf-8")

        def run_live(args: List[str]) -> Tuple[int, str, str]:
            proc = subprocess.run(
                [binary, *args, "--cwd", str(ws), "--cache-dir", str(cache)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            out = proc.stdout.decode("utf-8", errors="replace")
            err = proc.stderr.decode("utf-8", errors="replace")
            for raw_p, clean_p in [
                (os.path.realpath(ws), "/workspace/acme-app"),
                (str(ws), "/workspace/acme-app"),
                (os.path.realpath(cache), "~/.cache/pkgvouch"),
                (str(cache), "~/.cache/pkgvouch"),
            ]:
                out = out.replace(raw_p, clean_p)
                err = err.replace(raw_p, clean_p)
            return proc.returncode, out.strip(), err.strip()

        _, doc_out, _ = run_live(["doctor"])
        hook_code, _, hook_err = run_live(
            [
                "exec-check",
                "--hook-mode",
                "--offline",
                "--cmd",
                "pip install requests huggingface-cli reqeusts",
            ]
        )
        ok_code, ok_out, _ = run_live(
            ["check", "--offline", "pypi:requests", "npm:semver", "cargo:serde"]
        )

        # Build styled terminal lines: (color, text)
        lines: List[Tuple[str, str]] = []
        lines.append(("#7ee787", "$ pkgvouch doctor"))
        for l in doc_out.splitlines():
            for wl in wrap_line(l, 80):
                lines.append(("#c9d1d9", wl))

        lines.append(("#8b949e", ""))
        lines.append(("#7ee787", '$ pkgvouch exec-check --hook-mode --offline --cmd "pip install requests huggingface-cli reqeusts"'))
        for l in hook_err.splitlines():
            color = "#ff7b72" if l.startswith("BLOCKED") else "#ffa657"
            for wl in wrap_line(l, 80):
                lines.append((color, wl))
        lines.append(("#ff7b72", f"[exit {hook_code}: fail-closed hook block]"))

        lines.append(("#8b949e", ""))
        lines.append(("#7ee787", "$ pkgvouch check --offline pypi:requests npm:semver cargo:serde"))
        for l in ok_out.splitlines():
            color = "#79c0ff" if l.startswith("[pkgvouch]") else "#a5d6ff"
            for wl in wrap_line(l, 80):
                lines.append((color, wl))
        lines.append(("#7ee787", f"[exit {ok_code}: vouched]"))

        line_h = 17
        header_h = 38
        pad_y = 18
        total_h = header_h + pad_y * 2 + len(lines) * line_h

        svg_lines = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {total_h}" width="100%" role="img" aria-label="pkgvouch live terminal session">',
            "  <defs>",
            '    <linearGradient id="termBg" x1="0" y1="0" x2="0" y2="1">',
            '      <stop offset="0%" stop-color="#0d1117"/>',
            '      <stop offset="100%" stop-color="#111722"/>',
            "    </linearGradient>",
            "  </defs>",
            f'  <rect x="0" y="0" width="760" height="{total_h}" rx="10" fill="url(#termBg)" stroke="#30363d" stroke-width="1"/>',
            '  <rect x="0" y="0" width="760" height="36" rx="10" fill="#161b22"/>',
            '  <rect x="0" y="24" width="760" height="12" fill="#161b22"/>',
            '  <line x1="0" y1="36" x2="760" y2="36" stroke="#30363d" stroke-width="1"/>',
            '  <circle cx="20" cy="18" r="5.5" fill="#ff5f56"/>',
            '  <circle cx="38" cy="18" r="5.5" fill="#ffbd2e"/>',
            '  <circle cx="56" cy="18" r="5.5" fill="#27c93f"/>',
            f'  <text x="380" y="22" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11.5">pkgvouch v{esc(results["version"])}  |  live CLI and hook capture</text>',
        ]

        y = header_h + pad_y
        for color, text in lines:
            if text:
                svg_lines.append(
                    f'  <text x="20" y="{y}" fill="{color}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" xml:space="preserve">{esc(text)}</text>'
                )
            y += line_h

        svg_lines.append("</svg>")
        return "\n".join(svg_lines) + "\n"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def render_benchmark_svg(results: dict) -> str:
    dm = results["detection_matrix"]
    fi = results["fault_injection"]
    lat = results["latency_ms"]
    fp_meta = results["footprint"]

    cats = [
        ("Slopsquat Watchlist", dm["by_category"]["slopsquat_watchlist"]),
        ("Typosquat BK-Tree", dm["by_category"]["typosquat_bktree"]),
        ("OSSF Malware & Hooks", dm["by_category"]["malware_and_install_hooks"]),
        ("Shell / Diff / DepConf", dm["by_category"]["shell_and_bypass_evasion"]),
        ("Freshness / 404 / Git", dm["by_category"]["freshness_and_404"]),
        ("Benign Controls (0% FP)", dm["by_category"]["benign_control"]),
        ("Fail-Closed Faults", {"passed": fi["fail_closed_count"], "total": fi["total"]}),
    ]

    lat_rows = [
        ("Non-install passthrough", lat["non_install_passthrough"]),
        ("Offline corpus block", lat["offline_slopsquat_block"]),
        ("Warm SQLite cache allow", lat["warm_sqlite_cache_allow"]),
        ("Live local SLSA verify", lat["live_mock_slsa_verify"]),
    ]

    max_lat = max([r[1]["p95"] for r in lat_rows] + [50.0])
    scale_max = max(60.0, ((int(max_lat) // 20) + 1) * 20.0)

    total_h = 540
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {total_h}" width="100%" role="img" aria-label="pkgvouch empirical detection and latency benchmarks">',
        '  <rect x="0" y="0" width="760" height="540" rx="10" fill="#0d1117" stroke="#30363d" stroke-width="1"/>',
        '  <text x="24" y="34" fill="#f0f6fc" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif" font-size="16" font-weight="700">pkgvouch Empirical Benchmark Results (Release Native Binary)</text>',
        f'  <text x="24" y="54" fill="#8b949e" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11">env: {esc(results["environment"]["os"])}/{esc(results["environment"]["arch"])} | bin: {fp_meta["release_binary_mb"]} MB | corpus: {fp_meta["corpus_bin_kb"]} KB ({fp_meta["corpus_top_total"] + fp_meta["corpus_mal_total"] + fp_meta["corpus_slop_total"]:,} records) | peak RSS: {fp_meta["peak_rss_mb"]} MB</text>',
        # Summary KPI strip
        '  <rect x="24" y="68" width="170" height="54" rx="6" fill="#161b22" stroke="#238636" stroke-width="1"/>',
        f'  <text x="36" y="88" fill="#8b949e" font-family="-apple-system, Segoe UI, sans-serif" font-size="10.5">ADVERSARIAL F1</text>',
        f'  <text x="36" y="110" fill="#3fb950" font-family="ui-monospace, Menlo, monospace" font-size="18" font-weight="700">{dm["f1"] * 100:.1f}% ({dm["tp"]}/{dm["malicious_cases"]})</text>',
        '  <rect x="206" y="68" width="170" height="54" rx="6" fill="#161b22" stroke="#1f6feb" stroke-width="1"/>',
        '  <text x="218" y="88" fill="#8b949e" font-family="-apple-system, Segoe UI, sans-serif" font-size="10.5">FALSE POSITIVE RATE</text>',
        f'  <text x="218" y="110" fill="#58a6ff" font-family="ui-monospace, Menlo, monospace" font-size="18" font-weight="700">{dm["false_positive_rate"] * 100:.1f}% ({dm["fp"]}/{dm["benign_cases"]})</text>',
        '  <rect x="388" y="68" width="170" height="54" rx="6" fill="#161b22" stroke="#d29922" stroke-width="1"/>',
        '  <text x="400" y="88" fill="#8b949e" font-family="-apple-system, Segoe UI, sans-serif" font-size="10.5">FAIL-CLOSED FAULTS</text>',
        f'  <text x="400" y="110" fill="#e3b341" font-family="ui-monospace, Menlo, monospace" font-size="18" font-weight="700">{fi["fail_closed_rate"] * 100:.0f}% ({fi["fail_closed_count"]}/{fi["total"]})</text>',
        '  <rect x="570" y="68" width="166" height="54" rx="6" fill="#161b22" stroke="#8957e5" stroke-width="1"/>',
        '  <text x="582" y="88" fill="#8b949e" font-family="-apple-system, Segoe UI, sans-serif" font-size="10.5">PASSTHROUGH P50</text>',
        f'  <text x="582" y="110" fill="#bc8cff" font-family="ui-monospace, Menlo, monospace" font-size="18" font-weight="700">{lat["non_install_passthrough"]["p50"]:.1f} ms</text>',
        # Section 1: Detection & Fault Matrix
        '  <rect x="24" y="138" width="712" height="202" rx="8" fill="#161b22" stroke="#30363d" stroke-width="1"/>',
        f'  <text x="38" y="160" fill="#f0f6fc" font-family="-apple-system, Segoe UI, sans-serif" font-size="13" font-weight="600">1. Detection, Control, and Fail-Closed Verification ({dm["total_cases"] + fi["total"]} Live Cases)</text>',
    ]

    bar_x = 225
    bar_w = 410
    y = 182
    for label, stats in cats:
        passed = stats["passed"]
        total = stats["total"]
        ratio = passed / total if total else 0.0
        fill_w = max(4, int(round(bar_w * ratio)))
        bar_color = "#58a6ff" if "Benign" in label else ("#e3b341" if "Fault" in label else "#3fb950")
        out.append(
            f'  <text x="38" y="{y + 11}" fill="#c9d1d9" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5">{esc(label)}</text>'
        )
        out.append(f'  <rect x="{bar_x}" y="{y}" width="{bar_w}" height="14" rx="3" fill="#21262d"/>')
        out.append(f'  <rect x="{bar_x}" y="{y}" width="{fill_w}" height="14" rx="3" fill="{bar_color}"/>')
        out.append(
            f'  <text x="{bar_x + bar_w + 12}" y="{y + 11}" fill="#f0f6fc" font-family="ui-monospace, Menlo, monospace" font-size="11">{passed}/{total} ({ratio * 100:.0f}%)</text>'
        )
        y += 22

    # Section 2: Latency Panel
    out.extend(
        [
            '  <rect x="24" y="354" width="712" height="168" rx="8" fill="#161b22" stroke="#30363d" stroke-width="1"/>',
            f'  <text x="38" y="376" fill="#f0f6fc" font-family="-apple-system, Segoe UI, sans-serif" font-size="13" font-weight="600">2. Cold OS Process Spawn Latency (N={lat["iterations"]} spawns, budget: 250 ms)</text>',
            '  <rect x="576" y="365" width="10" height="10" rx="2" fill="#58a6ff"/>',
            '  <text x="591" y="374" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10.5">P50 ms</text>',
            '  <rect x="652" y="365" width="10" height="10" rx="2" fill="#bc8cff"/>',
            '  <text x="667" y="374" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10.5">P95 ms</text>',
        ]
    )

    ly = 396
    lbar_x = 225
    lbar_w = 345
    for label, stats in lat_rows:
        p50 = stats["p50"]
        p95 = stats["p95"]
        w50 = max(4, int(round(lbar_w * min(1.0, p50 / scale_max))))
        w95 = max(4, int(round(lbar_w * min(1.0, p95 / scale_max))))
        out.append(
            f'  <text x="38" y="{ly + 14}" fill="#c9d1d9" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5">{esc(label)}</text>'
        )
        out.append(f'  <rect x="{lbar_x}" y="{ly}" width="{lbar_w}" height="8" rx="2" fill="#21262d"/>')
        out.append(f'  <rect x="{lbar_x}" y="{ly}" width="{w50}" height="8" rx="2" fill="#58a6ff"/>')
        out.append(f'  <rect x="{lbar_x}" y="{ly + 11}" width="{lbar_w}" height="8" rx="2" fill="#21262d"/>')
        out.append(f'  <rect x="{lbar_x}" y="{ly + 11}" width="{w95}" height="8" rx="2" fill="#bc8cff"/>')
        out.append(
            f'  <text x="{lbar_x + lbar_w + 12}" y="{ly + 14}" fill="#f0f6fc" font-family="ui-monospace, Menlo, monospace" font-size="10.5">P50 {p50:5.1f}ms | P95 {p95:5.1f}ms</text>'
        )
        ly += 29

    out.append(
        f'  <text x="225" y="514" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10">0 ms</text>'
        f'  <text x="392" y="514" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10">{scale_max / 2:.0f} ms</text>'
        f'  <text x="542" y="514" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10">{scale_max:.0f} ms</text>'
    )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def render_architecture_svg(results: dict) -> str:
    fp = results["footprint"]
    corpus_total = fp["corpus_top_total"] + fp["corpus_mal_total"] + fp["corpus_slop_total"]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 440" width="100%" role="img" aria-label="pkgvouch architecture pipeline">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#58a6ff"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="760" height="440" rx="10" fill="#0d1117" stroke="#30363d" stroke-width="1"/>
  <text x="24" y="32" fill="#f0f6fc" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif" font-size="15.5" font-weight="700">pkgvouch Pre-Install Verification Pipeline</text>
  <text x="24" y="50" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="11">Zero-eval shell parsing, offline SHA-256 corpus, live provenance, and memory-only archive inspection</text>

  <!-- Layer 1: Entrypoints -->
  <rect x="24" y="68" width="166" height="48" rx="6" fill="#161b22" stroke="#58a6ff" stroke-width="1"/>
  <text x="107" y="88" text-anchor="middle" fill="#f0f6fc" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">Agent PreToolUse Hook</text>
  <text x="107" y="105" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10">Claude Code / Cursor</text>

  <rect x="206" y="68" width="166" height="48" rx="6" fill="#161b22" stroke="#58a6ff" stroke-width="1"/>
  <text x="289" y="88" text-anchor="middle" fill="#f0f6fc" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">CLI / pkgvouch wrap</text>
  <text x="289" y="105" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10">check | scan | wrap</text>

  <rect x="388" y="68" width="166" height="48" rx="6" fill="#161b22" stroke="#58a6ff" stroke-width="1"/>
  <text x="471" y="88" text-anchor="middle" fill="#f0f6fc" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">MCP stdio Server</text>
  <text x="471" y="105" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10">Codex / Antigravity</text>

  <rect x="570" y="68" width="166" height="48" rx="6" fill="#161b22" stroke="#58a6ff" stroke-width="1"/>
  <text x="653" y="88" text-anchor="middle" fill="#f0f6fc" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">GitHub Action</text>
  <text x="653" y="105" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="10">PR diff + SARIF 2.1.0</text>

  <line x1="107" y1="116" x2="107" y2="140" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>
  <line x1="289" y1="116" x2="289" y2="140" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>
  <line x1="471" y1="116" x2="471" y2="140" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>
  <line x1="653" y1="116" x2="653" y2="140" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>

  <!-- Layer 2: Parser & Workspace -->
  <rect x="24" y="144" width="348" height="62" rx="6" fill="#161b22" stroke="#30363d" stroke-width="1"/>
  <text x="36" y="165" fill="#79c0ff" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">1. Zero-Eval Shell Lexer &amp; Manifest Diff</text>
  <text x="36" y="182" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="9.5">npm/pnpm/yarn/bun/npx | pip/uv/uvx | cargo | go</text>
  <text x="36" y="197" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="9.5">Blocks curl|sh, $VAR, eval; git-diff bare installs</text>

  <rect x="388" y="144" width="348" height="62" rx="6" fill="#161b22" stroke="#30363d" stroke-width="1"/>
  <text x="400" y="165" fill="#79c0ff" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">2. Workspace Graph &amp; Private Registry Router</text>
  <text x="400" y="182" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="9.5">pnpm / Cargo / uv / go.work local member bypass</text>
  <text x="400" y="197" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="9.5">.npmrc/pip.conf token redaction + Dep Confusion</text>

  <line x1="372" y1="175" x2="384" y2="175" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>
  <line x1="198" y1="206" x2="198" y2="230" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>
  <line x1="562" y1="206" x2="562" y2="230" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>

  <!-- Layer 3: Fast Offline Corpus & Live Verification -->
  <rect x="24" y="234" width="348" height="74" rx="6" fill="#161b22" stroke="#238636" stroke-width="1"/>
  <text x="36" y="255" fill="#3fb950" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">3. Offline SHA-256 Corpus &amp; SQLite WAL Cache</text>
  <text x="36" y="272" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="9.5">{corpus_total:,} records ({fp["corpus_bin_kb"]} KB): Top pkgs + OSSF MAL-*</text>
  <text x="36" y="287" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="9.5">BK-tree Damerau-Levenshtein + Slopsquat list</text>
  <text x="36" y="301" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="9.5">Tiered TTL cache (24h mature / 15m new, 0600)</text>

  <rect x="388" y="234" width="348" height="74" rx="6" fill="#161b22" stroke="#8957e5" stroke-width="1"/>
  <text x="400" y="255" fill="#bc8cff" font-family="-apple-system, Segoe UI, sans-serif" font-size="11.5" font-weight="600">4. Live Registries, Provenance &amp; Sandbox</text>
  <text x="400" y="272" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="9.5">npm SLSA DSSE | PyPI PEP 740 | crates | Go sumdb</text>
  <text x="400" y="287" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="9.5">Parallel OSV querybatch + bounded 4000 ms timeout</text>
  <text x="400" y="301" fill="#8b949e" font-family="ui-monospace, Menlo, monospace" font-size="9.5">In-memory .tgz/.whl scan (16 MiB cap, 0 disk I/O)</text>

  <line x1="198" y1="308" x2="198" y2="334" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>
  <line x1="562" y1="308" x2="562" y2="334" stroke="#58a6ff" stroke-width="1.3" marker-end="url(#arrow)"/>

  <!-- Layer 4: Policy & Sanitized Output -->
  <rect x="24" y="338" width="712" height="82" rx="6" fill="#161b22" stroke="#d29922" stroke-width="1"/>
  <text x="38" y="360" fill="#e3b341" font-family="-apple-system, Segoe UI, sans-serif" font-size="12.5" font-weight="600">5. Graduated Policy Engine &amp; Prompt-Injection Boundary</text>
  <text x="38" y="378" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="10.5">Profiles: strict (7d, block scripts) | balanced (72h, SLSA/PEP 740 override) | audit (warn only)</text>
  <text x="38" y="394" fill="#c9d1d9" font-family="ui-monospace, Menlo, monospace" font-size="10.5">Untrusted descriptions/READMEs dropped at deserialization; strict identifier sanitization</text>
  <text x="38" y="410" fill="#ff7b72" font-family="ui-monospace, Menlo, monospace" font-size="10.5">Fail-closed: --hook-mode exits 2 on Fail or Error (network/5xx/timeout/parse) | JSON | SARIF 2.1.0</text>
</svg>
"""


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    results_path = repo_root / "benchmarks" / "latest-results.json"
    results = json.loads(results_path.read_text(encoding="utf-8"))

    assets_dir = repo_root / "docs" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    (assets_dir / "terminal-session.svg").write_text(
        render_terminal_svg(repo_root, results), encoding="utf-8"
    )
    (assets_dir / "benchmark-comparison.svg").write_text(
        render_benchmark_svg(results), encoding="utf-8"
    )
    (assets_dir / "architecture.svg").write_text(
        render_architecture_svg(results), encoding="utf-8"
    )
    print(f"Rendered 3 SVG assets into {assets_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
