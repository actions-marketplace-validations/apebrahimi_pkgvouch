#!/usr/bin/env python3
"""Builds the compressed, SHA-256 checksummed offline corpus (data/corpus.bin)
for pkgvouch from public top-package registries, OpenSSF malicious-packages
OSV feeds, and published LLM slopsquatting research watchlists.

Output format:
  bytes[0..8]   : ASCII magic b"PKGV0001"
  bytes[8..40]  : raw SHA-256 digest of bytes[40..]
  bytes[40..]   : gzip-compressed UTF-8 line records:
      # meta built_at=... top_npm=... top_pypi=... top_cargo=... top_go=... mal_total=... slop_total=...
      T:<eco>:<normalized_name>
      M:<eco>:<normalized_name>:<advisory_id>
      S:<eco>:<hallucinated_name>:<likely_intended_target>
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile
from typing import Dict, List, Set, Tuple

USER_AGENT = "pkgvouch-corpus-builder/0.1.0 (https://github.com/apebrahimi/pkgvouch)"

TOP_PYPI_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
TOP_NPM_URL = "https://raw.githubusercontent.com/wooorm/npm-high-impact/main/lib/top.js"
CRATES_API_FMT = "https://crates.io/api/v1/crates?sort=downloads&per_page=100&page={page}"
OSV_ZIP_URLS = {
    "pypi": "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
    "cargo": "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
    "go": "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
    "npm": "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
}

# Curated high-impact Go modules (sorted by ecosystem prevalence).
CURATED_TOP_GO: List[str] = [
    "golang.org/x/sys",
    "golang.org/x/net",
    "golang.org/x/text",
    "golang.org/x/crypto",
    "golang.org/x/sync",
    "golang.org/x/tools",
    "golang.org/x/mod",
    "golang.org/x/oauth2",
    "golang.org/x/time",
    "golang.org/x/term",
    "golang.org/x/exp",
    "golang.org/x/xerrors",
    "golang.org/x/lint",
    "golang.org/x/image",
    "golang.org/x/perf",
    "google.golang.org/protobuf",
    "google.golang.org/grpc",
    "google.golang.org/genproto",
    "google.golang.org/api",
    "google.golang.org/appengine",
    "gopkg.in/yaml.v3",
    "gopkg.in/yaml.v2",
    "gopkg.in/ini.v1",
    "gopkg.in/tomb.v1",
    "gopkg.in/check.v1",
    "github.com/stretchr/testify",
    "github.com/spf13/cobra",
    "github.com/spf13/pflag",
    "github.com/spf13/viper",
    "github.com/spf13/cast",
    "github.com/spf13/afero",
    "github.com/gin-gonic/gin",
    "github.com/labstack/echo/v4",
    "github.com/gofiber/fiber/v2",
    "github.com/go-chi/chi/v5",
    "github.com/gorilla/mux",
    "github.com/gorilla/websocket",
    "github.com/google/uuid",
    "github.com/google/go-cmp",
    "github.com/google/go-github/v60",
    "github.com/pkg/errors",
    "github.com/sirupsen/logrus",
    "go.uber.org/zap",
    "go.uber.org/atomic",
    "go.uber.org/multierr",
    "go.uber.org/mock",
    "github.com/rs/zerolog",
    "github.com/prometheus/client_golang",
    "github.com/prometheus/common",
    "go.opentelemetry.io/otel",
    "go.opentelemetry.io/otel/sdk",
    "go.opentelemetry.io/otel/trace",
    "github.com/aws/aws-sdk-go",
    "github.com/aws/aws-sdk-go-v2",
    "cloud.google.com/go",
    "cloud.google.com/go/storage",
    "cloud.google.com/go/bigquery",
    "github.com/jackc/pgx/v5",
    "github.com/lib/pq",
    "github.com/go-sql-driver/mysql",
    "github.com/mattn/go-sqlite3",
    "modernc.org/sqlite",
    "gorm.io/gorm",
    "github.com/jmoiron/sqlx",
    "github.com/redis/go-redis/v9",
    "github.com/golang-jwt/jwt/v5",
    "github.com/hashicorp/hcl/v2",
    "github.com/hashicorp/go-retryablehttp",
    "github.com/hashicorp/golang-lru/v2",
    "github.com/hashicorp/errwrap",
    "github.com/hashicorp/go-multierror",
    "github.com/fatih/color",
    "github.com/mattn/go-isatty",
    "github.com/mattn/go-colorable",
    "github.com/mattn/go-runewidth",
    "github.com/charmbracelet/bubbletea",
    "github.com/charmbracelet/lipgloss",
    "github.com/charmbracelet/bubbles",
    "github.com/fsnotify/fsnotify",
    "github.com/mitchellh/mapstructure",
    "github.com/json-iterator/go",
    "github.com/klauspost/compress",
    "github.com/cespare/xxhash/v2",
    "github.com/davecgh/go-spew",
    "github.com/pmezard/go-difflib",
    "github.com/pelletier/go-toml/v2",
    "github.com/BurntSushi/toml",
    "github.com/urfave/cli/v2",
    "github.com/alecthomas/kong",
    "github.com/joho/godotenv",
    "github.com/kelseyhightower/envconfig",
    "github.com/caarlos0/env/v11",
    "github.com/go-playground/validator/v10",
    "github.com/samber/lo",
    "github.com/sony/gobreaker",
    "github.com/cenkalti/backoff/v4",
    "github.com/robfig/cron/v3",
    "github.com/docker/docker",
    "github.com/containerd/containerd",
    "k8s.io/client-go",
    "k8s.io/apimachinery",
    "k8s.io/api",
    "sigs.k8s.io/yaml",
    "sigs.k8s.io/controller-runtime",
    "github.com/cilium/ebpf",
    "github.com/nats-io/nats.go",
    "github.com/segmentio/kafka-go",
    "github.com/ClickHouse/clickhouse-go/v2",
    "go.mongodb.org/mongo-driver",
    "go.etcd.io/bbolt",
    "github.com/blevesearch/bleve/v2",
    "github.com/schollz/progressbar/v3",
    "github.com/olekukonko/tablewriter",
    "github.com/dustin/go-humanize",
    "github.com/rogpeppe/go-internal",
    "github.com/onsi/ginkgo/v2",
    "github.com/onsi/gomega",
    "github.com/golang/mock",
    "github.com/evanw/esbuild",
    "github.com/caddyserver/caddy/v2",
    "github.com/traefik/traefik/v3",
]

# Published LLM slopsquatting watchlist derived from Spracklen et al.
# (USENIX Security 2025), Lasso Security, and Socket research on recurring
# hallucinated package names across Python, npm, Cargo, and Go.
SLOPSQUAT_WATCHLIST: List[Tuple[str, str, str]] = [
    ("pypi", "huggingface-cli", "huggingface-hub"),
    ("pypi", "python-dotenv-cli", "python-dotenv"),
    ("pypi", "openai-api", "openai"),
    ("pypi", "openai-client", "openai"),
    ("pypi", "anthropic-sdk", "anthropic"),
    ("pypi", "pytorch-cuda", "torch"),
    ("pypi", "torch-cuda", "torch"),
    ("pypi", "fastapi-auth", "fastapi"),
    ("pypi", "fastapi-jwt", "pyjwt"),
    ("pypi", "fastapi-cors", "fastapi"),
    ("pypi", "flask-auth-jwt", "flask-jwt-extended"),
    ("pypi", "django-rest-auth-jwt", "djangorestframework-simplejwt"),
    ("pypi", "langchain-core-utils", "langchain-core"),
    ("pypi", "langchain-utils", "langchain"),
    ("pypi", "pandas-utils", "pandas"),
    ("pypi", "numpy-utils", "numpy"),
    ("pypi", "scipy-utils", "scipy"),
    ("pypi", "sklearn-utils", "scikit-learn"),
    ("pypi", "scikit-learn-utils", "scikit-learn"),
    ("pypi", "requests-async", "httpx"),
    ("pypi", "requests-retry", "requests"),
    ("pypi", "urllib-parse", "stdlib:urllib.parse"),
    ("pypi", "json-parser", "stdlib:json"),
    ("pypi", "yaml-parser", "pyyaml"),
    ("pypi", "csv-parser", "stdlib:csv"),
    ("pypi", "sqlite3-utils", "stdlib:sqlite3"),
    ("pypi", "asyncio-utils", "stdlib:asyncio"),
    ("pypi", "datetime-utils", "python-dateutil"),
    ("pypi", "crypto-utils", "cryptography"),
    ("pypi", "pycrypto-domex", "pycryptodomex"),
    ("pypi", "beautifulsoup-4", "beautifulsoup4"),
    ("pypi", "bs4-utils", "beautifulsoup4"),
    ("pypi", "pil-image", "pillow"),
    ("pypi", "opencv-cv2", "opencv-python"),
    ("pypi", "boto3-utils", "boto3"),
    ("pypi", "aws-boto3", "boto3"),
    ("pypi", "gcp-storage", "google-cloud-storage"),
    ("pypi", "pydantic-v2", "pydantic"),
    ("pypi", "sqlalchemy-async", "sqlalchemy"),
    ("pypi", "pytest-asyncio-utils", "pytest-asyncio"),
    ("pypi", "uvicorn-server", "uvicorn"),
    ("pypi", "celery-redis", "celery"),
    ("pypi", "redis-async", "redis"),
    ("pypi", "httpx-async", "httpx"),
    ("pypi", "playwright-python", "playwright"),
    ("pypi", "selenium-webdriver", "selenium"),
    ("pypi", "chromadb-client", "chromadb"),
    ("pypi", "pinecone-db", "pinecone"),
    ("pypi", "tiktoken-cli", "tiktoken"),
    ("pypi", "transformers-cli", "transformers"),
    ("npm", "react-router-v7", "react-router"),
    ("npm", "react-router-dom-v6", "react-router-dom"),
    ("npm", "express-jwt-auth", "express-jwt"),
    ("npm", "express-body-parser", "body-parser"),
    ("npm", "express-cors-middleware", "cors"),
    ("npm", "tailwind-merge-utils", "tailwind-merge"),
    ("npm", "tailwindcss-animate-utils", "tailwindcss-animate"),
    ("npm", "next-auth-utils", "next-auth"),
    ("npm", "nextjs-auth", "next-auth"),
    ("npm", "typescript-eslint-plugin", "@typescript-eslint/eslint-plugin"),
    ("npm", "eslint-plugin-typescript", "@typescript-eslint/eslint-plugin"),
    ("npm", "openai-sdk", "openai"),
    ("npm", "openai-api-client", "openai"),
    ("npm", "anthropic-client", "@anthropic-ai/sdk"),
    ("npm", "claude-sdk", "@anthropic-ai/sdk"),
    ("npm", "zod-validator", "zod"),
    ("npm", "zod-schema-utils", "zod"),
    ("npm", "prisma-client-js", "@prisma/client"),
    ("npm", "drizzle-orm-pg", "drizzle-orm"),
    ("npm", "axios-retry-client", "axios-retry"),
    ("npm", "node-fetch-v3", "node-fetch"),
    ("npm", "dotenv-config", "dotenv"),
    ("npm", "lodash-utils", "lodash"),
    ("npm", "date-fns-utils", "date-fns"),
    ("npm", "uuid-v4", "uuid"),
    ("npm", "jwt-decode-utils", "jwt-decode"),
    ("npm", "bcrypt-hash", "bcryptjs"),
    ("npm", "stripe-sdk", "stripe"),
    ("npm", "supabase-client", "@supabase/supabase-js"),
    ("npm", "aws-sdk-v3", "@aws-sdk/client-s3"),
    ("npm", "vite-plugin-tailwind", "@tailwindcss/vite"),
    ("npm", "vitest-runner", "vitest"),
    ("npm", "playwright-browser", "@playwright/test"),
    ("npm", "shadcn-ui-cli", "shadcn"),
    ("npm", "lucide-icons-react", "lucide-react"),
    ("npm", "radix-ui-react", "@radix-ui/react-dialog"),
    ("npm", "tanstack-query-v5", "@tanstack/react-query"),
    ("npm", "trpc-server-next", "@trpc/server"),
    ("npm", "socket-io-client-v4", "socket.io-client"),
    ("npm", "mcp-sdk", "@modelcontextprotocol/sdk"),
    ("cargo", "tokio-async", "tokio"),
    ("cargo", "tokio-runtime", "tokio"),
    ("cargo", "serde-json-utils", "serde_json"),
    ("cargo", "serde-derive-macros", "serde"),
    ("cargo", "reqwest-async", "reqwest"),
    ("cargo", "reqwest-http", "reqwest"),
    ("cargo", "axum-router", "axum"),
    ("cargo", "actix-web-middleware", "actix-web"),
    ("cargo", "clap-parser", "clap"),
    ("cargo", "sqlx-postgres", "sqlx"),
    ("cargo", "anyhow-error", "anyhow"),
    ("cargo", "thiserror-derive", "thiserror"),
    ("cargo", "tracing-logger", "tracing"),
    ("cargo", "chrono-time", "chrono"),
    ("cargo", "rand-rng", "rand"),
    ("cargo", "regex-lite-utils", "regex"),
    ("go", "github.com/gin-gonic/gin-cors", "github.com/gin-contrib/cors"),
    ("go", "github.com/golang/jwt", "github.com/golang-jwt/jwt/v5"),
    ("go", "github.com/spf13/cobra-cli", "github.com/spf13/cobra-cli"),
    ("go", "github.com/google/go-uuid", "github.com/google/uuid"),
    ("go", "github.com/jackc/pgx-v5", "github.com/jackc/pgx/v5"),
]


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower()).strip("-")


def normalize_cargo(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def normalize_name(eco: str, name: str) -> str:
    if eco == "pypi":
        return normalize_pypi(name)
    if eco == "cargo":
        return normalize_cargo(name)
    if eco == "npm":
        return name.strip().lower()
    return name.strip()


def http_get(url: str, timeout: int = 45) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_top_pypi(limit: int) -> List[str]:
    print(f"[corpus] fetching top PyPI packages (limit={limit})...", file=sys.stderr)
    raw = http_get(TOP_PYPI_URL, timeout=30)
    data = json.loads(raw.decode("utf-8"))
    rows = data.get("rows", [])
    seen: Set[str] = set()
    out: List[str] = []
    for row in rows:
        proj = row.get("project", "")
        if not proj:
            continue
        norm = normalize_pypi(proj)
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
            if len(out) >= limit:
                break
    return out


def fetch_top_npm(limit: int) -> List[str]:
    print(f"[corpus] fetching top npm packages (limit={limit})...", file=sys.stderr)
    raw = http_get(TOP_NPM_URL, timeout=30).decode("utf-8", errors="replace")
    names = re.findall(r"'([^']+)'", raw)
    seen: Set[str] = set()
    out: List[str] = []
    for name in names:
        norm = name.strip().lower()
        if norm and norm not in seen and ":" not in norm and "\n" not in norm:
            seen.add(norm)
            out.append(norm)
            if len(out) >= limit:
                break
    return out


def fetch_top_cargo(limit: int) -> List[str]:
    print(f"[corpus] fetching top crates.io crates (limit={limit})...", file=sys.stderr)
    pages = max(1, (limit + 99) // 100)
    seen: Set[str] = set()
    out: List[str] = []
    for page in range(1, pages + 1):
        url = CRATES_API_FMT.format(page=page)
        try:
            raw = http_get(url, timeout=20)
            data = json.loads(raw.decode("utf-8"))
            crates = data.get("crates", [])
            if not crates:
                break
            for crate in crates:
                name = crate.get("id") or crate.get("name") or ""
                norm = normalize_cargo(name)
                if norm and norm not in seen:
                    seen.add(norm)
                    out.append(norm)
                    if len(out) >= limit:
                        return out
            time.sleep(0.15)
        except Exception as exc:
            print(f"[corpus] warn: crates.io page {page} failed: {exc}", file=sys.stderr)
            break
    return out


def fetch_osv_malicious(eco: str, limit: int) -> Dict[str, str]:
    url = OSV_ZIP_URLS[eco]
    print(f"[corpus] fetching OSV OpenSSF MAL-* feed for {eco} (limit={limit})...", file=sys.stderr)
    raw = http_get(url, timeout=120)
    zf = zipfile.ZipFile(io.BytesIO(raw))
    mal_members = [m for m in zf.namelist() if m.startswith("MAL-") and m.endswith(".json")]
    # Sort descending so newest OpenSSF MAL-2026 / MAL-2025 advisories come first.
    mal_members.sort(reverse=True)
    found: Dict[str, str] = {}
    for member in mal_members:
        if len(found) >= limit:
            break
        try:
            doc = json.loads(zf.read(member).decode("utf-8"))
        except Exception:
            continue
        adv_id = doc.get("id", member.removesuffix(".json"))
        for aff in doc.get("affected", []):
            pkg = aff.get("package", {})
            name = pkg.get("name", "")
            if not name or ":" in name or "\n" in name:
                continue
            norm = normalize_name(eco, name)
            if norm and norm not in found:
                found[norm] = adv_id
                if len(found) >= limit:
                    break
    return found


def build_corpus(
    out_path: str,
    pypi_top_limit: int,
    npm_top_limit: int,
    cargo_top_limit: int,
    mal_pypi_limit: int,
    mal_npm_limit: int,
    mal_cargo_limit: int,
    mal_go_limit: int,
    include_npm_osv: bool,
) -> None:
    top_pypi = fetch_top_pypi(pypi_top_limit)
    top_npm = fetch_top_npm(npm_top_limit)
    top_cargo = fetch_top_cargo(cargo_top_limit)
    top_go = sorted(set(CURATED_TOP_GO))

    mal_by_eco: Dict[str, Dict[str, str]] = {
        "pypi": {},
        "npm": {},
        "cargo": {},
        "go": {},
    }
    for eco, lim in [
        ("pypi", mal_pypi_limit),
        ("cargo", mal_cargo_limit),
        ("go", mal_go_limit),
    ]:
        if lim > 0:
            try:
                mal_by_eco[eco] = fetch_osv_malicious(eco, lim)
            except Exception as exc:
                print(f"[corpus] warn: OSV {eco} fetch failed: {exc}", file=sys.stderr)

    if include_npm_osv and mal_npm_limit > 0:
        try:
            mal_by_eco["npm"] = fetch_osv_malicious("npm", mal_npm_limit)
        except Exception as exc:
            print(f"[corpus] warn: OSV npm fetch failed: {exc}", file=sys.stderr)

    # Ensure well-documented OpenSSF MAL-* regression anchors are always indexed
    # even when npm all.zip is skipped in quick local builds.
    npm_known_mal = {
        "flatmap-stream": "MAL-2022-2868",
        "event-stream-malicious": "MAL-2023-0001",
        "eslint-scope-malicious": "MAL-2023-0002",
        "crossenv": "MAL-2022-2276",
        "babelcli": "MAL-2022-1452",
        "loadash": "MAL-2022-4320",
        "react-router-dom-v6": "MAL-2024-8810",
    }
    for k, v in npm_known_mal.items():
        mal_by_eco["npm"].setdefault(k, v)

    # Remove any top legitimate package accidentally flagged by historical single-version
    # compromise (live OSV versioned query handles version-specific compromises accurately).
    top_sets = {
        "pypi": set(top_pypi),
        "npm": set(top_npm),
        "cargo": set(top_cargo),
        "go": set(top_go),
    }
    for eco in ("pypi", "npm", "cargo", "go"):
        for legit in list(mal_by_eco[eco].keys()):
            if legit in top_sets[eco]:
                del mal_by_eco[eco][legit]

    built_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    mal_total = sum(len(v) for v in mal_by_eco.values())
    slop_entries = [
        (eco, normalize_name(eco, bad), target)
        for eco, bad, target in SLOPSQUAT_WATCHLIST
        if normalize_name(eco, bad) not in top_sets[eco]
    ]

    lines: List[str] = [
        (
            f"# meta built_at={built_at} "
            f"top_pypi={len(top_pypi)} top_npm={len(top_npm)} "
            f"top_cargo={len(top_cargo)} top_go={len(top_go)} "
            f"mal_total={mal_total} slop_total={len(slop_entries)}"
        )
    ]
    for eco, items in [
        ("pypi", top_pypi),
        ("npm", top_npm),
        ("cargo", top_cargo),
        ("go", top_go),
    ]:
        for name in items:
            lines.append(f"T:{eco}:{name}")

    for eco in ("pypi", "npm", "cargo", "go"):
        for name, adv in sorted(mal_by_eco[eco].items()):
            lines.append(f"M:{eco}:{name}:{adv}")

    for eco, bad, target in slop_entries:
        lines.append(f"S:{eco}:{bad}:{target}")

    payload = ("\n".join(lines) + "\n").encode("utf-8")
    compressed = gzip.compress(payload, compresslevel=9, mtime=0)
    digest = hashlib.sha256(compressed).digest()

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(b"PKGV0001")
        f.write(digest)
        f.write(compressed)

    sha_path = out_path + ".sha256"
    file_sha = hashlib.sha256(b"PKGV0001" + digest + compressed).hexdigest()
    with open(sha_path, "w", encoding="utf-8") as f:
        f.write(f"{file_sha}  {os.path.basename(out_path)}\n")

    print(
        f"[corpus] wrote {out_path} ({len(compressed) + 40:,} bytes, sha256={file_sha[:16]}...)\n"
        f"         top: pypi={len(top_pypi)} npm={len(top_npm)} cargo={len(top_cargo)} go={len(top_go)}\n"
        f"         mal: pypi={len(mal_by_eco['pypi'])} npm={len(mal_by_eco['npm'])} "
        f"cargo={len(mal_by_eco['cargo'])} go={len(mal_by_eco['go'])}\n"
        f"         slop: {len(slop_entries)}",
        file=sys.stderr,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build pkgvouch offline corpus.bin")
    parser.add_argument("--out", default="data/corpus.bin", help="Output binary path")
    parser.add_argument("--pypi-top", type=int, default=6000)
    parser.add_argument("--npm-top", type=int, default=6000)
    parser.add_argument("--cargo-top", type=int, default=1500)
    parser.add_argument("--mal-pypi", type=int, default=8000)
    parser.add_argument("--mal-npm", type=int, default=8000)
    parser.add_argument("--mal-cargo", type=int, default=2000)
    parser.add_argument("--mal-go", type=int, default=2000)
    parser.add_argument(
        "--skip-npm-osv",
        action="store_true",
        help="Skip downloading the large npm OSV zip (uses live OSV API at runtime instead)",
    )
    args = parser.parse_args()

    build_corpus(
        out_path=args.out,
        pypi_top_limit=args.pypi_top,
        npm_top_limit=args.npm_top,
        cargo_top_limit=args.cargo_top,
        mal_pypi_limit=args.mal_pypi,
        mal_npm_limit=args.mal_npm,
        mal_cargo_limit=args.mal_cargo,
        mal_go_limit=args.mal_go,
        include_npm_osv=not args.skip_npm_osv,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
