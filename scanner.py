#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════╗
║        SensitiveDataScanner v1.0 — Blue/Red Team Tool         ║
║   Detect hardcoded secrets, API keys & credentials in code    ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝

Detection layers:
  1. Regex patterns   — 30+ known secret formats (AWS, GitHub, Stripe...)
  2. Shannon entropy  — high-randomness strings near credential keywords
  3. Git history      — scans every commit diff, not just current files

Output:
  Terminal rich table + optional JSON / CSV / HTML report
  All reports saved to SensitiveDataScanner/reports/

Author  : Gonzabot
License : MIT
"""

import os
import re
import sys
import json
import csv
import math
import time
import hashlib
import argparse
import datetime
import platform
import subprocess
from pathlib import Path
from collections import defaultdict

# ── Dependency check ─────────────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.columns import Columns
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
    from rich import box
except ImportError:
    print("[!] Missing dependencies. Run: pip install rich")
    sys.exit(1)

console = Console()

VERSION     = "1.0"
REPORTS_DIR = Path(__file__).parent / "reports"

# ─────────────────────────────────────────────────────────────
# DETECTION RULES — Regex patterns
# ─────────────────────────────────────────────────────────────

PATTERNS = [
    # AWS
    ("AWS Access Key ID",      "CRITICAL", re.compile(r"(?<![A-Za-z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")),
    ("AWS Secret Access Key",  "CRITICAL", re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+]{40})['\"]")),
    ("AWS MFA Serial",         "HIGH",     re.compile(r"arn:aws:iam::\d{12}:mfa/")),

    # GitHub / GitLab
    ("GitHub Personal Token",  "CRITICAL", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("GitHub OAuth Token",     "CRITICAL", re.compile(r"gho_[A-Za-z0-9]{36}")),
    ("GitHub App Token",       "CRITICAL", re.compile(r"(ghu|ghs|ghr)_[A-Za-z0-9]{36}")),
    ("GitLab Token",           "CRITICAL", re.compile(r"glpat-[A-Za-z0-9\-_]{20}")),

    # Google
    ("Google API Key",         "CRITICAL", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Google OAuth",           "HIGH",     re.compile(r"ya29\.[0-9A-Za-z\-_]+")),
    ("Google Service Account", "CRITICAL", re.compile(r'"type"\s*:\s*"service_account"')),

    # Stripe
    ("Stripe Secret Key",      "CRITICAL", re.compile(r"sk_live_[0-9a-zA-Z]{24,}")),
    ("Stripe Publishable Key",  "MEDIUM",  re.compile(r"pk_live_[0-9a-zA-Z]{24,}")),
    ("Stripe Test Key",         "LOW",     re.compile(r"sk_test_[0-9a-zA-Z]{24,}")),

    # Slack
    ("Slack Bot Token",        "CRITICAL", re.compile(r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}")),
    ("Slack User Token",       "CRITICAL", re.compile(r"xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{32}")),
    ("Slack Webhook",          "HIGH",     re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+")),

    # Twilio / SendGrid
    ("Twilio API Key",         "CRITICAL", re.compile(r"SK[0-9a-fA-F]{32}")),
    ("SendGrid API Key",       "CRITICAL", re.compile(r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}")),

    # Private keys
    ("RSA Private Key",        "CRITICAL", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("PGP Private Key",        "CRITICAL", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----")),
    ("Certificate",            "HIGH",     re.compile(r"-----BEGIN CERTIFICATE-----")),

    # JWT
    ("JWT Token",              "HIGH",     re.compile(r"eyJ[A-Za-z0-9\-_=]{10,}\.[A-Za-z0-9\-_=]{10,}\.[A-Za-z0-9\-_.+/=]{10,}")),

    # Database connection strings
    ("PostgreSQL URI",         "CRITICAL", re.compile(r"postgres(ql)?://[^:]+:[^@]+@[^/\s]+")),
    ("MySQL URI",              "CRITICAL", re.compile(r"mysql://[^:]+:[^@]+@[^/\s]+")),
    ("MongoDB URI",            "CRITICAL", re.compile(r"mongodb(\+srv)?://[^:]+:[^@]+@[^/\s]+")),
    ("Redis URI with password","HIGH",     re.compile(r"redis://:[^@]+@[^/\s]+")),
    ("SQLite path (sensitive)", "LOW",     re.compile(r"sqlite:///.*\.(db|sqlite3?)")),

    # Generic password patterns
    ("Hardcoded password",     "HIGH",     re.compile(
        r"(?i)(password|passwd|pwd|pass)\s*[=:]\s*['\"]([^'\"]{6,})['\"]"
    )),
    ("Hardcoded secret",       "HIGH",     re.compile(
        r"(?i)(secret|secret_key|app_secret)\s*[=:]\s*['\"]([^'\"]{8,})['\"]"
    )),
    ("Hardcoded API key",      "HIGH",     re.compile(
        r"(?i)(api_key|apikey|api_token)\s*[=:]\s*['\"]([^'\"]{8,})['\"]"
    )),

    # Azure / GCP
    ("Azure Storage Key",      "CRITICAL", re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{86,}")),
    ("Azure SAS Token",        "HIGH",     re.compile(r"sv=\d{4}-\d{2}-\d{2}&ss=[a-z]+&srt=[a-z]+&sp=[a-z]+&")),

    # NPM / PyPI tokens
    ("NPM Auth Token",         "CRITICAL", re.compile(r"npm_[A-Za-z0-9]{36}")),

    # Mailgun / Mailchimp
    ("Mailgun API Key",        "CRITICAL", re.compile(r"key-[0-9a-zA-Z]{32}")),
    ("Mailchimp API Key",      "HIGH",     re.compile(r"[0-9a-f]{32}-us[0-9]{1,2}")),
]

# ─────────────────────────────────────────────────────────────
# ENTROPY ENGINE
# ─────────────────────────────────────────────────────────────

# Keywords that commonly appear near credential values
CREDENTIAL_KEYWORDS = re.compile(
    r"(?i)(password|passwd|pwd|secret|api[_\-]?key|auth[_\-]?token|access[_\-]?token|"
    r"private[_\-]?key|client[_\-]?secret|app[_\-]?secret|bearer|credential|"
    r"db[_\-]?pass|database[_\-]?url|connection[_\-]?string|encryption[_\-]?key)",
    re.IGNORECASE,
)

# Regex to extract candidate high-entropy strings (20–120 chars, no spaces)
CANDIDATE_STRING = re.compile(r"['\"]([A-Za-z0-9+/=\-_@#$%^&*!]{20,120})['\"]")

# Base64 and hex character sets for entropy calculation
BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
HEX_CHARS    = "0123456789abcdefABCDEF"


def shannon_entropy(s: str, charset: str) -> float:
    """Calculate Shannon entropy of string s over the given charset."""
    filtered = [c for c in s if c in charset]
    if not filtered:
        return 0.0
    freq = defaultdict(int)
    for c in filtered:
        freq[c] += 1
    length = len(filtered)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def check_entropy(line: str, entropy_threshold: float = 4.0) -> list[dict]:
    """Find high-entropy strings near credential keywords on a line."""
    findings = []

    # Only check lines that have credential keywords nearby
    if not CREDENTIAL_KEYWORDS.search(line):
        return findings

    for match in CANDIDATE_STRING.finditer(line):
        candidate = match.group(1)

        # Skip obvious false positives
        if candidate.lower() in ("true", "false", "none", "null", "undefined"):
            continue
        if len(set(candidate)) < 6:   # too few unique chars → not a key
            continue
        if candidate.isalpha():        # all letters → probably a word
            continue

        b64_entropy = shannon_entropy(candidate, BASE64_CHARS)
        hex_entropy  = shannon_entropy(candidate, HEX_CHARS)
        best_entropy = max(b64_entropy, hex_entropy)

        if best_entropy >= entropy_threshold:
            findings.append({
                "type":     "High-entropy string",
                "severity": "HIGH" if best_entropy >= 4.5 else "MEDIUM",
                "match":    candidate[:60] + ("..." if len(candidate) > 60 else ""),
                "entropy":  round(best_entropy, 2),
            })

    return findings


# ─────────────────────────────────────────────────────────────
# FILE FILTERS
# ─────────────────────────────────────────────────────────────

# Extensions to scan
SCAN_EXTENSIONS = {
    ".py",".js",".ts",".jsx",".tsx",".java",".rb",".php",".go",
    ".cs",".cpp",".c",".h",".rs",".swift",".kt",".scala",
    ".sh",".bash",".zsh",".fish",".ps1",".bat",".cmd",
    ".env",".cfg",".conf",".config",".ini",".toml",".yaml",".yml",
    ".json",".xml",".properties",".gradle",".tf",".tfvars",
    ".dockerfile","dockerfile",".docker",".md",".txt",".log",
    ".pem",".key",".crt",".cer",".p12",".pfx",
}

# Directories to always skip
SKIP_DIRS = {
    ".git","node_modules","__pycache__","venv","env",".venv",
    ".env","dist","build","target","vendor","bower_components",
    ".idea",".vscode","coverage",".pytest_cache","eggs",".eggs",
    "site-packages","htmlcov",".tox","__snapshots__",
}

# Files to always skip
SKIP_FILES = {
    "package-lock.json","yarn.lock","poetry.lock","Pipfile.lock",
    "Gemfile.lock","composer.lock","go.sum",
}

# Max file size to scan (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024


def should_scan(path: Path) -> bool:
    """Decide whether to scan a file."""
    if path.name in SKIP_FILES:
        return False
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            return False
    except OSError:
        return False
    suffix = path.suffix.lower()
    if suffix in SCAN_EXTENSIONS:
        return True
    if path.name.lower() in (".env", "dockerfile", ".htpasswd", ".netrc"):
        return True
    return False


def collect_files(root: Path) -> list[Path]:
    """Walk directory and collect scannable files."""
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune skip dirs in-place
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if should_scan(fpath):
                files.append(fpath)
    return sorted(files)


# ─────────────────────────────────────────────────────────────
# SCAN ENGINE
# ─────────────────────────────────────────────────────────────

def scan_content(content: str, filename: str,
                 entropy_threshold: float,
                 source: str = "file",
                 commit: str = "") -> list[dict]:
    """
    Scan a block of text content.
    Returns list of finding dicts.
    """
    findings = []
    lines    = content.splitlines()

    for lineno, line in enumerate(lines, start=1):
        # Skip blank lines and comments (rough heuristic)
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Layer 1: Regex patterns
        for name, severity, pattern in PATTERNS:
            match = pattern.search(line)
            if match:
                matched_text = match.group(0)
                # Redact if too long (private key block etc.)
                preview = (matched_text[:80] + "...") if len(matched_text) > 80 else matched_text
                findings.append({
                    "source":   source,
                    "commit":   commit,
                    "file":     filename,
                    "line":     lineno,
                    "type":     name,
                    "severity": severity,
                    "match":    preview,
                    "entropy":  None,
                    "fingerprint": hashlib.md5(
                        f"{filename}:{lineno}:{name}".encode()
                    ).hexdigest()[:8],
                })

        # Layer 2: Entropy
        entropy_hits = check_entropy(line, entropy_threshold)
        for hit in entropy_hits:
            findings.append({
                "source":   source,
                "commit":   commit,
                "file":     filename,
                "line":     lineno,
                "type":     hit["type"],
                "severity": hit["severity"],
                "match":    hit["match"],
                "entropy":  hit["entropy"],
                "fingerprint": hashlib.md5(
                    f"{filename}:{lineno}:entropy:{hit['match'][:20]}".encode()
                ).hexdigest()[:8],
            })

    return findings


def scan_file(path: Path, root: Path, entropy_threshold: float) -> list[dict]:
    """Read and scan a single file."""
    try:
        content  = path.read_text(encoding="utf-8", errors="ignore")
        relative = str(path.relative_to(root))
        return scan_content(content, relative, entropy_threshold, source="file")
    except (OSError, PermissionError):
        return []


def scan_git_history(root: Path, entropy_threshold: float,
                     max_commits: int = 500) -> list[dict]:
    """
    Extract diffs from git log and scan every added line.
    Only scans lines prefixed with '+' (additions).
    """
    findings = []

    # Check git is available and root is a repo
    git_dir = root / ".git"
    if not git_dir.exists():
        return []

    try:
        result = subprocess.run(
            ["git", "-C", str(root), "log", "--all", "--full-history",
             f"-{max_commits}", "-p", "--unified=0",
             "--format=COMMIT:%H %s"],
            capture_output=True, text=True, timeout=120,
            errors="ignore",
        )
        if result.returncode != 0:
            return []
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return []

    current_commit = ""
    current_file   = ""
    line_offset    = 0

    for line in result.stdout.splitlines():
        if line.startswith("COMMIT:"):
            parts          = line[7:].split(" ", 1)
            current_commit = parts[0][:12] if parts else "unknown"
            continue

        if line.startswith("diff --git"):
            # Extract filename from diff header
            parts = line.split(" b/", 1)
            current_file = parts[1] if len(parts) > 1 else "unknown"
            line_offset  = 0
            continue

        if line.startswith("@@"):
            # Parse hunk header to get starting line number
            m = re.search(r"\+(\d+)", line)
            line_offset = int(m.group(1)) - 1 if m else 0
            continue

        if line.startswith("+") and not line.startswith("+++"):
            line_offset += 1
            added_line   = line[1:]  # strip leading +

            hits = scan_content(
                added_line,
                filename    = current_file,
                entropy_threshold = entropy_threshold,
                source      = "git_history",
                commit      = current_commit,
            )
            for h in hits:
                h["line"] = line_offset
            findings.extend(hits)

    return findings


# ─────────────────────────────────────────────────────────────
# DEDUPLICATION
# ─────────────────────────────────────────────────────────────

def deduplicate(findings: list[dict]) -> list[dict]:
    """Remove duplicates — same file, line, and match content."""
    seen = set()
    out  = []
    for f in findings:
        # Key on match content so regex+entropy don't double-report same string
        key = f"{f['file']}:{f['line']}:{f['match'][:40]}"
        fp  = hashlib.md5(key.encode()).hexdigest()[:8]
        if fp not in seen:
            seen.add(fp)
            out.append(f)
    return out


# ─────────────────────────────────────────────────────────────
# SEVERITY SORTING
# ─────────────────────────────────────────────────────────────

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["file"]))


# ─────────────────────────────────────────────────────────────
# EXPORT
# ─────────────────────────────────────────────────────────────

def ensure_reports_dir() -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return REPORTS_DIR

def _ts() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def export_json(findings: list[dict], target: str) -> Path:
    ensure_reports_dir()
    path = REPORTS_DIR / f"secrets_{target}_{_ts()}.json"
    try:
        path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
        console.print(f"[green]✓[/green] JSON → [bold]{path}[/bold]")
    except OSError as e:
        console.print(f"[red][!] Export error: {e}[/red]")
    return path


def export_csv(findings: list[dict], target: str) -> Path:
    ensure_reports_dir()
    path   = REPORTS_DIR / f"secrets_{target}_{_ts()}.csv"
    fields = ["severity","type","file","line","source","commit","match","entropy","fingerprint"]
    try:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(findings)
        console.print(f"[green]✓[/green] CSV  → [bold]{path}[/bold]")
    except OSError as e:
        console.print(f"[red][!] Export error: {e}[/red]")
    return path


def export_html(findings: list[dict], target: str,
                stats: dict, duration: float) -> Path:
    ensure_reports_dir()
    path     = REPORTS_DIR / f"report_{target}_{_ts()}.html"
    ts_human = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sev_hex  = {"CRITICAL":"#E24B4A","HIGH":"#EF9F27","MEDIUM":"#378ADD","LOW":"#1D9E75"}

    def sbar(sev):
        col  = sev_hex.get(sev, "#888")
        pct  = {"CRITICAL":100,"HIGH":75,"MEDIUM":50,"LOW":25}.get(sev, 0)
        return (f'<div style="height:3px;width:100%;background:#1a1d24;border-radius:2px">'
                f'<div style="height:3px;width:{pct}%;background:{col}"></div></div>')

    rows = ""
    for f in findings:
        col = sev_hex.get(f["severity"], "#888")
        ent = f"  [H:{f['entropy']}]" if f.get("entropy") else ""
        src_badge = (
            f'<span style="background:#00b8ff22;color:#00b8ff;border:1px solid #00b8ff44;'
            f'padding:1px 6px;border-radius:3px;font-size:10px">GIT</span>'
            if f.get("source") == "git_history"
            else f'<span style="background:#1D9E7522;color:#1D9E75;border:1px solid #1D9E7544;'
            f'padding:1px 6px;border-radius:3px;font-size:10px">FILE</span>'
        )
        commit_cell = f'<code style="font-size:10px;color:#64748b">{f.get("commit","")}</code>' if f.get("commit") else "—"
        rows += f"""<tr>
          <td>{sbar(f['severity'])}<span style="color:{col};font-weight:700;font-size:11px">{f['severity']}</span></td>
          <td style="color:var(--text);font-size:12px">{f['type']}</td>
          <td style="color:#00b8ff;font-size:11px"><code>{f['file']}</code></td>
          <td style="color:var(--dim);font-size:11px">{f['line']}</td>
          <td>{src_badge}</td>
          <td>{commit_cell}</td>
          <td style="font-size:11px;color:var(--dim);word-break:break-all;max-width:280px">{f['match']}{ent}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>SensitiveDataScanner — {target}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@700;800&display=swap');
:root{{--bg:#0a0c10;--bg2:#111318;--bg3:#1a1d24;--border:#2a2d35;--accent:#00ff9d;--text:#e2e8f0;--dim:#64748b}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);font-family:'JetBrains Mono',monospace;padding:2rem;min-height:100vh}}
.header{{border-left:4px solid var(--accent);padding:1.5rem 2rem;background:var(--bg2);border-radius:0 8px 8px 0;margin-bottom:2rem}}
.header h1{{font-family:'Syne',sans-serif;font-size:1.8rem;font-weight:800;color:var(--accent)}}
.header .meta{{color:var(--dim);font-size:.8rem;margin-top:.4rem}}
.stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:1rem;margin-bottom:2rem}}
.stat{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:1rem;text-align:center}}
.stat .n{{font-family:'Syne',sans-serif;font-size:2rem;font-weight:800;display:block}}
.stat .l{{color:var(--dim);font-size:.7rem;text-transform:uppercase;letter-spacing:1px}}
.tw{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;overflow:auto;margin-bottom:2rem}}
.th{{padding:.875rem 1.25rem;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between}}
.th h2{{font-family:'Syne',sans-serif;font-size:.95rem;font-weight:700}}
table{{width:100%;border-collapse:collapse;font-size:.82rem}}
thead th{{padding:.6rem 1rem;text-align:left;color:var(--dim);font-size:.68rem;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid var(--border);background:var(--bg3)}}
tbody tr{{border-bottom:1px solid var(--border)}}
tbody tr:hover{{background:var(--bg3)}}
td{{padding:.6rem 1rem;vertical-align:top}}
.footer{{text-align:center;color:var(--dim);font-size:.75rem}}
</style></head><body>
<div class="header">
  <h1>SensitiveDataScanner</h1>
  <div class="meta">
    Target: <b>{target}</b> &nbsp;|&nbsp;
    Report: {ts_human} &nbsp;|&nbsp;
    Duration: {duration:.1f}s &nbsp;|&nbsp;
    Files scanned: {stats.get('files_scanned',0)} &nbsp;|&nbsp;
    Commits scanned: {stats.get('commits_scanned',0)}
  </div>
</div>
<div class="stats">
  <div class="stat"><span class="n" style="color:#E24B4A">{stats.get('critical',0)}</span><span class="l">Critical</span></div>
  <div class="stat"><span class="n" style="color:#EF9F27">{stats.get('high',0)}</span><span class="l">High</span></div>
  <div class="stat"><span class="n" style="color:#378ADD">{stats.get('medium',0)}</span><span class="l">Medium</span></div>
  <div class="stat"><span class="n" style="color:#1D9E75">{stats.get('low',0)}</span><span class="l">Low</span></div>
  <div class="stat"><span class="n" style="color:var(--text)">{len(findings)}</span><span class="l">Total</span></div>
</div>
<div class="tw">
  <div class="th"><h2>Findings</h2><span style="font-size:.75rem;color:var(--dim)">{len(findings)} secrets detected</span></div>
  <table>
    <thead><tr><th>Severity</th><th>Type</th><th>File</th><th>Line</th><th>Source</th><th>Commit</th><th>Match (redacted)</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<div class="footer">SensitiveDataScanner v{VERSION} &mdash; 100 Cybersecurity Apps in 100 Days &mdash; Day 40</div>
</body></html>"""

    try:
        path.write_text(html, encoding="utf-8")
        console.print(f"[green]✓[/green] HTML → [bold]{path}[/bold]")
    except OSError as e:
        console.print(f"[red][!] Export error: {e}[/red]")
    return path


def do_export(findings, fmt, target, stats, duration):
    if not findings:
        console.print("[dim]Nothing to export.[/dim]")
        return
    if fmt in ("json","all"): export_json(findings, target)
    if fmt in ("csv","all"):  export_csv(findings,  target)
    if fmt in ("html","all"): export_html(findings, target, stats, duration)


def prompt_export(findings, target, stats, duration):
    if not findings:
        return
    console.print(f"\n[dim]Export [bold]{len(findings)}[/bold] finding(s) to [bold]reports/[/bold]?[/dim]")
    console.print("[dim]  j=JSON  c=CSV  h=HTML  a=All  n=Skip[/dim]")
    try:
        ch = input("  Choice [j/c/h/a/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    mapping = {"j":"json","c":"csv","h":"html","a":"all"}
    fmt = mapping.get(ch)
    if fmt:
        do_export(findings, fmt, target, stats, duration)


# ─────────────────────────────────────────────────────────────
# BANNER + DISPLAY
# ─────────────────────────────────────────────────────────────

def print_banner():
    console.print()
    console.print(Panel(
        Text.assemble(
            ("  ███████╗███████╗███╗   ██╗███████╗\n",  "bold green"),
            ("  ██╔════╝██╔════╝████╗  ██║██╔════╝\n",  "bold green"),
            ("  ███████╗█████╗  ██╔██╗ ██║███████╗\n",  "bold green"),
            ("  ╚════██║██╔══╝  ██║╚██╗██║╚════██║\n",  "bold green"),
            ("  ███████║███████╗██║ ╚████║███████║\n",  "bold green"),
            ("  ╚══════╝╚══════╝╚═╝  ╚═══╝╚══════╝\n",  "bold green"),
            (f"\n  SensitiveDataScanner v{VERSION}\n",   "bold white"),
            ("  Detect hardcoded secrets & API keys\n",  "dim white"),
            
        ),
        border_style="green",
        padding=(0, 1),
    ))
    console.print()


SEV_COLOR = {"CRITICAL":"bold red","HIGH":"yellow","MEDIUM":"blue","LOW":"green"}
SEV_ICON  = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🔵","LOW":"🟢"}


def print_findings(findings: list[dict], show_all: bool = False):
    if not findings:
        console.print(Panel(
            "[bold green]✓  No secrets detected[/bold green]\n"
            "[dim]The scanned target appears clean.[/dim]",
            border_style="green", padding=(0,2),
        ))
        return

    table = Table(
        box=box.ROUNDED,
        border_style="dim",
        header_style="bold dim",
        padding=(0, 1),
        show_lines=True,
        title=f"[bold red]{len(findings)} Finding(s) Detected[/bold red]",
    )
    table.add_column("Sev",     width=10, justify="center")
    table.add_column("Type",    width=26)
    table.add_column("File",    width=30, style="cyan", no_wrap=True)
    table.add_column("Line",    width=6,  justify="right")
    table.add_column("Source",  width=8,  justify="center")
    table.add_column("Commit",  width=14, style="dim")
    table.add_column("Match",   style="dim")

    limit  = len(findings) if show_all else min(50, len(findings))
    hidden = len(findings) - limit

    for f in findings[:limit]:
        col     = SEV_COLOR.get(f["severity"], "white")
        src_icon = "[cyan]GIT[/cyan]" if f.get("source") == "git_history" else "[green]FILE[/green]"
        ent_str  = f"  H:{f['entropy']}" if f.get("entropy") else ""
        table.add_row(
            f"[{col}]{f['severity']}[/{col}]",
            f["type"],
            f["file"][-28:] if len(f["file"]) > 28 else f["file"],
            str(f["line"]),
            src_icon,
            f.get("commit", "—"),
            f["match"][:55] + ent_str,
        )

    console.print(table)
    if hidden:
        console.print(f"\n[dim]... {hidden} more findings hidden. Use --show-all to display.[/dim]")


def print_summary(findings, stats, duration):
    critical = stats.get("critical", 0)
    high     = stats.get("high",     0)
    medium   = stats.get("medium",   0)
    low      = stats.get("low",      0)

    console.print()
    console.print(Columns([
        Panel(f"[bold red]{critical}[/bold red]\n[dim]critical[/dim]",   border_style="dim", padding=(0,2)),
        Panel(f"[bold yellow]{high}[/bold yellow]\n[dim]high[/dim]",     border_style="dim", padding=(0,2)),
        Panel(f"[bold blue]{medium}[/bold blue]\n[dim]medium[/dim]",     border_style="dim", padding=(0,2)),
        Panel(f"[bold green]{low}[/bold green]\n[dim]low[/dim]",         border_style="dim", padding=(0,2)),
        Panel(f"[bold]{stats.get('files_scanned',0)}[/bold]\n[dim]files[/dim]",   border_style="dim", padding=(0,2)),
        Panel(f"[bold]{stats.get('commits_scanned',0)}[/bold]\n[dim]commits[/dim]",border_style="dim", padding=(0,2)),
        Panel(f"[bold red]{duration:.1f}s[/bold red]\n[dim]duration[/dim]",        border_style="dim", padding=(0,2)),
    ], equal=True))
    console.print()


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="SensitiveDataScanner — detect hardcoded secrets & API keys",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python scanner.py ./my-project
  python scanner.py ./my-project --git-history
  python scanner.py ./my-project --export html
  python scanner.py ./my-project --export all --git-history
  python scanner.py ./my-project --entropy 4.5 --show-all
  python scanner.py ./my-project --severity CRITICAL HIGH
        """,
    )
    parser.add_argument("target",
        help="Directory or file to scan")
    parser.add_argument("--git-history","-g",
        action="store_true",
        help="Also scan Git commit history (diffs)")
    parser.add_argument("--max-commits",
        type=int, default=500, metavar="N",
        help="Max commits to scan in git history (default: 500)")
    parser.add_argument("--entropy","-e",
        type=float, default=4.0, metavar="THRESHOLD",
        help="Shannon entropy threshold (default: 4.0, range 3.5-5.5)")
    parser.add_argument("--severity","-s",
        nargs="+", choices=["CRITICAL","HIGH","MEDIUM","LOW"],
        default=None,
        help="Only show findings of these severities")
    parser.add_argument("--export",
        choices=["json","csv","html","all"], default=None,
        metavar="FORMAT",
        help="Auto-export results (json/csv/html/all)")
    parser.add_argument("--show-all",
        action="store_true",
        help="Show all findings in terminal (default: cap at 50)")
    parser.add_argument("--no-entropy",
        action="store_true",
        help="Disable entropy detection (regex only)")
    parser.add_argument("--quiet","-q",
        action="store_true",
        help="Suppress progress output, only print findings")

    args   = parser.parse_args()
    target = Path(args.target).resolve()

    if not target.exists():
        console.print(f"[red][!] Target not found: {target}[/red]")
        sys.exit(1)

    if not args.quiet:
        print_banner()

    target_label = target.name or str(target)
    ensure_reports_dir()
    start_time   = time.time()
    all_findings : list[dict] = []

    # ── Scan files ───────────────────────────────────────────
    if target.is_file():
        files = [target] if should_scan(target) else []
    else:
        files = collect_files(target)

    if not args.quiet:
        console.print(f"[bold green]▶[/bold green] [bold]Phase 1:[/bold] File scan — [bold]{len(files)}[/bold] files\n")

    entropy_threshold = 99.0 if args.no_entropy else args.entropy

    with Progress(
        SpinnerColumn(style="green"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=35, style="green", complete_style="bold green"),
        TextColumn("[bold cyan]{task.completed}/{task.total}"),
        TextColumn("[bold red]{task.fields[found]} found"),
        TimeElapsedColumn(),
        console=console,
        disable=args.quiet,
    ) as progress:
        task = progress.add_task("  Scanning files...", total=len(files), found=0)
        for fpath in files:
            hits = scan_file(fpath, target if target.is_dir() else target.parent, entropy_threshold)
            if hits:
                progress.console.print(
                    f"  [bold green]HIT[/bold green]  [cyan]{str(fpath.name):<40}[/cyan]  "
                    f"[red]{len(hits)} finding(s)[/red]"
                )
            all_findings.extend(hits)
            progress.update(task, advance=1, found=len(all_findings))

    # ── Scan git history ─────────────────────────────────────
    commits_scanned = 0
    if args.git_history and target.is_dir():
        if not args.quiet:
            console.print(f"\n[bold green]▶[/bold green] [bold]Phase 2:[/bold] Git history (max {args.max_commits} commits)\n")
        with console.status("[dim]Extracting git log...[/dim]", spinner="dots"):
            git_findings = scan_git_history(target, entropy_threshold, args.max_commits)
        all_findings.extend(git_findings)
        commits_scanned = args.max_commits
        if not args.quiet:
            console.print(f"  [green]✓[/green] Git history: [bold]{len(git_findings)}[/bold] additional finding(s)")

    # ── Deduplicate & sort ───────────────────────────────────
    all_findings = deduplicate(all_findings)
    all_findings = sort_findings(all_findings)

    # ── Filter by severity ───────────────────────────────────
    if args.severity:
        all_findings = [f for f in all_findings if f["severity"] in args.severity]

    duration = time.time() - start_time

    # ── Build stats ──────────────────────────────────────────
    stats = {
        "files_scanned":   len(files),
        "commits_scanned": commits_scanned,
        "critical": sum(1 for f in all_findings if f["severity"] == "CRITICAL"),
        "high":     sum(1 for f in all_findings if f["severity"] == "HIGH"),
        "medium":   sum(1 for f in all_findings if f["severity"] == "MEDIUM"),
        "low":      sum(1 for f in all_findings if f["severity"] == "LOW"),
    }

    # ── Print results ────────────────────────────────────────
    console.print()
    print_findings(all_findings, show_all=args.show_all)
    print_summary(all_findings, stats, duration)

    # ── Export ───────────────────────────────────────────────
    if args.export:
        do_export(all_findings, args.export, target_label, stats, duration)
    else:
        prompt_export(all_findings, target_label, stats, duration)

    # Exit code: 1 if critical/high found (useful for CI/CD pipelines)
    has_critical = stats["critical"] > 0 or stats["high"] > 0
    sys.exit(1 if has_critical else 0)


if __name__ == "__main__":
    main()
