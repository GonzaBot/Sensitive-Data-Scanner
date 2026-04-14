# SensitiveDataScanner

**Detect hardcoded secrets, API keys and credentials in source code — before attackers do.**

> · by [Gonzabot](https://github.com/gonzabot)

---

## What is it?

SensitiveDataScanner is a command-line tool that scans source code repositories for accidentally hardcoded secrets: API keys, passwords, private keys, database credentials, tokens, and anything else that shouldn't be committed to version control.

It uses **three detection layers** working together:

1. **Regex patterns** — 30+ known secret formats (AWS, GitHub, Stripe, Google, Slack, JWT, private keys, connection strings, and more).
2. **Shannon entropy analysis** — detects high-randomness strings near credential keywords even when they don't match a known pattern. This is the same technique used by [GitLeaks](https://github.com/gitleaks/gitleaks).
3. **Git history scanning** — extracts and scans every commit diff in the repository. If a secret was committed and then deleted, it still exists in Git history — and this tool finds it.

---

## Why does it matter?

Every week, companies suffer data breaches because a developer accidentally committed a credential to a public or internal repository. Sometimes they delete it quickly, but the damage is already done — the secret lives forever in Git history and may have been indexed by bots.

**Common real-world scenarios where this tool helps:**

- Before making a repository public on GitHub
- During a security audit of a client's codebase
- As a pre-commit hook or CI/CD pipeline gate
- After a suspected credential leak — find exactly what was exposed and when

---

## Detection coverage

| Category | Examples |
|---|---|
| AWS | Access Key ID, Secret Access Key, MFA serial |
| GitHub / GitLab | Personal tokens, OAuth tokens, App tokens, GitLab PATs |
| Google | API keys, OAuth tokens, Service account JSON |
| Stripe | Secret keys (live and test), publishable keys |
| Slack | Bot tokens, user tokens, incoming webhooks |
| Twilio / SendGrid | API keys |
| Private keys | RSA, EC, DSA, OpenSSH, PGP |
| JWT | Hardcoded JSON Web Tokens |
| Database URIs | PostgreSQL, MySQL, MongoDB, Redis (with credentials) |
| Generic patterns | Hardcoded `password=`, `secret=`, `api_key=`, `token=` |
| Azure | Storage account keys, SAS tokens |
| NPM | Auth tokens |
| Mailgun / Mailchimp | API keys |
| High-entropy strings | Any base64/hex string with entropy > threshold near a credential keyword |

---

## Installation

**Requirements:** Python 3.10+

### Linux / Kali

```bash
chmod +x setup.sh
./setup.sh
```

### Windows

```
Double-click setup.bat
```

Both scripts create a virtual environment and install dependencies automatically. On subsequent runs they detect the existing environment and go straight to the tool.

---

## Usage

### Basic scan

```bash
python scanner.py ./my-project
```

### Include Git commit history

```bash
python scanner.py ./my-project --git-history
```

### Scan and auto-export HTML report

```bash
python scanner.py ./my-project --export html
```

### Export everything (JSON + CSV + HTML)

```bash
python scanner.py ./my-project --git-history --export all
```

### Only show critical and high severity findings

```bash
python scanner.py ./my-project --severity CRITICAL HIGH
```

### Adjust entropy threshold (default 4.0, range 3.5–5.5)

Lower = more sensitive, more false positives.
Higher = fewer results, fewer false positives.

```bash
python scanner.py ./my-project --entropy 4.5
```

### Disable entropy detection (regex only)

```bash
python scanner.py ./my-project --no-entropy
```

### Scan a single file

```bash
python scanner.py ./config.py
```

### Limit git history depth

```bash
python scanner.py ./my-project --git-history --max-commits 100
```

### Use in CI/CD pipeline

The tool exits with code `1` if any CRITICAL or HIGH findings are detected, and `0` if clean. This lets you use it as a pipeline gate:

```yaml
# GitHub Actions example
- name: Scan for secrets
  run: python scanner.py . --git-history --no-entropy --export json
  continue-on-error: false
```

---

## Output

### Terminal

Live progress bars show files being scanned in real time. Any file with findings is printed immediately as it's detected. At the end, a full findings table and summary stats are displayed.

### Export formats

All reports are saved to `SensitiveDataScanner/reports/` with a timestamp in the filename.

| Format | Description |
|---|---|
| JSON | Full structured data, useful for integration with other tools or SIEMs |
| CSV | Spreadsheet-friendly, easy to share with clients |
| HTML | Professional dark-themed report with severity indicators and score bars |

---

## Configuration reference

| Flag | Default | Description |
|---|---|---|
| `target` | required | Directory or file to scan |
| `--git-history` | off | Scan Git commit history |
| `--max-commits N` | 500 | Limit commits scanned |
| `--entropy N` | 4.0 | Shannon entropy threshold |
| `--no-entropy` | off | Disable entropy layer, regex only |
| `--severity` | all | Filter by severity (CRITICAL HIGH MEDIUM LOW) |
| `--export FORMAT` | prompt | Auto-export (json/csv/html/all) |
| `--show-all` | off | Show all findings (default caps at 50) |
| `--quiet` | off | Suppress progress, only print findings |

---

## Severity levels

| Level | Meaning |
|---|---|
| CRITICAL | Known secret format with high confidence (AWS key, GitHub token, private key) |
| HIGH | Hardcoded password/secret, high-entropy string near keyword, Google key |
| MEDIUM | Moderate-entropy string, test keys, partial matches |
| LOW | Low-risk patterns (SQLite paths, test credentials) |

---

## What it skips

To reduce noise and scan time, the following are automatically excluded:

- `node_modules/`, `venv/`, `__pycache__/`, `dist/`, `build/`, `.git/`
- Lock files (`package-lock.json`, `yarn.lock`, `poetry.lock`, etc.)
- Binary files and files over 5 MB
- Blank lines and comment-only lines

---

## Legal disclaimer

This tool is intended for authorized security testing, auditing your own code, or code you have explicit permission to audit. Do not use against repositories or systems you don't own or have authorization to test.

---

## License

MIT — see [LICENSE](LICENSE)

---

## Author

Built by **Gonzabot** as part of the **100 Cybersecurity Apps in 100 Days** challenge.
