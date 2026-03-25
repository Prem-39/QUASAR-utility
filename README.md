# QUASAR — BlackDuck Vulnerability Scanner & Report Generator

**Q**uery, **U**nify, **A**nalyze, **S**can, **A**nd **R**eport — a production-grade utility that automates vulnerability extraction from BlackDuck SCA dashboards and generates structured reports.

---

## Architecture

```
scanner.py                  ← CLI entry point (argparse + rich)
blackduck_scanner/
├── __init__.py
├── config.py               ← Config from env vars / .env file
├── auth.py                 ← LDAP + Okta authentication with session persistence
├── scraper.py              ← Dashboard scraping (tables, pagination, expansion)
├── report.py               ← JSON / CSV / Markdown report generation
├── orchestrator.py         ← Parallel orchestration across services
├── models.py               ← Pydantic data models
└── utils.py                ← Shared utilities
```

### Data Flow

```
URLs → Authentication (LDAP/Okta) → Dashboard Navigation → Scraping → Deduplication
     → Report Generation (JSON + CSV + Markdown)
```

### Technology Choice: Python + Playwright

| Factor | Justification |
|--------|---------------|
| **Async I/O** | `asyncio` + Playwright's native async API enables true parallel scraping |
| **Data processing** | Python's `csv`, `json`, Pydantic models — ideal for structured data |
| **Security tooling** | Python is the standard in security/SCA tooling ecosystems |
| **CLI** | `argparse` + `rich` provide production-quality CLI UX |
| **Maintenance** | Widely understood in enterprise DevSecOps teams |

---

## Setup

### Prerequisites

- **Python 3.10+**
- **pip** (or a virtual environment manager)

### Installation

```bash
# 1. Clone or navigate to the project directory
cd "QUASAR utility"

# 2. Create a virtual environment (recommended)
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS/Linux
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Install Playwright browsers
playwright install chromium
```

### Configuration

```bash
# Copy the example .env file
cp .env.example .env

# Edit .env with your credentials
# IMPORTANT: Never commit .env to version control
```

**Required environment variables:**

| Variable | Description |
|----------|-------------|
| `BLACKDUCK_USERNAME` | Your LDAP username |
| `BLACKDUCK_PASSWORD` | Your LDAP password |

**Optional environment variables** (see `.env.example` for full list):

| Variable | Default | Description |
|----------|---------|-------------|
| `BLACKDUCK_HEADLESS` | `true` | Run browser headless |
| `BLACKDUCK_MAX_PARALLEL` | `3` | Max parallel browser contexts |
| `BLACKDUCK_TIMEOUT_MS` | `60000` | Browser timeout (ms) |
| `BLACKDUCK_OUTPUT_DIR` | `output/` | Report output directory |
| `BLACKDUCK_OKTA_WAIT_MS` | `30000` | MFA approval wait time (ms) |

---

## Usage

### Basic Usage

```bash
# Scan from a URL file
python scanner.py --input  blackduck_scanner/urls.txt --output report.json

# Scan specific URLs directly
python scanner.py --urls https://blackduck.example.com/#/projects/my-service/versions/1.0/components

# Multiple URLs
python scanner.py --urls URL1 URL2 URL3
```

### URL Input File

Create a text file with one URL per line:

```text
# Lines starting with # are ignored
https://blackduck.example.com/#/projects/service-a/versions/1.0/components
https://blackduck.example.com/#/projects/service-b/versions/2.0/components
```

Or use a JSON array:

```json
[
    "https://blackduck.example.com/#/projects/service-a/versions/1.0/components",
    "https://blackduck.example.com/#/projects/service-b/versions/2.0/components"
]
```

### Output Formats

```bash
# All formats (default)
python scanner.py --input blackduck_scanner/urls.txt --format json csv md

# JSON only
python scanner.py --inputblackduck_scanner/urls.txt --format json --output output/report.json

# CSV only
python scanner.py --input blackduck_scanner/urls.txt --format csv
```


### Advanced Options

```bash
# Headed mode (visible browser — useful for debugging auth)
python scanner.py --input blackduck_scanner/urls.txt --no-headless

# Increase parallelism
python scanner.py --input blackduck_scanner/urls.txt --parallel 5

# Verbose logging
python scanner.py --input blackduck_scanner/urls.txt --verbose

# Custom timeout
python scanner.py --input blackduck_scanner/urls.txt --timeout 120000

# Increase retries
python scanner.py --input blackduck_scanner/urls.txt --retries 5
```

### Full CLI Reference

```
usage: scanner [-h] [--version] (--input FILE | --urls URL [URL ...])
               [--output FILE] [--format {json,csv,md,markdown} ...]
               [--headless] [--no-headless] [--parallel N] [--retries N]
               [--timeout MS] [--verbose]
```

---

## Authentication Flow

The authentication module handles three scenarios transparently:

### 1. Direct LDAP Login
```
Navigate to URL → LDAP login form detected → Fill credentials → Submit → Dashboard
```

### 2. LDAP → Okta Redirect
```
Navigate to URL → LDAP form → Submit → Redirect to Okta → Fill Okta form → MFA (if required) → Dashboard
```

### 3. Direct Okta SSO
```
Navigate to URL → Redirect to Okta → Fill credentials → MFA push (auto-wait) → Dashboard
```

### Session Persistence
- Cookies are saved to `.sessions/cookies.json` after successful login
- On subsequent runs, cookies are loaded first — if the session is still valid, login is skipped entirely
- This avoids repeated MFA prompts during iterative scans

### MFA Handling
- If Okta presents a push MFA screen, the tool clicks "Send Push" and waits up to `BLACKDUCK_OKTA_WAIT_MS` (default 30s) for the user to approve on their device
- The tool detects when Okta redirects away (indicating approval) and proceeds

---

## Output Examples

### JSON

```json
{
  "generated_at": "2025-03-20T12:00:00+00:00",
  "total_services": 2,
  "total_vulnerabilities": 15,
  "services": [
    {
      "service": "my-service",
      "url": "https://blackduck.example.com/...",
      "vulnerabilities": [
        {
          "component": "Apache Commons BeanUtils",
          "version": "1.9.4",
          "group": [
            "maven:commons-beanutils:commons-beanutils:1.9.4"
          ],
          "severity": "High",
          "vulnerability_ids": [
            "BDSA-2025-4668",
            "CVE-2025-48734"
          ],
          "description": "Apache Commons BeanUtils introduced a feature to protect against access to the classloader through various mechanisms. The `declaredClass` property of Java enum objects is a vector for classloader access and not protected against by default. If an application passes property paths from an attacker directly to the `getProperty()` method of `PropertyUtilsBean`, the attacker can access the enumâs class loader via the `declaredClass` property. This can result in remote code execution (RCE).",
          "dependency": "TRANSITIVE",
          "source": "com.protobuf.commonutil:common-util:3.2.1.0-5"
        },
      ],
      "error": null
    }
  ]
}
```

### CSV

Standard CSV with columns: `service, component, version, group, severity, vulnerability_ids, description, dependency, source`

### Markdown

A formatted report with:
- Summary table (severity counts per service)
- Per-service detail tables sorted by severity
- Severity badges (🔴 Critical, 🟠 High, 🟡 Medium, 🟢 Low)

---

## CI/CD Integration

### GitHub Actions Example

```yaml
name: BlackDuck Vulnerability Scan
on:
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday 6am UTC
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install dependencies
        run: |
          pip install -r requirements.txt
          playwright install chromium

      - name: Run scan
        env:
          BLACKDUCK_USERNAME: ${{ secrets.BLACKDUCK_USERNAME }}
          BLACKDUCK_PASSWORD: ${{ secrets.BLACKDUCK_PASSWORD }}
          BLACKDUCK_HEADLESS: 'true'
        run: |
          python scanner.py --input blackduck_scanner/urls.txt --output output/report.json --verbose

      - name: Upload reports
        uses: actions/upload-artifact@v4
        with:
          name: vulnerability-reports
          path: output/
```

### Jenkins Pipeline

```groovy
pipeline {
    agent any
    environment {
        BLACKDUCK_USERNAME = credentials('blackduck-username')
        BLACKDUCK_PASSWORD = credentials('blackduck-password')
        BLACKDUCK_HEADLESS = 'true'
    }
    stages {
        stage('Setup') {
            steps {
                sh 'pip install -r requirements.txt'
                sh 'playwright install chromium'
            }
        }
        stage('Scan') {
            steps {
                sh 'python scanner.py --input blackduck_scanner/urls.txt --output output/report.json --verbose'
            }
        }
        stage('Archive') {
            steps {
                archiveArtifacts artifacts: 'output/**', fingerprint: true
            }
        }
    }
}
```

---

## Extending the Tool

### Adding a New Output Format

1. Add a generator function in `blackduck_scanner/report.py`
2. Register it in `generate_all_reports()`
3. Add the format name to the CLI `--format` choices in `scanner.py`

### Adding Support for a New Auth Provider

1. Add selector maps in `blackduck_scanner/auth.py`
2. Add detection logic in the `authenticate()` function
3. The modular selector-based approach makes this straightforward

### Custom Scraping Logic

If your BlackDuck instance has a non-standard UI:
1. Override selectors in `blackduck_scanner/scraper.py` (the `TABLE_SELECTORS`, `NEXT_PAGE_SELECTORS`, etc.)
2. The column-header mapping in `_extract_from_table_rows()` auto-detects columns, but you can add custom header keywords

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Login fails | Run with `--no-headless --verbose` to see the browser |
| MFA times out | Increase `BLACKDUCK_OKTA_WAIT_MS` in `.env` |
| No vulnerabilities found | Check selectors match your BlackDuck version; run headed |
| Session expired mid-scan | Delete `.sessions/` and re-run |
| Timeout errors | Increase `BLACKDUCK_TIMEOUT_MS` |

---

## Security Notes

- Credentials are **never hardcoded** — loaded from environment variables only
- `.env` and `.sessions/` are in `.gitignore`
- Session cookies are stored locally and should be treated as sensitive
- The tool only performs read operations on the BlackDuck dashboard
- No data is sent to external services

---

## License

Internal use only. Consult your organization's policies before deploying.
