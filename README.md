# 🛡️ WebGuard Advanced

### Authorized Website Security Assessment Orchestrator

<p align="center">
  <img src="https://img.shields.io/badge/Version-4.0.1-2563eb?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-16a34a?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Platform-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black" />
</p>

WebGuard Advanced is a Python-based website security assessment orchestrator that combines passive reconnaissance, HTTP security checks, selected professional security tools, finding validation, and structured reporting.

It provides a unified CLI for authorized website assessments.

**Repository:** https://github.com/x001th/webguard-advanced

---

## ✨ Features

| Feature | Description |
|---|---|
| HTTP Security Baseline | Checks common HTTP security headers |
| Passive Recon | Discovers pages and website resources |
| JavaScript Analysis | Identifies JavaScript files and API candidates |
| Input Discovery | Inventories forms and JavaScript inputs |
| SQL Injection Checks | Integrates SQLMap where applicable |
| XSS Detection | Detects reflected XSS patterns and integrates Dalfox where applicable |
| Network Scanning | Integrates Nmap |
| Template Scanning | Integrates Nuclei |
| TLS Assessment | Integrates testssl.sh |
| Web Application Scanning | Integrates OWASP ZAP Baseline |
| Finding Validation | Tracks evidence and verification status |
| Reporting | Generates JSON and HTML reports |

## 🧰 Supported tools

- Nmap
- Nuclei
- OWASP ZAP
- SQLMap
- Dalfox
- testssl.sh
- Docker
- ProjectDiscovery HTTPX

External tools are optional. WebGuard checks their availability and skips integrations that are unavailable or not applicable.

---

## 📦 Installation

### Requirements

- Debian or another Linux distribution
- Python 3.10+
- pip
- Python virtual environment support

### Install from source

```bash
git clone https://github.com/x001th/webguard-advanced.git
cd webguard-advanced

chmod +x scripts/*.sh
./scripts/install.sh
```

Activate the environment:

```bash
source .venv/bin/activate
```

Check the installation:

```bash
webguard doctor
```

---

# 🚀 Command Reference

WebGuard has four main commands:

| Command | Purpose |
|---|---|
| `doctor` | Check the environment and installed tools |
| `scan` | Perform a website security assessment |
| `recon` | Perform passive website reconnaissance |
| `verify` | Record independent finding verification |

Display general help:

```bash
webguard --help
```

Display help for individual commands:

```bash
webguard scan --help
webguard recon --help
webguard verify --help
```

## 1. Doctor — Environment Diagnostics

Checks whether supported security tools are installed and whether the ZAP Docker image is available.

```bash
webguard doctor
```

Checks:

- Docker
- Nmap
- Nuclei
- ProjectDiscovery HTTPX
- testssl.sh
- OWASP ZAP Docker image

**Purpose:** Identify missing dependencies before running assessments.

## 2. Recon — Passive Reconnaissance

Performs bounded, same-origin reconnaissance using HTTP GET requests.

Basic usage:

```bash
webguard recon https://authorized-target.example
```

### All available options

| Option | Default | Description |
|---|---:|---|
| `--max-pages` | 50 | Maximum pages to crawl |
| `--max-js-files` | 40 | Maximum JavaScript files |
| `--max-requests` | 100 | Maximum reconnaissance requests |
| `--timeout` | 10 | HTTP timeout in seconds |
| `--delay` | 0.25 | Delay between requests |
| `--out` | `reports/recon.json` | JSON output path |

### Example with custom limits

```bash
webguard recon https://authorized-target.example \
  --max-pages 30 \
  --max-js-files 20 \
  --max-requests 60 \
  --timeout 10 \
  --delay 0.5 \
  --out reports/my-recon.json
```

### What Recon discovers

- Website pages
- JavaScript files
- API endpoint candidates
- JavaScript input inventory
- Forms and input metadata
- Technologies
- Endpoint verification is not performed in standalone passive Recon mode

**Important:** API candidates are discovered references, not automatically confirmed live endpoints or vulnerabilities.

## 3. Scan — Website Security Assessment

The main WebGuard assessment command.

Every scan requires `--authorized`. Use it only when you own the target or have explicit permission.

### A. Passive baseline scan

```bash
webguard scan https://authorized-target.example --authorized
```

Runs:

- HTTP security baseline
- Passive reconnaissance
- TLS checks
- Finding normalization
- JSON and HTML reporting

### B. Active assessment

```bash
webguard scan https://authorized-target.example \
  --authorized \
  --active
```

Enables bounded active integrations, including applicable Nmap and Nuclei checks.

### C. Enable general Nuclei templates

```bash
webguard scan https://authorized-target.example \
  --authorized \
  --active \
  --nuclei-general
```

Enables general Nuclei templates in addition to the normal configured templates.

### D. OWASP ZAP Baseline

```bash
webguard scan https://authorized-target.example \
  --authorized \
  --zap
```

Run ZAP using sudo when Docker permissions require it:

```bash
webguard scan https://authorized-target.example \
  --authorized \
  --zap \
  --zap-sudo
```

Configure ZAP spider duration:

```bash
webguard scan https://authorized-target.example \
  --authorized \
  --zap \
  --zap-minutes 5
```

Allowed ZAP duration: 1–10 minutes.

### E. Combined assessment

```bash
webguard scan https://authorized-target.example \
  --authorized \
  --active \
  --zap
```

### Scan options reference

| Option | Default | Description |
|---|---:|---|
| `--authorized` | Required | Confirms ownership or explicit permission |
| `--active` | Off | Enables bounded active integrations |
| `--nuclei-general` | Off | Enables general Nuclei templates |
| `--zap` | Off | Runs OWASP ZAP Baseline |
| `--zap-sudo` | Off | Runs Docker through sudo for ZAP |
| `--zap-minutes` | 2 | ZAP spider duration (1–10) |
| `--max-pages` | 30 | Maximum pages |
| `--recon-max-js-files` | 40 | Maximum JavaScript files |
| `--recon-max-requests` | 100 | Maximum reconnaissance requests |
| `--delay` | 0.5 | Delay between requests |
| `--timeout` | 10 | HTTP timeout in seconds |
| `--out` | `reports` | Report output directory |

### Example with custom settings

```bash
webguard scan https://authorized-target.example \
  --authorized \
  --active \
  --max-pages 50 \
  --recon-max-js-files 40 \
  --recon-max-requests 100 \
  --timeout 15 \
  --delay 1.0 \
  --out reports/assessment
```

## 4. Verify — Finding Verification

Records independent verification results for findings in an existing WebGuard JSON report.

Basic syntax:

```bash
webguard verify REPORT.json \
  --finding NUMBER \
  --outcome OUTCOME \
  --method METHOD \
  --evidence "Verification evidence"
```

### Required options

| Option | Description |
|---|---|
| `--finding` | Finding number, starting from 1 |
| `--outcome` | `verified` or `false-positive` |
| `--method` | Verification method |
| `--evidence` | Description of actual verification evidence |

### Optional options

| Option | Description |
|---|---|
| `--independent` | Records that independent verification was performed |
| `--conclusive` | Records that the verification was conclusive |
| `--out` | Custom output directory |

### Supported verification methods

- `access-control-comparison`
- `browser-execution`
- `controlled-response-differential`
- `manual-review`

### Example

```bash
webguard verify reports/webguard-report.json \
  --finding 1 \
  --outcome verified \
  --method manual-review \
  --evidence "Manually reproduced and reviewed the behavior."
```

For a false-positive result:

```bash
webguard verify reports/webguard-report.json \
  --finding 2 \
  --outcome false-positive \
  --method manual-review \
  --evidence "Manual review confirmed the reported behavior is not exploitable."
```

Verification evidence must describe work actually performed. A scanner alert alone is not sufficient proof of a verified vulnerability.

---

## 📊 Reports

WebGuard generates timestamped reports in JSON and HTML formats.

Default location:

```text
reports/
```

Reports include:

- Target information
- Scan statistics
- Security findings
- Severity and confidence
- Finding status
- Evidence and detection sources
- Passive reconnaissance results
- External tool execution statuses

Tool execution statuses include:

- Completed
- Skipped
- Failed
- Timed out

Use `--out` to select another output directory.

---

## 🧪 Local Training Lab

You can use OWASP Juice Shop as a local training target.

Start Juice Shop:

```bash
docker run --rm -d \
  --name juice-shop \
  -p 127.0.0.1:3000:3000 \
  bkimminich/juice-shop
```

Run passive assessment:

```bash
webguard scan http://127.0.0.1:3000 --authorized
```

Run active assessment:

```bash
webguard scan http://127.0.0.1:3000 \
  --authorized \
  --active
```

Stop Juice Shop:

```bash
docker stop juice-shop
```

Keep the training lab bound to localhost. Do not expose it to the public internet.

---

## 🔐 Safety Model

WebGuard is designed for authorized security assessments.

- Every `scan` requires explicit `--authorized` confirmation.
- Reconnaissance is bounded and same-origin.
- Passive reconnaissance uses GET requests and does not submit forms.
- Active integrations are optional and bounded.
- WebGuard does not attempt authentication bypasses.
- Findings are not automatically confirmed vulnerabilities.
- Manual review and independent verification are important.

Only test systems you own or have explicit permission to assess.

## ⚠️ Limitations

- Coverage depends on installed tools, versions, templates, and target behavior.
- Authenticated testing is not included.
- Deep business-logic testing is not included.
- Source-code analysis is not included.
- JavaScript-heavy applications may expose routes that the bounded crawler cannot discover.
- Findings require human review and appropriate verification.

WebGuard is an assessment aid, not a certification or guarantee that a website is secure.

---

## 🛠️ Development and Testing

Run the test suite:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Check the project installation:

```bash
webguard doctor
```

---

## 📄 License

WebGuard Advanced is released under the [MIT License](LICENSE).

---

<p align="center">
  **WebGuard Advanced 4.0.1**
  <br/>
  Built for authorized security assessment and learning.
</p>
