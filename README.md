# WebGuard Advanced 4.0.1

**Authorized Website Security Assessment Orchestrator**

WebGuard Advanced is a bounded website security assessment tool for Debian/Linux. It combines passive reconnaissance, security baseline checks, selected external security tools, finding validation workflows, and JSON/HTML reporting.

## Features

- Passive HTTP security baseline checks.
- Same-origin, bounded website reconnaissance.
- JavaScript file discovery and API candidate inventory.
- JavaScript input and form inventory.
- Optional integrations with Nmap, Nuclei, testssl.sh, SQLMap, Dalfox, and OWASP ZAP where applicable and available.
- Finding normalization, deduplication, evidence tracking, and conservative validation statuses.
- Independent finding verification workflow.
- Live scan progress, elapsed time, estimated remaining time, and tool execution statuses.
- Timestamped JSON and self-contained HTML reports.
- Sensitive values are not stored or printed; only their type and location are recorded.

## Safety model

- Every `scan` requires `--authorized` to confirm ownership or explicit permission.
- Default scan mode performs baseline checks and passive reconnaissance.
- `--active` enables bounded active integrations.
- `--nuclei-general` opts into general Nuclei templates during active scans.
- `--zap` separately enables OWASP ZAP Baseline through Docker.
- Reconnaissance uses bounded, same-origin GET requests. It does not submit forms.
- WebGuard does not exploit vulnerabilities or attempt authentication bypasses.
- Findings marked as `potential` or `detection` are not automatically confirmed vulnerabilities. Manual verification is required.
- Only assess systems within your authorized scope.

## Requirements

- Debian/Linux
- Python 3.10 or newer
- pip and Python venv support

External tools are optional and depend on the checks you want to run:

- Nmap
- Nuclei
- testssl.sh
- Docker (for OWASP ZAP)
- SQLMap and Dalfox (where applicable)

## Installation

From the extracted project directory:

```bash
chmod +x scripts/*.sh
./scripts/install.sh
```

Activate the environment:

```bash
source .venv/bin/activate
```

Alternatively, install manually:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

## Check installation

Check available security tools:

```bash
webguard doctor
```

Display command help:

```bash
webguard --help
webguard scan --help
webguard recon --help
webguard verify --help
```

## Usage

### 1. Passive authorized assessment

```bash
webguard scan https://your-authorized-site.example --authorized
```

This runs the baseline assessment and passive reconnaissance without enabling the active integrations.

### 2. Passive reconnaissance

```bash
webguard recon https://your-authorized-site.example
```

Optional limits:

```bash
webguard recon https://your-authorized-site.example \
  --max-pages 30 \
  --max-js-files 20 \
  --max-requests 60 \
  --timeout 10 \
  --delay 0.5
```

Reconnaissance is bounded and uses same-origin GET requests.

### 3. Active assessment

Only use this mode against explicitly authorized targets:

```bash
webguard scan https://your-authorized-lab.example \
  --authorized --active
```

Enable general Nuclei templates as an additional option:

```bash
webguard scan https://your-authorized-lab.example \
  --authorized --active --nuclei-general
```

### 4. OWASP ZAP Baseline

Run ZAP separately:

```bash
webguard scan https://your-authorized-lab.example \
  --authorized --zap
```

If Docker socket permissions require sudo:

```bash
webguard scan https://your-authorized-lab.example \
  --authorized --zap --zap-sudo
```

The ZAP spider duration can be configured from 1 to 10 minutes:

```bash
webguard scan https://your-authorized-lab.example \
  --authorized --zap --zap-minutes 5
```

### 5. Combined assessment

```bash
webguard scan https://your-authorized-lab.example \
  --authorized --active --zap
```

### 6. Independent finding verification

Verification uses an existing WebGuard JSON report:

```bash
webguard verify reports/your-report.json \
  --finding 1 \
  --outcome verified \
  --method manual-review \
  --evidence "Describe the actual verification evidence"
```

Supported outcomes:

- `verified`
- `false-positive`

Supported methods:

- `access-control-comparison`
- `browser-execution`
- `controlled-response-differential`
- `manual-review`

Only record verification that you actually performed. Do not mark a finding verified based only on the original scanner alert.

## Reports and execution status

Reports are saved under `reports/` by default.

Each scan produces:

- JSON report containing structured findings, reconnaissance data, and execution information.
- HTML report containing a readable summary and findings.
- Execution summary with duration, progress percentage, and external tool statuses.

Tool statuses include completed, skipped, failed, and timed out where applicable.

Use `--out` to select another output directory.

## Local training lab

OWASP Juice Shop can be used as a local training target:

```bash
docker run --rm -d --name juice-shop \
  -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Run a passive assessment:

```bash
webguard scan http://127.0.0.1:3000 \
  --authorized
```

Run an active assessment:

```bash
webguard scan http://127.0.0.1:3000 \
  --authorized --active
```

Stop the lab:

```bash
docker stop juice-shop
```

Do not expose the lab port to the public internet.

## Important limitations

- Coverage depends on installed tools, versions, templates, target behavior, and configured scope.
- Authenticated testing, deep business-logic testing, and source-code analysis are not included.
- JavaScript-heavy applications may expose routes that the bounded crawler cannot discover.
- Scanner findings require human review and appropriate verification.
- WebGuard is an assessment aid, not a certification or guarantee that a website is secure.

## License

WebGuard Advanced is licensed under the MIT License. See [LICENSE](LICENSE) for details.
