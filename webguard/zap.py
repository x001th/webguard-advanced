import html
import json
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

from .models import Finding


ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"

RISK_MAP = {
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "info",
}

CONFIDENCE_MAP = {
    "3": "high",
    "2": "medium",
    "1": "low",
}


def clean_text(value, limit=4000):
    """Convert ZAP HTML descriptions into safe plain text."""
    value = re.sub(r"<[^>]+>", " ", str(value or ""))
    value = html.unescape(value)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:limit]


def parse_zap_report(report_path, target):
    """Convert a ZAP JSON report into WebGuard Finding objects."""
    path = Path(report_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []

    zap_header_matchers = {
        "10038-1": "content-security-policy",
        "90004-2": "cross-origin-embedder-policy",
        "90004-3": "cross-origin-opener-policy",
    }

    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            risk_code = str(alert.get("riskcode", "0"))
            confidence_code = str(alert.get("confidence", "1"))

            severity = RISK_MAP.get(risk_code, "info")
            confidence = CONFIDENCE_MAP.get(confidence_code, "low")

            instances = alert.get("instances") or []
            location = target

            if instances:
                location = instances[0].get("uri") or target

            title = clean_text(
                alert.get("alert") or alert.get("name") or "ZAP alert",
                300,
            )

            description = clean_text(
                alert.get("desc") or "OWASP ZAP reported an alert."
            )

            remediation = clean_text(
                alert.get("solution")
                or "Review the alert and validate the recommended remediation."
            )

            evidence = (
                f"ZAP plugin: {alert.get('pluginid', 'unknown')}; "
                f"Alert reference: {alert.get('alertRef', 'unknown')}; "
                f"Risk: {alert.get('riskdesc', severity)}; "
                f"Instances: {alert.get('count', len(instances))}. "
                "Validate the affected endpoint manually."
            )

            matcher_name = zap_header_matchers.get(
                str(alert.get("alertRef") or ""),
                "",
            )

            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    confidence=confidence,
                    category="web-security",
                    url=location,
                    description=description,
                    evidence=evidence[:1200],
                    remediation=remediation,
                    source="OWASP ZAP",
                    cwe=str(alert.get("cweid") or ""),
                    matcher_name=matcher_name,
                )
            )

    return findings

def run_zap_baseline(target, outdir="reports", minutes=2, use_sudo=False):
    """Run the official ZAP baseline scan through Docker."""
    docker = shutil.which("docker")

    if use_sudo:
        sudo = shutil.which("sudo")
        if not sudo:
            raise RuntimeError("sudo was requested but is not installed.")
        docker_command = [sudo, "docker"]
    else:
        if not docker:
            raise RuntimeError(
                "Docker was not found. Install Docker or use --zap-sudo "
                "if Docker is installed but requires sudo."
            )
        docker_command = [docker]

    output_dir = Path(outdir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    json_name = f"zap-{stamp}.json"
    html_name = f"zap-{stamp}.html"

    command = docker_command + [
        "run", "--rm",
        "--network", "host",
        "-v", f"{output_dir}:/zap/wrk/:rw",
        ZAP_IMAGE,
        "zap-baseline.py",
        "-t", target,
        "-m", str(minutes),
        "-T", "10",
        "-J", json_name,
        "-r", html_name,
        "-I",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=900,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("ZAP exceeded the 15-minute execution limit.") from exc

    json_path = output_dir / json_name
    html_path = output_dir / html_name

    if not json_path.is_file():
        details = (result.stderr or result.stdout or "No Docker output")[-1800:]
        raise RuntimeError(
            f"ZAP did not produce its JSON report. "
            f"Exit code: {result.returncode}. Details: {details}"
        )

    findings = parse_zap_report(json_path, target)

    return findings, json_path, html_path, result.returncode
