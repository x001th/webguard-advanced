"""
Conservative finding classification and verification evidence tracking.
Scanner alerts alone are never automatically confirmed.
"""

from datetime import datetime, timezone


DETECTION_CATEGORIES = {
    "network-service",
    "external-assessment",
    "tool-error",
}

TECHNOLOGY_TEMPLATES = {
    "fingerprinthub-web-fingerprints",
    "tech-detect",
    "owasp-juice-shop-detect",
    "angular-production-bundle-detect",
}

INFORMATIONAL_ZAP_ALERTS = {
    "modern web application",
    "storable and cacheable content",
    "storable but non-cacheable content",
}

VERIFICATION_METHODS = {
    "controlled-response-differential",
    "browser-execution",
    "access-control-comparison",
    "manual-review",
}


def classify_finding(finding):
    # Never downgrade a previously recorded conclusive outcome.
    if finding.status in {"verified", "false-positive"}:
        return finding.status, finding.validation_reason

    category = (finding.category or "").strip().lower()
    template_id = (finding.template_id or "").strip().lower()
    title = (finding.title or "").strip().lower()

    if category == "technology-detection":
        return (
            "detection",
            "Technology fingerprint only; it does not prove a vulnerability.",
        )

    if template_id in TECHNOLOGY_TEMPLATES:
        return (
            "detection",
            "Known technology or application detection template; no vulnerability is established.",
        )

    if category in DETECTION_CATEGORIES:
        return (
            "detection",
            "Informational or operational result; not classified as a vulnerability.",
        )

    if title in INFORMATIONAL_ZAP_ALERTS:
        return (
            "detection",
            "Informational ZAP observation; it does not establish a security vulnerability.",
        )

    return (
        "potential",
        "Security finding requires manual or independent verification.",
    )


def record_verification(
    finding,
    *,
    outcome,
    method,
    evidence,
    independent=False,
    conclusive=False,
):
    """
    Record an externally performed verification result.

    This function does not perform network requests or verify vulnerabilities.
    It only accepts sufficiently documented verification results.
    """
    outcome = str(outcome).strip().lower()
    method = str(method).strip().lower()
    evidence = str(evidence).strip()

    if outcome not in {"verified", "false-positive"}:
        return False

    if method not in VERIFICATION_METHODS:
        return False

    if not evidence or not conclusive:
        return False

    if len(evidence) < 20:
        return False

    if outcome == "verified":
        if not independent:
            return False

        # Scanner output alone is not independent verification.
        if method == "manual-review" and not evidence.strip():
            return False

        if finding.status == "false-positive":
            return False

    if outcome == "false-positive" and finding.status == "verified":
        return False

    finding.verification = {
        "outcome": outcome,
        "method": method,
        "evidence": evidence[:1200],
        "independent": str(bool(independent)).lower(),
        "conclusive": "true",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    finding.status = outcome
    finding.validation_reason = (
        f"{outcome.replace('-', ' ').title()} using {method}; "
        "documented conclusive evidence recorded."
    )
    return True


def validate_findings(findings):
    for finding in findings:
        status, reason = classify_finding(finding)
        finding.status = status
        finding.validation_reason = reason

    return findings
