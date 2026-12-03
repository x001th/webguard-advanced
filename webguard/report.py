
import json
import html
from pathlib import Path
from datetime import datetime
from .models import SEVERITY_ORDER
from . import __version__


def _render_recon_html(recon_data):
    if not recon_data:
        return ""

    statistics = recon_data.get("statistics") or {}
    access = recon_data.get("access") or {}
    status_counts = access.get("http_status_counts") or {}
    inputs = recon_data.get("javascript_input_inventory") or []
    apis = recon_data.get("api_inventory") or []

    def render_items(items):
        if not isinstance(items, list) or not items:
            return "<p>None discovered.</p>"

        rendered = []
        for item in items:
            serialized = json.dumps(
                item, ensure_ascii=False, indent=2, default=str
            )
            rendered.append(
                "<pre>" + html.escape(serialized) + "</pre>"
            )
        return "\\n".join(rendered)

    access_rows = [
        ("Status", access.get("status", "Unknown")),
        ("Successful pages", access.get("successful_pages", 0)),
        ("Forbidden pages", access.get("forbidden_pages", 0)),
        ("Error pages", access.get("error_pages", 0)),
        (
            "HTTP status counts",
            ", ".join(
                f"{code}: {count}"
                for code, count in sorted(status_counts.items())
            ) or "None",
        ),
    ]

    access_html = (
        '<h3>Access Status</h3>'
        '<div class="wrap"><table><tbody>'
        + "".join(
            "<tr><th>{}</th><td>{}</td></tr>".format(
                html.escape(str(label)),
                html.escape(str(value)),
            )
            for label, value in access_rows
        )
        + '</tbody></table></div>'
    )

    stats_html = (
        "<p>Pages: {} · JavaScript files: {} · API candidates: {}"
        " · JavaScript inputs: {} · Forms: {} · Requests: {}</p>"
    ).format(
        html.escape(str(statistics.get("pages", 0))),
        html.escape(str(statistics.get("javascript_files", 0))),
        html.escape(str(statistics.get("api_candidates", 0))),
        html.escape(str(statistics.get("javascript_inputs", 0))),
        html.escape(str(statistics.get("forms", 0))),
        html.escape(str(statistics.get("requests", 0))),
    )

    return (
        '<section id="recon">'
        '<h2>Recon Results</h2>'
        + access_html
        + stats_html
        + '<h3>JavaScript Input Inventory</h3>'
        + render_items(inputs)
        + '<h3>API Inventory</h3>'
        + render_items(apis)
        + '</section>'
    )


def _render_execution_html(stats, tool_status):
    statuses = tool_status or {}
    counts = {
        "Completed": 0,
        "Skipped": 0,
        "Failed": 0,
        "Timed out": 0,
        "Running": 0,
    }

    for info in statuses.values():
        status = info.get("status", "Unknown")
        counts[status] = counts.get(status, 0) + 1

    duration = stats.get("duration_seconds")
    duration_text = (
        f"{duration:.2f} seconds"
        if isinstance(duration, (int, float))
        else "Unavailable"
    )

    rows = []
    for name, info in statuses.items():
        status = info.get("status", "Unknown")
        detail = info.get("detail", "")
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(name)),
                html.escape(str(status)),
                html.escape(str(detail)),
            )
        )

    summary = " · ".join(
        f"{name}: {count}" for name, count in counts.items()
    )

    return (
        '<section id="execution">'
        '<h2>Execution Summary</h2>'
        f'<p>Duration: <b>{html.escape(duration_text)}</b>'
        f' · Progress: {stats.get("progress_percent", 100)}%</p>'
        f'<p>{html.escape(summary)}</p>'
        '<div class="wrap"><table><thead><tr>'
        '<th>Tool</th><th>Status</th><th>Details</th>'
        '</tr></thead><tbody>'
        + ("".join(rows) if rows else
           '<tr><td colspan="3">No tool status data available.</td></tr>')
        + '</tbody></table></div></section>'
    )


def write_reports(target, findings, stats, outdir="reports", recon_data=None, tool_status=None):
    d = Path(outdir)
    d.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    tool_status = tool_status or {}
    status_counts = {}
    for info in tool_status.values():
        status = info.get("status", "Unknown")
        status_counts[status] = status_counts.get(status, 0) + 1

    payload = {
        "tool": "WebGuard Advanced",
        "version": __version__,
        "target": target,
        "generated_at": datetime.now().astimezone().isoformat(),
        "statistics": stats,
        "execution": {
            "duration_seconds": stats.get("duration_seconds"),
            "progress_percent": stats.get("progress_percent", 100),
            "tool_status": tool_status,
            "tool_summary": status_counts,
        },
        "recon": recon_data,
        "findings": [f.to_dict() for f in findings],
        "notice": (
            "Automated results require human review; "
            "scanner alerts are not proof of exploitability."
        ),
    }

    jp = d / f"webguard-{stamp}.json"
    hp = d / f"webguard-{stamp}.html"

    jp.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    rows = []

    for f in findings:
        sources = ", ".join(f.sources or [f.source])

        match_details = []
        for match in f.matches or []:
            source = match.get("source", "Unknown")
            template = match.get("template_id") or "-"
            matcher = match.get("matcher_name") or "-"

            match_details.append(
                f"[{source}] Template: {template} | Matcher: {matcher}"
            )

        matches_html = "\n".join(match_details) if match_details else "-"

        rows.append(
            "<tr>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td><pre>{}</pre></td>"
            "<td><pre>{}</pre></td>"
            "<td><pre>{}</pre></td>"
            "<td>{}</td>"
            "<td><pre>{}</pre></td>"
            "</tr>".format(
                html.escape(f.severity.upper()),
                html.escape(f.confidence),
                html.escape(f.status),
                html.escape(f.title),
                html.escape(f.validation_reason),
                html.escape(sources),
                html.escape(matches_html),
                html.escape(f.url + "\n" + f.evidence),
                html.escape(f.remediation),
                html.escape(json.dumps(
                    f.verification or {},
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                )),
            )
        )

    page = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>WebGuard Advanced Report</title>
<style>
body {{
    font: 15px system-ui;
    background: #10131b;
    color: #e8eaf0;
    margin: 32px;
}}
h1 {{ color: #9bb7ff; }}
small {{ color: #aab2c5; }}
.wrap {{ overflow-x: auto; }}
table {{
    border-collapse: collapse;
    width: 100%;
    background: #191e2a;
}}
th, td {{
    padding: 12px;
    border-bottom: 1px solid #30394b;
    text-align: left;
    vertical-align: top;
}}
th {{ background: #242c3b; }}
pre {{
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    max-width: 420px;
    color: #c9d5ee;
    margin: 0;
}}
</style>
</head>
<body>
<h1>WebGuard Advanced</h1>
<p>Target: <b>{}</b></p>
<p>
Pages: {} · Forms: {} · JavaScript references: {} · Findings: {}
<br>
Input parameters: {} total · GET: {} · POST: {}
</p>
{}
<p>
<small>
Automated results require human review.
A scanner alert is not proof of exploitability.
</small>
</p>
{}
<div class="wrap">
<table>
<thead>
<tr>
<th>Severity</th>
<th>Confidence</th>
<th>Status</th>
<th>Finding</th>
<th>Validation Reason</th>
<th>Sources</th>
<th>Nuclei Matches</th>
<th>Location / Evidence</th>
<th>Remediation</th>\n<th>Verification Evidence</th>
</tr>
</thead>
<tbody>{}</tbody>
</table>
</div>
</body>
</html>
""".format(
        html.escape(target),
        stats.get("pages", 0),
        stats.get("forms", 0),
        stats.get("js_files", 0),
        len(findings),
        stats.get("inputs", 0),
        stats.get("get_parameters", 0),
        stats.get("post_parameters", 0),
        _render_execution_html(stats, tool_status),
        _render_recon_html(recon_data),
        "".join(rows),
    )

    hp.write_text(page, encoding="utf-8")

    return jp, hp
