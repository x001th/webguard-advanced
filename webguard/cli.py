import time
import argparse, json, shutil, sys
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
import subprocess
from rich.table import Table
from rich.progress import (Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn, TimeRemainingColumn)
from . import __version__
from .scope import normalize_target, host_of, is_local_host
from .engine import Scanner
from .config import ScanConfig
from .report import write_reports
from .validation import validate_findings, record_verification, VERIFICATION_METHODS
from .models import Finding
from .zap import run_zap_baseline
from .recon import ReconEngine

console = Console()

def doctor():
    console.print(
        Panel.fit(
            f"[bold cyan]WebGuard Advanced {__version__}[/]\n"
            "Environment diagnostics",
            border_style="cyan"
        )
    )

    tools = [
        ("Docker", "docker"),
        ("Nmap", "nmap"),
        ("Nuclei", "nuclei"),
        ("ProjectDiscovery HTTPX", "httpx"),
        ("testssl.sh", "testssl.sh"),
    ]

    table = Table("Tool", "Status", "Path")

    for name, command in tools:
        path = shutil.which(command)

        table.add_row(
            name,
            "[green]FOUND[/]" if path else "[yellow]MISSING[/]",
            path or "-"
        )

    console.print(table)

    docker = shutil.which("docker")

    if docker:
        result = subprocess.run(
    [
        shutil.which("sudo") or "sudo",
        docker, "image", "inspect",
        "ghcr.io/zaproxy/zaproxy:stable"
    ],
    capture_output=True,
    text=True
)

        status = (
            "[green]AVAILABLE[/]"
            if result.returncode == 0
            else "[yellow]NOT DOWNLOADED[/]"
        )

        console.print(f"OWASP ZAP Docker Image: {status}")

    console.print(
        "[dim]ZAP runs through Docker. "
        "Missing optional tools are skipped.[/]"
    )

def _scan_mode_label(args):
    if args.active and args.zap:
        return "ACTIVE + ZAP BASELINE (authorized)"
    if args.active:
        return "ACTIVE (authorized)"
    if args.zap:
        return "PASSIVE + ZAP BASELINE (authorized)"
    return "PASSIVE BASELINE"


def _recon_completion_label(args):
    if args.active:
        return "Active Recon completed (including endpoint verification)"
    return "Passive Recon completed"


def scan(args):
    scan_started = time.monotonic()

    if not args.authorized:
        console.print("[red]Refusing to scan: add --authorized only if you own the target or have explicit permission.[/]")
        return 2
    try:
        target = normalize_target(args.target)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        return 2
    if args.active and not args.authorized:
        console.print("[red]Active checks require explicit authorization.[/]")
        return 2
    host = host_of(target)
    console.print(Panel.fit(f"[bold cyan]WEBGUARD ADVANCED 4.0.1[/]\nTarget: {target}\nMode: {_scan_mode_label(args)}",
                            border_style="cyan"))
    config = ScanConfig(
        max_pages=args.max_pages,
        delay=args.delay,
        timeout=args.timeout,
        nuclei_general_enabled=args.nuclei_general,
    )
    scanner = Scanner(target, config=config)
    recon_data = None
    total_stages = 6

    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TextColumn("Elapsed:"),
        TimeElapsedColumn(),
        TextColumn("ETA:"),
        TimeRemainingColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Starting assessment...", total=total_stages)

        def stage_done(label):
            progress.update(task, description=label, advance=1)

        def tool_progress(name, status, detail=""):
            suffix = f" — {detail}" if detail else ""
            progress.update(
                task,
                description=f"External tools: {name} — {status}{suffix}",
            )

        scanner.progress_callback = tool_progress

        progress.update(task, description="HTTP baseline...")
        scanner.baseline(active=args.active)
        stage_done("HTTP baseline completed")

        progress.update(task, description="Passive GET-only Recon...")
        try:
            recon_engine = ReconEngine(
                target=target,
                max_pages=args.max_pages,
                max_js_files=args.recon_max_js_files,
                max_requests=args.recon_max_requests,
                timeout=args.timeout,
                delay=args.delay,
                verify_endpoints=args.active,
            )
            recon_engine.run()
            recon_data = recon_engine.results()
            console.print(f"[green]{_recon_completion_label(args)}[/]")
        except Exception as exc:
            console.print(f"[yellow]Recon warning: {exc}[/]")
        stage_done("Recon stage completed")

        progress.update(task, description="TLS checks...")
        scanner.tls_check()
        stage_done("TLS checks completed")

        progress.update(
            task,
            description="External tools..." if args.active
            else "Active external tools skipped",
        )
        scanner.run_external(active=args.active, recon_data=recon_data)
        stage_done("External tools stage completed")

        if args.zap:
            progress.update(task, description="OWASP ZAP baseline...")
            try:
                zap_findings, zap_json, zap_html, zap_code = run_zap_baseline(
                    target,
                    outdir=args.out,
                    minutes=args.zap_minutes,
                    use_sudo=args.zap_sudo,
                )
                scanner.findings.extend(zap_findings)
                console.print(
                    f"[green]ZAP completed[/] "
                    f"Findings: {len(zap_findings)} | Exit: {zap_code}"
                )
                console.print(f"ZAP JSON: {zap_json}")
                if zap_html.exists():
                    console.print(f"ZAP HTML: {zap_html}")
            except RuntimeError as e:
                console.print(f"[red]ZAP integration failed: {e}[/]")
                return 1
        else:
            progress.update(task, description="ZAP skipped")
        stage_done("ZAP stage completed")

        progress.update(task, description="Normalizing findings and writing reports...")
        findings = scanner.deduplicated()
        findings = validate_findings(findings)
        get_parameters = sum(item["method"] == "GET" for item in scanner.inputs)
        post_parameters = sum(item["method"] == "POST" for item in scanner.inputs)

        stats = {
            "pages": len(scanner.pages),
            "forms": scanner.forms,
            "js_files": len(scanner.js_files),
            "inputs": len(scanner.inputs),
            "get_parameters": get_parameters,
            "post_parameters": post_parameters,
            "findings": len(findings),
            "mode": "active" if args.active else "passive",
            "duration_seconds": round(time.monotonic() - scan_started, 2),
            "progress_percent": 100,
        }
        jp, hp = write_reports(
            target,
            findings,
            stats,
            args.out,
            recon_data=recon_data,
            tool_status=dict(scanner.tool_status),
        )
        stage_done("Assessment and reports completed")

    tool_table = Table(title="External tool status")
    tool_table.add_column("Tool")
    tool_table.add_column("Status")
    tool_table.add_column("Details")

    for name, info in scanner.tool_status.items():
        status = info["status"]
        color = {
            "Completed": "green",
            "Running": "yellow",
            "Timed out": "red",
            "Failed": "red",
            "Skipped": "dim",
        }.get(status, "white")
        tool_table.add_row(
            name,
            f"[{color}]{status}[/]",
            info.get("detail", ""),
        )

    if scanner.tool_status:
        console.print(tool_table)

    table = Table(title="Assessment findings")
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("Confidence")
    table.add_column("Status")
    table.add_column("Sources")

    for f in findings:
        color = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "cyan",
            "info": "dim",
        }.get(f.severity, "white")

        sources = ", ".join(f.sources or [f.source])

        table.add_row(
            f"[{color}]{f.severity.upper()}[/]",
            f.title,
            f.confidence,
            f.status,
            sources,
        )

    console.print(table)
    console.print(
        f"\\n[green]Completed[/]\\n"
        f"Pages: {stats['pages']} | "
        f"Forms: {stats['forms']} | "
        f"JavaScript: {stats['js_files']} | "
        f"Inputs: {stats['inputs']} "
        f"(GET: {stats['get_parameters']}, POST: {stats['post_parameters']}) | "
        f"Findings: {len(findings)}"
    )
    console.print(f"HTML report: [bold]{hp}[/]\nJSON report: [bold]{jp}[/]")
    console.print("[dim]Review all evidence manually. Findings are not automatically confirmed vulnerabilities.[/]")
    return 0


def verify_report(args):
    source = Path(args.report).expanduser()

    if not source.is_file():
        console.print(f"[red]Report not found:[/] {source}")
        return 2

    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
        raw_findings = payload.get("findings")
        if not isinstance(raw_findings, list):
            raise ValueError("Report does not contain a findings list.")

        if args.finding < 1 or args.finding > len(raw_findings):
            raise ValueError(
                f"Finding index must be between 1 and {len(raw_findings)}."
            )

        findings = [Finding(**item) for item in raw_findings]
        selected = findings[args.finding - 1]

        accepted = record_verification(
            selected,
            outcome=args.outcome,
            method=args.method,
            evidence=args.evidence,
            independent=args.independent,
            conclusive=args.conclusive,
        )

        if not accepted:
            console.print(
                "[red]Verification rejected.[/] Check the outcome, method, "
                "evidence length (minimum 20 characters), and required flags."
            )
            return 2

        output_dir = (
            Path(args.out).expanduser()
            if args.out
            else source.parent / "verified-reports"
        )

        json_path, html_path = write_reports(
            target=payload.get("target", ""),
            findings=findings,
            stats=payload.get("statistics") or {},
            outdir=output_dir,
            recon_data=payload.get("recon"),
        )

        console.print(
            f"[green]Finding #{args.finding} updated:[/] "
            f"{selected.title} -> {selected.status}"
        )
        console.print(f"JSON report: {json_path}")
        console.print(f"HTML report: {html_path}")
        console.print(
            "[yellow]Reminder:[/] Evidence and independence are user-supplied "
            "assertions; WebGuard does not independently prove them."
        )
        return 0

    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        console.print(f"[red]Verification error:[/] {exc}")
        return 2


def recon(args):
    try:
        engine = ReconEngine(
            target=args.target,
            max_pages=args.max_pages,
            max_js_files=args.max_js_files,
            max_requests=args.max_requests,
            timeout=args.timeout,
            delay=args.delay,
        )

        console.print(
            Panel.fit(
                f"[bold cyan]WEBGUARD RECON 4.0.1[/]\\n"
                f"Target: {engine.target}\\n"
                "Mode: PASSIVE GET-ONLY RECON",
                border_style="cyan",
            )
        )

        with Progress(
            SpinnerColumn(),
            TextColumn("{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task(
                "Discovering pages, JavaScript and API endpoints...",
                total=None,
            )
            engine.run()
            progress.update(task, description="Recon completed")

        data = engine.results()

        output = Path(args.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(data, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        stats = data["statistics"]

        table = Table(title="Recon Statistics")
        table.add_column("Metric")
        table.add_column("Count", justify="right")

        for name, value in stats.items():
            table.add_row(name.replace("_", " ").title(), str(value))

        console.print(table)

        pages_table = Table(title="Discovered Pages")
        pages_table.add_column("Status")
        pages_table.add_column("URL")
        pages_table.add_column("Content-Type")

        for page in data["pages"]:
            pages_table.add_row(
                str(page["status"]),
                page["url"],
                page["content_type"][:60],
            )

        console.print(pages_table)

        api_table = Table(title="API Inventory")
        api_table.add_column("Category")
        api_table.add_column("Endpoint")

        for item in data["api_inventory"]:
            api_table.add_row(item["category"], item["url"])

        console.print(api_table)

        verification_table = Table(title="Endpoint Verification")
        verification_table.add_column("HTTP Status")
        verification_table.add_column("Result")
        verification_table.add_column("Response Time")
        verification_table.add_column("Endpoint")

        for item in data["endpoint_verification"]:
            elapsed = item["response_time_seconds"]
            elapsed_text = (
                f"{elapsed * 1000:.0f} ms"
                if elapsed is not None else "-"
            )

            verification_table.add_row(
                str(item["status"] or "-"),
                item["result"],
                elapsed_text,
                item["url"],
            )

        console.print(verification_table)

        if data["technologies"]:
            console.print("\\n[bold]Technologies:[/]")
            for technology in data["technologies"]:
                console.print(f"  • {technology}")

        if data["errors"]:
            console.print("\\n[yellow]Recon errors:[/]")
            for error in data["errors"]:
                console.print(f"  • {error}")

        console.print(f"\\n[green]JSON report saved:[/] {output}")
        console.print(
            "[dim]API candidates are discovered references, "
            "not confirmed live endpoints or vulnerabilities.[/]"
        )

        return 0

    except Exception as exc:
        console.print(f"[red]Recon failed: {exc}[/]")
        return 1


def main():
    p = argparse.ArgumentParser(prog="webguard", description="Authorized website security assessment orchestrator")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="Check installed security tools")

    v = sub.add_parser("verify", help="Record independent finding verification")
    v.add_argument("report", help="Existing WebGuard JSON report")
    v.add_argument("--finding", type=int, required=True, help="1-based finding number")
    v.add_argument("--outcome", choices=("verified", "false-positive"), required=True)
    v.add_argument("--method", choices=sorted(VERIFICATION_METHODS), required=True)
    v.add_argument("--evidence", required=True, help="Document the actual verification evidence")
    v.add_argument("--independent", action="store_true")
    v.add_argument("--conclusive", action="store_true")
    v.add_argument("--out", help="Output directory (default: REPORT_DIR/verified-reports)")

    r = sub.add_parser("recon", help="Run passive GET-only website reconnaissance")
    r.add_argument("target")
    r.add_argument("--max-pages", type=int, default=50)
    r.add_argument("--max-js-files", type=int, default=40)
    r.add_argument("--max-requests", type=int, default=100)
    r.add_argument("--timeout", type=int, default=10)
    r.add_argument("--delay", type=float, default=0.25)
    r.add_argument("--out", default="reports/recon.json")

    s = sub.add_parser("scan", help="Run an authorized bounded website assessment")
    s.add_argument("target")
    s.add_argument("--authorized", action="store_true", help="Confirm ownership or explicit permission")
    s.add_argument("--active", action="store_true", help="Enable bounded Nuclei/Nmap/testssl integrations")
    s.add_argument("--nuclei-general", action="store_true", help="Enable general Nuclei templates during active scans")
    s.add_argument("--zap", action="store_true", help="Run OWASP ZAP baseline using Docker")
    s.add_argument("--zap-sudo", action="store_true", help="Run Docker through sudo for ZAP")
    s.add_argument("--zap-minutes", type=int, default=2, help="ZAP spider duration in minutes (1..10)")
    s.add_argument("--max-pages", type=int, default=30)
    s.add_argument("--recon-max-js-files", type=int, default=40)
    s.add_argument("--recon-max-requests", type=int, default=100)
    s.add_argument("--delay", type=float, default=0.5)
    s.add_argument("--timeout", type=int, default=10)
    s.add_argument("--out", default="reports")
    args = p.parse_args()
    if args.cmd == "doctor":
        doctor()
        return 0

    if args.cmd == "verify":
        return verify_report(args)

    if args.cmd == "recon":
        if (
            not 1 <= args.max_pages <= 500
            or not 0 <= args.max_js_files <= 200
            or not 1 <= args.max_requests <= 1000
            or args.delay < 0
            or args.timeout < 1
        ):
            console.print("[red]Invalid Recon limits.[/]")
            return 2
        return recon(args)

    if (
        args.max_pages < 1 or args.max_pages > 500
        or not 0 <= args.recon_max_js_files <= 200
        or not 1 <= args.recon_max_requests <= 1000
        or args.delay < 0 or args.timeout < 1
    ):
        console.print("[red]Invalid limits. max-pages must be 1..500; delay >= 0; timeout >= 1.[/]")
        return 2
    if args.zap_minutes < 1 or args.zap_minutes > 10:
        console.print("[red]ZAP minutes must be between 1 and 10.[/]")
        return 2
    if args.zap_sudo and not args.zap:
        console.print("[red]--zap-sudo requires --zap.[/]")
        return 2
    return scan(args)

if __name__ == "__main__":
    sys.exit(main())
