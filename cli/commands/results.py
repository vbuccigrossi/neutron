"""
Results viewing and export commands.
"""

import click
import json
import os
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from cli.utils.output import format_severity
from cli.utils.session import SessionManager
from cli.utils.export import HTMLExporter, JSONExporter, CSVExporter, SARIFExporter

console = Console()


@click.group()
def results():
    """
    📊 View, filter, and export analysis results.

    Manage scan results with filtering, sorting, and multiple export formats.
    Results from the most recent scan are automatically loaded, or you can
    load a specific session.
    """
    pass


@results.command()
@click.option('--session', '-s', help='Session name to load')
@click.option('--severity', type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
              help='Filter by minimum severity')
@click.option('--type', '-t', help='Filter by vulnerability type')
@click.option('--sort-by', type=click.Choice(['severity', 'type', 'function']),
              default='severity', help='Sort results by field')
@click.option('--limit', '-n', type=int, help='Limit number of results shown')
@click.option('--json-output', is_flag=True, help='Output as JSON instead of table')
def show(session, severity, type, sort_by, limit, json_output):
    """
    Display analysis results in a formatted table.

    Shows findings from the most recent scan or a specific saved session.
    Results can be filtered, sorted, and limited for easier review.

    \b
    Examples:
      neutron results show
      neutron results show --severity HIGH
      neutron results show --session my_scan --type buffer_overflow
      neutron results show --sort-by type --limit 10
    """
    # Load session
    session_mgr = SessionManager()

    if session:
        result_data = session_mgr.load_session(session)
        if not result_data:
            console.print(f"[red]Session not found: {session}[/red]")
            raise SystemExit(1)
    else:
        result_data = session_mgr.load_latest()
        if not result_data:
            console.print("[yellow]No scan results found. Run 'neutron scan' first.[/yellow]")
            raise SystemExit(1)

    result = result_data.get('result', {})
    findings = result.get('findings', [])
    target = result_data.get('target', 'unknown')

    if not findings:
        console.print("[yellow]No findings in this session.[/yellow]")
        return

    # Apply filters
    if severity:
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        min_level = severity_order[severity]
        findings = [f for f in findings if severity_order.get(f.get("severity", "LOW"), 3) <= min_level]

    if type:
        findings = [f for f in findings if f.get('type', '').lower() == type.lower()]

    # Sort findings
    if sort_by == 'severity':
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda x: severity_order.get(x.get("severity", "LOW"), 4))
    elif sort_by == 'type':
        findings.sort(key=lambda x: x.get('type', ''))
    elif sort_by == 'function':
        findings.sort(key=lambda x: x.get('function', ''))

    # Apply limit
    if limit:
        findings = findings[:limit]

    # Output as JSON if requested
    if json_output:
        console.print_json(data={'findings': findings, 'total': len(findings)})
        return

    # Display as table
    _display_findings_table(findings, target, severity, type)


@results.command()
@click.argument('format', type=click.Choice(['json', 'html', 'csv', 'sarif', 'pdf']))
@click.option('--session', '-s', help='Session name to export')
@click.option('--output', '-o', type=click.Path(), required=True, help='Output file path')
@click.option('--severity', type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
              help='Minimum severity to include')
@click.option('--include-remediation', is_flag=True, help='Include remediation guidance (HTML/PDF only)')
def export(format, session, output, severity, include_remediation):
    """
    Export analysis results to various formats.

    Supported formats:
    • JSON - Machine-readable, preserves all data
    • HTML - Beautiful interactive report with charts
    • CSV - Spreadsheet format for analysis
    • SARIF - GitHub/GitLab code scanning format
    • PDF - Executive summary report

    \b
    Examples:
      neutron results export html --output report.html
      neutron results export json --output findings.json
      neutron results export sarif --output results.sarif
      neutron results export pdf --output summary.pdf --include-remediation
    """
    # Load session
    session_mgr = SessionManager()

    if session:
        result_data = session_mgr.load_session(session)
        if not result_data:
            console.print(f"[red]Session not found: {session}[/red]")
            raise SystemExit(1)
    else:
        result_data = session_mgr.load_latest()
        if not result_data:
            console.print("[yellow]No scan results found. Run 'neutron scan' first.[/yellow]")
            raise SystemExit(1)

    result = result_data.get('result', {})
    findings = result.get('findings', [])

    # Apply severity filter
    if severity:
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        min_level = severity_order[severity]
        findings = [f for f in findings if severity_order.get(f.get("severity", "LOW"), 3) <= min_level]

    # Export using appropriate exporter
    try:
        if format == 'json':
            exporter = JSONExporter()
            exporter.export(findings, output, result_data)

        elif format == 'html':
            exporter = HTMLExporter()
            exporter.export(findings, output, result_data, include_remediation=include_remediation)

        elif format == 'csv':
            exporter = CSVExporter()
            exporter.export(findings, output, result_data)

        elif format == 'sarif':
            exporter = SARIFExporter()
            exporter.export(findings, output, result_data)

        elif format == 'pdf':
            console.print("[yellow]PDF export not yet implemented. Use HTML instead.[/yellow]")
            raise SystemExit(1)

        console.print(f"[green]✓[/green] Exported {len(findings)} findings to: [cyan]{output}[/cyan]")

    except Exception as e:
        console.print(f"[red]Export failed: {e}[/red]")
        raise SystemExit(1)


@results.command()
def history():
    """
    Show scan history and saved sessions.

    Lists all previous scans with timestamps, targets, and finding counts.
    Use session names with other commands to load specific results.

    \b
    Example:
      neutron results history
      neutron results show --session my_scan_20251122
    """
    session_mgr = SessionManager()
    sessions = session_mgr.list_sessions()

    if not sessions:
        console.print("[yellow]No saved sessions found.[/yellow]")
        return

    table = Table(title="Scan History", show_header=True, header_style="bold magenta", box=box.ROUNDED)
    table.add_column("Session", style="cyan")
    table.add_column("Target", style="green")
    table.add_column("Type", style="yellow")
    table.add_column("Date", style="blue")
    table.add_column("Findings", justify="right", style="red")

    for sess in sessions:
        table.add_row(
            sess['name'],
            sess['target'],
            sess['type'],
            sess['date'],
            str(sess['findings'])
        )

    console.print(table)
    console.print(f"\n[dim]Total sessions: {len(sessions)}[/dim]")


@results.command()
def summary():
    """
    Show executive summary of most recent scan.

    Displays high-level statistics, severity distribution, and top
    vulnerability classes. Perfect for quick status checks.

    \b
    Example:
      neutron results summary
    """
    # Load latest session
    session_mgr = SessionManager()
    result_data = session_mgr.load_latest()

    if not result_data:
        console.print("[yellow]No scan results found. Run 'neutron scan' first.[/yellow]")
        raise SystemExit(1)

    result = result_data.get('result', {})
    findings = result.get('findings', [])
    target = result_data.get('target', 'unknown')
    duration = result_data.get('duration', 0)
    timestamp = result_data.get('timestamp', 0)

    # Count by severity
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.get("severity", "LOW")
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Count by type
    type_counts = {}
    for f in findings:
        vtype = f.get('type', 'unknown')
        type_counts[vtype] = type_counts.get(vtype, 0) + 1

    # Top vulnerability classes
    top_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    # Create summary display
    from datetime import datetime
    date_str = datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')

    summary = f"""
[bold]Binary:[/bold] {target}
[bold]Analyzed:[/bold] {date_str}
[bold]Duration:[/bold] {duration:.1f}s

[bold cyan]Severity Distribution:[/bold cyan]

CRITICAL  {'█' * severity_counts['CRITICAL']}  {severity_counts['CRITICAL']}
HIGH      {'█' * severity_counts['HIGH']}  {severity_counts['HIGH']}
MEDIUM    {'█' * severity_counts['MEDIUM']}  {severity_counts['MEDIUM']}
LOW       {'█' * severity_counts['LOW']}  {severity_counts['LOW']}

[bold]Total:[/bold] {len(findings)} vulnerabilities detected

[bold cyan]Top Vulnerability Classes:[/bold cyan]
"""

    for vtype, count in top_types:
        summary += f"• {vtype}: {count} findings\n"

    console.print(Panel(summary, title="[bold green]Neutron Security Analysis[/bold green]",
                       border_style="green", box=box.DOUBLE))

    # Show quick actions
    console.print("\n[bold]Quick Actions:[/bold]")
    console.print("  • [cyan]neutron results show[/cyan] - View all findings")
    console.print("  • [cyan]neutron explore finding 0[/cyan] - Examine specific finding")
    console.print("  • [cyan]neutron results export html --output report.html[/cyan] - Generate report")


def _display_findings_table(findings, target, severity_filter, type_filter):
    """Display findings in a formatted table."""
    # Header with filters
    filter_info = ""
    if severity_filter:
        filter_info += f" (Severity >= {severity_filter})"
    if type_filter:
        filter_info += f" (Type = {type_filter})"

    title = f"Vulnerability Findings: {target}{filter_info}"

    table = Table(title=title, show_header=True, header_style="bold magenta",
                 show_lines=True, box=box.ROUNDED)
    table.add_column("#", justify="right", style="cyan", width=4)
    table.add_column("Severity", width=10)
    table.add_column("Type", style="yellow", width=20)
    table.add_column("Function", style="green", width=20)
    table.add_column("Address", justify="right", style="blue", width=12)
    table.add_column("Message", overflow="fold")

    for idx, finding in enumerate(findings):
        severity_formatted = format_severity(finding.get("severity", "LOW"))
        table.add_row(
            str(idx),
            severity_formatted,
            finding.get("type", "unknown"),
            finding.get("function", "N/A")[:18],
            hex(finding.get("address", 0)) if isinstance(finding.get("address"), int) else str(finding.get("address", "-")),
            finding.get("description", finding.get("message", ""))[:80]
        )

    console.print(table)
    console.print(f"\n[dim]Showing {len(findings)} findings[/dim]")
