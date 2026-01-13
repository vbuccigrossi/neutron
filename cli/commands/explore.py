"""
Interactive exploration commands.
"""

import click
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from rich import box

from cli.utils.session import SessionManager
from cli.utils.output import format_finding_detail

console = Console()


@click.group()
def explore():
    """
    🔍 Interactively explore findings and remediation guidance.

    Deep-dive into specific vulnerabilities, view detailed context,
    and get step-by-step remediation instructions.
    """
    pass


@explore.command()
@click.argument('finding_id', type=int)
@click.option('--session', '-s', help='Session name to load from')
def finding(finding_id, session):
    """
    Show detailed information about a specific finding.

    Displays full context including:
    • Vulnerability description and impact
    • Source code location (if available)
    • Call chains and data flow
    • Confidence score and detection method
    • Related CWE/OWASP classifications

    \b
    Example:
      neutron explore finding 0
      neutron explore finding 5 --session my_scan
    """
    # Load session
    session_mgr = SessionManager()

    if session:
        result_data = session_mgr.load_session(session)
    else:
        result_data = session_mgr.load_latest()

    if not result_data:
        console.print("[yellow]No scan results found. Run 'neutron scan' first.[/yellow]")
        raise SystemExit(1)

    findings = result_data.get('result', {}).get('findings', [])

    if finding_id < 0 or finding_id >= len(findings):
        console.print(f"[red]Invalid finding ID. Valid range: 0-{len(findings)-1}[/red]")
        raise SystemExit(1)

    finding_data = findings[finding_id]

    # Display finding details
    details = format_finding_detail(finding_data)

    console.print(Panel(
        details,
        title=f"[bold cyan]Finding #{finding_id}[/bold cyan]",
        border_style="cyan",
        box=box.DOUBLE
    ))

    # Show remediation hint
    console.print("\n[bold]Next steps:[/bold]")
    console.print(f"  • [cyan]neutron explore remediation {finding_id}[/cyan] - View fix guidance")


@explore.command()
@click.argument('finding_id', type=int)
@click.option('--session', '-s', help='Session name to load from')
def remediation(finding_id, session):
    """
    Show remediation guidance for a specific finding.

    Provides actionable fix instructions including:
    • Step-by-step remediation steps
    • Code examples (before/after)
    • Best practices and recommendations
    • Testing and validation guidance

    \b
    Example:
      neutron explore remediation 0
    """
    # Load session
    session_mgr = SessionManager()

    if session:
        result_data = session_mgr.load_session(session)
    else:
        result_data = session_mgr.load_latest()

    if not result_data:
        console.print("[yellow]No scan results found. Run 'neutron scan' first.[/yellow]")
        raise SystemExit(1)

    findings = result_data.get('result', {}).get('findings', [])

    if finding_id < 0 or finding_id >= len(findings):
        console.print(f"[red]Invalid finding ID. Valid range: 0-{len(findings)-1}[/red]")
        raise SystemExit(1)

    finding_data = findings[finding_id]

    # Check if remediation is available
    if 'remediation' not in finding_data:
        console.print(f"[yellow]No remediation guidance available for this finding type.[/yellow]")
        console.print(f"[yellow]Type: {finding_data.get('type', 'unknown')}[/yellow]")
        return

    remediation_data = finding_data['remediation']

    # Display remediation
    console.print(Panel.fit(
        f"[bold]{finding_data.get('type', 'Unknown Vulnerability')}[/bold]\n"
        f"Severity: {finding_data.get('severity', 'UNKNOWN')}",
        border_style="cyan"
    ))

    console.print(f"\n[bold cyan]Summary:[/bold cyan]")
    console.print(remediation_data.get('summary', 'No summary available'))

    if 'steps' in remediation_data:
        console.print(f"\n[bold cyan]Fix Steps:[/bold cyan]")
        for step in remediation_data['steps']:
            console.print(f"  {step}")

    if 'code_example' in remediation_data:
        console.print(f"\n[bold cyan]Code Example:[/bold cyan]")
        md = Markdown(f"```c\n{remediation_data['code_example']}\n```")
        console.print(md)


@explore.command()
def stats():
    """
    Show statistics dashboard for the latest scan.

    Displays comprehensive statistics including:
    • Severity distribution
    • Vulnerability class breakdown
    • Confidence score distribution
    • CWE/OWASP coverage

    \b
    Example:
      neutron explore stats
    """
    console.print("[yellow]Statistics dashboard not yet implemented.[/yellow]")
    # TODO: Implement stats dashboard
