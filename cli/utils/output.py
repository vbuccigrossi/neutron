"""
Output formatting utilities for Rich console.
"""

from rich.panel import Panel
from rich.text import Text
from rich import box


def format_severity(severity: str) -> str:
    """Format severity with color coding."""
    severity = severity.upper()
    color_map = {
        "CRITICAL": "red bold",
        "HIGH": "yellow bold",
        "MEDIUM": "blue",
        "LOW": "green"
    }
    color = color_map.get(severity, "white")
    return f"[{color}]{severity}[/{color}]"


def create_summary_panel(title: str, content: str, border_style: str = "cyan") -> Panel:
    """Create a formatted panel for summaries."""
    return Panel(
        content,
        title=f"[bold]{title}[/bold]",
        border_style=border_style,
        box=box.ROUNDED
    )


def format_finding_detail(finding: dict) -> str:
    """Format a finding for detailed display."""
    details = f"""
[bold]Type:[/bold] {finding.get('type', 'unknown')}
[bold]Severity:[/bold] {format_severity(finding.get('severity', 'LOW'))}
[bold]Function:[/bold] {finding.get('function', 'N/A')}
[bold]Address:[/bold] {hex(finding.get('address', 0)) if isinstance(finding.get('address'), int) else finding.get('address', '-')}
[bold]File:[/bold] {finding.get('file', 'N/A')}

[bold cyan]Description:[/bold cyan]
{finding.get('description', finding.get('message', 'No description available'))}
"""

    # Add CWE/OWASP if present
    if 'cwe' in finding:
        details += f"\n[bold]CWE:[/bold] {finding['cwe']}"
    if 'owasp' in finding:
        details += f"\n[bold]OWASP:[/bold] {finding['owasp']}"

    # Add confidence if present
    if 'confidence' in finding:
        details += f"\n[bold]Confidence:[/bold] {finding['confidence']:.2f}"

    return details


def create_progress_bar_style():
    """Get consistent progress bar styling."""
    return {
        'bar_width': 40,
        'complete_style': 'cyan',
        'finished_style': 'green bold',
    }
