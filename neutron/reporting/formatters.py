"""
Output formatters for analysis results.

Supports JSON, console (Rich), and HTML output formats.
"""

import json
from abc import ABC, abstractmethod
from typing import Any, Dict
from pathlib import Path
from datetime import datetime

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from neutron.core.logger import get_console


class Formatter(ABC):
    """Base class for output formatters."""

    @abstractmethod
    def format(self, result: Dict[str, Any]) -> str:
        """
        Format analysis result.

        Args:
            result: Analysis result dictionary

        Returns:
            Formatted output string
        """
        pass


class JSONFormatter(Formatter):
    """Format results as JSON."""

    def __init__(self, pretty: bool = True):
        """
        Initialize JSON formatter.

        Args:
            pretty: Whether to pretty-print JSON
        """
        self.pretty = pretty

    def format(self, result: Dict[str, Any]) -> str:
        """Format as JSON."""
        if self.pretty:
            return json.dumps(result, indent=2, default=str)
        return json.dumps(result, default=str)

    def save(self, result: Dict[str, Any], output_path: str):
        """
        Save result to JSON file.

        Args:
            result: Analysis result
            output_path: Output file path
        """
        with open(output_path, 'w') as f:
            f.write(self.format(result))


class ConsoleFormatter(Formatter):
    """Format results for Rich console output."""

    def __init__(self):
        """Initialize console formatter."""
        self.console = get_console()

    def format(self, result: Dict[str, Any]) -> str:
        """
        Format for console (returns empty string, prints directly).

        Args:
            result: Analysis result

        Returns:
            Empty string (output is printed)
        """
        self.print_result(result)
        return ""

    def print_result(self, result: Dict[str, Any]):
        """
        Print formatted result to console.

        Args:
            result: Analysis result dictionary
        """
        findings = result.get("findings", [])
        summary = result.get("summary", {})
        errors = result.get("errors", [])

        # Print header
        self.console.print()
        self.console.print(
            Panel.fit(
                f"[bold cyan]Neutron Analysis Results[/bold cyan]\n"
                f"Total Findings: [yellow]{summary.get('total_findings', 0)}[/yellow]",
                border_style="cyan"
            )
        )

        # Print errors if any
        if errors:
            self.console.print()
            self.console.print("[bold red]Errors:[/bold red]")
            for error in errors:
                self.console.print(f"  [red]• {error}[/red]")

        # Print summary
        self.console.print()
        self.console.print("[bold]Summary:[/bold]")
        self.console.print(
            f"  Files analyzed: {len(summary.get('analyzed_files', []))}"
        )
        self.console.print(
            f"  Total findings: {summary.get('total_findings', 0)}"
        )

        # Print findings table
        if findings:
            self.console.print()
            self._print_findings_table(findings)

            # Print severity breakdown
            self._print_severity_breakdown(findings)

    def _print_findings_table(self, findings: list):
        """Print findings as a table."""
        # Create table
        table = Table(
            title="Vulnerability Findings",
            show_header=True,
            header_style="bold magenta",
            show_lines=True,
            box=box.ROUNDED
        )

        table.add_column("#", justify="right", style="cyan", width=4)
        table.add_column("Severity", justify="center", width=10)
        table.add_column("Vulnerability", style="yellow", width=20)
        table.add_column("Function", style="green", width=25)
        table.add_column("Message", overflow="fold", width=50)

        # Color mapping for severity
        severity_colors = {
            "CRITICAL": "red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "blue",
            "INFO": "cyan",
        }

        # Add rows
        for idx, finding in enumerate(findings):
            severity = finding.get("severity", "MEDIUM")
            color = severity_colors.get(severity, "white")

            table.add_row(
                str(idx),
                f"[{color}]{severity}[/{color}]",
                finding.get("vulnerability", "Unknown"),
                finding.get("function", "N/A"),
                finding.get("message", "")
            )

        self.console.print(table)

    def _print_severity_breakdown(self, findings: list):
        """Print severity breakdown."""
        from collections import Counter

        severities = [f.get("severity", "UNKNOWN") for f in findings]
        counts = Counter(severities)

        self.console.print()
        self.console.print("[bold]Severity Breakdown:[/bold]")

        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = counts.get(severity, 0)
            if count > 0:
                color = {
                    "CRITICAL": "red",
                    "HIGH": "red",
                    "MEDIUM": "yellow",
                    "LOW": "blue",
                    "INFO": "cyan"
                }.get(severity, "white")

                self.console.print(f"  [{color}]{severity}: {count}[/{color}]")


class HTMLFormatter(Formatter):
    """Format results as HTML report."""

    def format(self, result: Dict[str, Any]) -> str:
        """
        Format as HTML.

        Args:
            result: Analysis result

        Returns:
            HTML string
        """
        findings = result.get("findings", [])
        summary = result.get("summary", {})
        errors = result.get("errors", [])

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Neutron Analysis Report</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
            line-height: 1.6;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
        }}
        .summary {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .finding {{
            background: white;
            padding: 15px;
            margin-bottom: 10px;
            border-left: 4px solid #ccc;
            border-radius: 4px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        }}
        .finding.CRITICAL {{ border-left-color: #dc3545; }}
        .finding.HIGH {{ border-left-color: #fd7e14; }}
        .finding.MEDIUM {{ border-left-color: #ffc107; }}
        .finding.LOW {{ border-left-color: #17a2b8; }}
        .finding.INFO {{ border-left-color: #6c757d; }}
        .severity {{
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: bold;
            font-size: 0.85em;
        }}
        .severity.CRITICAL {{ background: #dc3545; color: white; }}
        .severity.HIGH {{ background: #fd7e14; color: white; }}
        .severity.MEDIUM {{ background: #ffc107; color: black; }}
        .severity.LOW {{ background: #17a2b8; color: white; }}
        .severity.INFO {{ background: #6c757d; color: white; }}
        .stat {{
            display: inline-block;
            margin-right: 20px;
        }}
        .error {{
            background: #f8d7da;
            border: 1px solid #f5c6cb;
            color: #721c24;
            padding: 10px;
            border-radius: 4px;
            margin-bottom: 10px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        th, td {{
            padding: 8px;
            text-align: left;
        }}
        th {{
            background: #f8f9fa;
            font-weight: 600;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Neutron Security Analysis Report</h1>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>

    <div class="summary">
        <h2>Summary</h2>
        <div class="stat"><strong>Total Findings:</strong> {summary.get('total_findings', 0)}</div>
        <div class="stat"><strong>Files Analyzed:</strong> {len(summary.get('analyzed_files', []))}</div>
    </div>
"""

        # Errors section
        if errors:
            html += '<div class="summary"><h2>Errors</h2>'
            for error in errors:
                html += f'<div class="error">{error}</div>'
            html += '</div>'

        # Findings section
        if findings:
            html += '<div class="summary"><h2>Findings</h2>'

            for idx, finding in enumerate(findings):
                severity = finding.get("severity", "MEDIUM")
                html += f'''
                <div class="finding {severity}">
                    <div>
                        <span class="severity {severity}">{severity}</span>
                        <strong>{finding.get("vulnerability", "Unknown")}</strong>
                    </div>
                    <p><strong>Function:</strong> {finding.get("function", "N/A")}</p>
                    <p><strong>File:</strong> {finding.get("file", "N/A")}</p>
                    <p><strong>Message:</strong> {finding.get("message", "")}</p>
                    <p><strong>Address:</strong> {finding.get("address", "N/A")}</p>
                </div>
                '''

            html += '</div>'

        html += """
</body>
</html>
"""
        return html

    def save(self, result: Dict[str, Any], output_path: str):
        """
        Save result to HTML file.

        Args:
            result: Analysis result
            output_path: Output file path
        """
        html = self.format(result)
        with open(output_path, 'w') as f:
            f.write(html)
