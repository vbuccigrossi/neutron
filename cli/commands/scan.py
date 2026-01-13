"""
Scan commands for Neutron CLI.
"""

import click
import os
import json
import time
from pathlib import Path
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeRemainingColumn
from rich.panel import Panel
from rich.table import Table
from rich import box

from solver_refine import analyze_and_refine_binary, analyze_dex
from cli.utils.output import format_severity, create_summary_panel
from cli.utils.session import SessionManager
from cli.utils.detector_progress import DetectorProgress

console = Console()


@click.group()
def scan():
    """
    🔍 Scan binaries, APKs, and directories for security vulnerabilities.

    The scan command intelligently detects file types and runs appropriate
    analysis pipelines. Results are automatically saved and can be viewed
    with 'neutron results show'.
    """
    pass


@scan.command()
@click.argument('binary_path', type=click.Path(exists=True))
@click.option('--severity', type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
              help='Minimum severity to report')
@click.option('--output', '-o', type=click.Path(), help='Output file for results (JSON)')
@click.option('--save-session', '-s', help='Save results with this session name')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
@click.option('--quick', is_flag=True, help='Quick scan (fewer modules, faster)')
@click.option('--graph', is_flag=True, help='Generate control flow graph')
def binary(binary_path, severity, output, save_session, verbose, quick, graph):
    """
    Scan a native binary for security vulnerabilities.

    Analyzes ELF, Mach-O, and PE binaries for:
    • Memory safety issues (buffer overflows, use-after-free, etc.)
    • Injection vulnerabilities (SQL, command, format string)
    • Cryptographic weaknesses
    • Authentication/authorization flaws
    • And 40+ other vulnerability classes

    \b
    Examples:
      neutron scan binary /usr/bin/app
      neutron scan binary ./myapp --severity HIGH
      neutron scan binary ./app --save-session v1.0 --output report.json
    """
    console.print(Panel.fit(
        f"[bold cyan]Neutron Security Scanner[/bold cyan]\n"
        f"Target: [green]{binary_path}[/green]\n"
        f"Mode: {'Quick Scan' if quick else 'Full Analysis'}",
        border_style="cyan"
    ))

    # Verify file exists and is readable
    if not os.path.exists(binary_path):
        console.print(f"[red]Error: File not found: {binary_path}[/red]")
        raise SystemExit(1)

    # Create options dict
    options = {
        'graph': graph,
        'verbose': verbose,
        'min_severity': severity,
        'quick': quick
    }

    # Start analysis with progress tracking
    start_time = time.time()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeRemainingColumn(),
        console=console
    ) as progress:

        # Main analysis task
        analysis_task = progress.add_task(
            "[cyan]Analyzing binary...",
            total=100
        )

        # Step 1: Decompilation (40%)
        progress.update(analysis_task, description="[cyan]Decompiling with Ghidra...")
        progress.update(analysis_task, completed=10)

        try:
            # Run the actual analysis
            result = analyze_and_refine_binary(binary_path, options)
            progress.update(analysis_task, completed=100)

        except Exception as e:
            progress.stop()
            console.print(f"[red]Analysis failed: {e}[/red]")
            if verbose:
                console.print_exception()
            raise SystemExit(1)

    # Process results
    if isinstance(result, dict) and "findings" in result:
        findings = result["findings"]
    elif isinstance(result, list):
        findings = result
        result = {
            "findings": findings,
            "summary": {
                "analyzed_files": [binary_path],
                "total_findings": len(findings)
            }
        }
    else:
        console.print("[red]Error: Unexpected result format from analysis.[/red]")
        raise SystemExit(1)

    # Apply severity filter
    if severity:
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        min_level = severity_order[severity]
        findings = [f for f in findings if severity_order.get(f.get("severity", "LOW"), 3) <= min_level]
        result["findings"] = findings

    # Calculate duration
    duration = time.time() - start_time

    # Display summary
    console.print()
    _display_summary(result, binary_path, duration)

    # Save session if requested
    if save_session:
        session_mgr = SessionManager()
        session_path = session_mgr.save_session(save_session, {
            'target': binary_path,
            'type': 'binary',
            'timestamp': time.time(),
            'duration': duration,
            'result': result
        })
        console.print(f"\n[green]✓[/green] Session saved: [cyan]{save_session}[/cyan]")

    # Save to output file if requested
    if output:
        with open(output, 'w') as f:
            json.dump(result, f, indent=2)
        console.print(f"[green]✓[/green] Results saved: [cyan]{output}[/cyan]")

    # Show next steps
    console.print("\n[bold]Next steps:[/bold]")
    if not output:
        console.print("  • [cyan]neutron results show[/cyan] - View detailed results")
    console.print("  • [cyan]neutron explore finding 0[/cyan] - Examine a specific finding")
    console.print("  • [cyan]neutron results export html[/cyan] - Generate HTML report")


@scan.command()
@click.argument('apk_path', type=click.Path(exists=True))
@click.option('--include-native/--no-native', default=True, help='Analyze native libraries (.so files)')
@click.option('--include-smali/--no-smali', default=True, help='Analyze Smali code')
@click.option('--include-dex/--no-dex', default=True, help='Analyze DEX bytecode')
@click.option('--severity', type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']))
@click.option('--output', '-o', type=click.Path(), help='Output file for results (JSON)')
@click.option('--save-session', '-s', help='Save results with this session name')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
@click.option('--cleanup/--no-cleanup', default=True, help='Clean up extracted files after analysis')
def apk(apk_path, include_native, include_smali, include_dex, severity, output, save_session, verbose, cleanup):
    """
    Scan an Android APK for security vulnerabilities.

    Analyzes Android applications for:
    • Native library vulnerabilities (.so files)
    • Dalvik bytecode issues (.dex files)
    • Smali code vulnerabilities
    • Hardcoded secrets and API keys
    • Insecure data storage
    • Weak cryptography

    \b
    Examples:
      neutron scan apk app.apk
      neutron scan apk app.apk --no-native  # Skip .so analysis
      neutron scan apk app.apk --severity HIGH --output report.json
    """
    console.print(Panel.fit(
        f"[bold cyan]Neutron APK Scanner[/bold cyan]\n"
        f"Target: [green]{apk_path}[/green]\n"
        f"Native libs: {'✓' if include_native else '✗'} | "
        f"Smali: {'✓' if include_smali else '✗'} | "
        f"DEX: {'✓' if include_dex else '✗'}",
        border_style="cyan"
    ))

    # Verify file exists and is an APK
    if not os.path.exists(apk_path):
        console.print(f"[red]Error: File not found: {apk_path}[/red]")
        raise SystemExit(1)

    if not apk_path.endswith('.apk'):
        console.print(f"[red]Error: File must be an APK (got: {apk_path})[/red]")
        raise SystemExit(1)

    # Start analysis
    start_time = time.time()

    try:
        from cli.analysis.apk_analyzer import APKAnalyzer

        analyzer = APKAnalyzer(apk_path)
        result = analyzer.analyze(
            include_native=include_native,
            include_smali=include_smali,
            include_dex=include_dex
        )

        # Cleanup if requested
        if cleanup:
            analyzer.cleanup()

    except Exception as e:
        console.print(f"[red]APK analysis failed: {e}[/red]")
        if verbose:
            console.print_exception()
        raise SystemExit(1)

    # Process results
    findings = result.get("findings", [])

    # Apply severity filter
    if severity:
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        min_level = severity_order[severity]
        findings = [f for f in findings if severity_order.get(f.get("severity", "LOW"), 3) <= min_level]
        result["findings"] = findings

    # Calculate duration
    duration = time.time() - start_time

    # Display summary
    console.print()
    _display_apk_summary(result, apk_path, duration)

    # Save session if requested
    if save_session:
        session_mgr = SessionManager()
        session_mgr.save_session(save_session, {
            'target': apk_path,
            'type': 'apk',
            'timestamp': time.time(),
            'duration': duration,
            'result': result
        })
        console.print(f"\n[green]✓[/green] Session saved: [cyan]{save_session}[/cyan]")

    # Save to output file if requested
    if output:
        with open(output, 'w') as f:
            json.dump(result, f, indent=2)
        console.print(f"[green]✓[/green] Results saved: [cyan]{output}[/cyan]")

    # Show next steps
    console.print("\n[bold]Next steps:[/bold]")
    if not output:
        console.print("  • [cyan]neutron results show[/cyan] - View detailed results")
    console.print("  • [cyan]neutron explore finding 0[/cyan] - Examine a specific finding")
    console.print("  • [cyan]neutron results export html[/cyan] - Generate HTML report")


@scan.command()
@click.argument('config_path', type=click.Path(exists=True))
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def config_file(config_path, verbose):
    """
    Scan using a configuration file.

    The config file (YAML or JSON) specifies targets, options, and output
    formats. This is ideal for CI/CD pipelines and repeated scans.

    \b
    Example config.yml:
      targets:
        - path: ./build/app
          type: binary
        - path: ./app.apk
          type: apk

      output:
        format: html
        path: report.html

      options:
        severity: HIGH
        parallel: 4

    \b
    Usage:
      neutron scan config scan-config.yml
    """
    console.print(f"[cyan]Loading configuration from: {config_path}[/cyan]")
    console.print("[yellow]Config file scanning not yet implemented.[/yellow]")
    # TODO: Implement config-based scanning
    raise SystemExit(1)


@scan.command()
@click.argument('directory', type=click.Path(exists=True, file_okay=False, dir_okay=True))
@click.option('--pattern', default='*', help='File pattern to match (e.g., "*.so")')
@click.option('--parallel', '-p', type=int, default=1, help='Number of parallel scans')
@click.option('--severity', type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']))
@click.option('--output', '-o', type=click.Path(), help='Output directory for results')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def directory(directory, pattern, parallel, severity, output, verbose):
    """
    Batch scan all binaries in a directory.

    Automatically detects and scans all binaries matching the pattern.
    Useful for scanning build outputs or analyzing multiple applications.

    \b
    Examples:
      neutron scan directory ./build/
      neutron scan directory ./libs/ --pattern "*.so"
      neutron scan directory ./bins/ --parallel 4 --output results/
    """
    console.print(f"[cyan]Scanning directory: {directory}[/cyan]")
    console.print(f"[cyan]Pattern: {pattern}[/cyan]")
    console.print("[yellow]Directory scanning not yet implemented.[/yellow]")
    # TODO: Implement batch directory scanning
    raise SystemExit(1)


def _display_summary(result, target, duration):
    """Display analysis summary with Rich formatting."""
    findings = result.get("findings", [])

    # Count by severity
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.get("severity", "LOW")
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Create summary panel
    summary_text = (
        f"[bold]Target:[/bold] {target}\n"
        f"[bold]Duration:[/bold] {duration:.1f}s\n"
        f"[bold]Total Findings:[/bold] {len(findings)}\n\n"
        f"[bold]By Severity:[/bold]\n"
    )

    if severity_counts["CRITICAL"] > 0:
        summary_text += f"  • CRITICAL: [red bold]{severity_counts['CRITICAL']}[/red bold]\n"
    if severity_counts["HIGH"] > 0:
        summary_text += f"  • HIGH: [yellow bold]{severity_counts['HIGH']}[/yellow bold]\n"
    if severity_counts["MEDIUM"] > 0:
        summary_text += f"  • MEDIUM: [blue]{severity_counts['MEDIUM']}[/blue]\n"
    if severity_counts["LOW"] > 0:
        summary_text += f"  • LOW: [green]{severity_counts['LOW']}[/green]\n"

    console.print(Panel(summary_text, title="[bold green]✓ Analysis Complete[/bold green]",
                       border_style="green", box=box.DOUBLE))

    # Show top findings if any exist
    if findings:
        console.print("\n[bold]Top Findings:[/bold]")
        table = Table(show_header=True, header_style="bold magenta", box=box.SIMPLE)
        table.add_column("#", style="cyan", width=4)
        table.add_column("Severity", width=10)
        table.add_column("Type", style="yellow")
        table.add_column("Function", style="green")
        table.add_column("Message", overflow="fold")

        # Show top 5 findings sorted by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(x.get("severity", "LOW"), 4))

        for idx, finding in enumerate(sorted_findings[:5]):
            severity_formatted = format_severity(finding.get("severity", "LOW"))
            table.add_row(
                str(idx),
                severity_formatted,
                finding.get("type", "unknown"),
                finding.get("function", "N/A"),
                finding.get("description", finding.get("message", ""))[:60] + "..."
            )

        console.print(table)

        if len(findings) > 5:
            console.print(f"\n[dim]... and {len(findings) - 5} more findings[/dim]")


def _display_apk_summary(result, target, duration):
    """Display APK analysis summary with additional APK-specific info."""
    findings = result.get("findings", [])
    summary_data = result.get("summary", {})

    # Count by severity
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.get("severity", "LOW")
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Create summary panel
    summary_text = (
        f"[bold]APK:[/bold] {target}\n"
        f"[bold]Duration:[/bold] {duration:.1f}s\n"
        f"[bold]Native Libraries:[/bold] {summary_data.get('native_libraries', 0)}\n"
        f"[bold]DEX Files:[/bold] {summary_data.get('dex_files', 0)}\n"
        f"[bold]Total Findings:[/bold] {len(findings)}\n\n"
        f"[bold]By Severity:[/bold]\n"
    )

    if severity_counts["CRITICAL"] > 0:
        summary_text += f"  • CRITICAL: [red bold]{severity_counts['CRITICAL']}[/red bold]\n"
    if severity_counts["HIGH"] > 0:
        summary_text += f"  • HIGH: [yellow bold]{severity_counts['HIGH']}[/yellow bold]\n"
    if severity_counts["MEDIUM"] > 0:
        summary_text += f"  • MEDIUM: [blue]{severity_counts['MEDIUM']}[/blue]\n"
    if severity_counts["LOW"] > 0:
        summary_text += f"  • LOW: [green]{severity_counts['LOW']}[/green]\n"

    console.print(Panel(summary_text, title="[bold green]✓ APK Analysis Complete[/bold green]",
                       border_style="green", box=box.DOUBLE))

    # Show top findings if any exist
    if findings:
        console.print("\n[bold]Top Findings:[/bold]")
        table = Table(show_header=True, header_style="bold magenta", box=box.SIMPLE)
        table.add_column("#", style="cyan", width=4)
        table.add_column("Severity", width=10)
        table.add_column("Source", style="magenta", width=12)
        table.add_column("Type", style="yellow")
        table.add_column("Message", overflow="fold")

        # Show top 5 findings sorted by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(x.get("severity", "LOW"), 4))

        for idx, finding in enumerate(sorted_findings[:5]):
            severity_formatted = format_severity(finding.get("severity", "LOW"))
            source = finding.get("source", "unknown")
            table.add_row(
                str(idx),
                severity_formatted,
                source,
                finding.get("type", "unknown"),
                finding.get("description", finding.get("message", ""))[:50] + "..."
            )

        console.print(table)

        if len(findings) > 5:
            console.print(f"\n[dim]... and {len(findings) - 5} more findings[/dim]")
