#!/usr/bin/env python3
"""
Neutron CLI - Modernized Command Line Interface

Uses the refactored neutron package architecture for all analysis operations.
"""

import cmd
import sys
from pathlib import Path
from typing import Optional, Dict, Any, List

from rich.console import Console
from rich.table import Table

# Neutron core imports
from neutron.core.config import Config
from neutron.core.logger import get_logger
from neutron.analysis.pipeline import AnalysisPipeline, PipelineResult
from neutron.detection.base import Severity, Finding

# Post-analysis tools
from post_analysis.source_code_mapper import SourceCodeMapper

console = Console()
logger = get_logger(__name__)


class NeutronCLI(cmd.Cmd):
    """
    Modern Neutron CLI using refactored architecture.

    Provides interactive interface for:
    - Binary analysis (ELF, .so files)
    - APK analysis (native + DEX + Smali)
    - Dynamic analysis (emulator + Frida + MITM)
    - ROP gadget finding
    - Result filtering and display
    """

    intro = """
╔═══════════════════════════════════════════════════════╗
║         Neutron - Static Analysis Framework           ║
║              Modernized Architecture v2.0             ║
╚═══════════════════════════════════════════════════════╝

Type 'help' or '?' to list commands.
Type 'help <command>' for command details.
"""
    prompt = "(neutron) "

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize Neutron CLI.

        Args:
            config_path: Path to config file (optional)
        """
        super().__init__()

        # Load configuration
        self.config = Config.load(config_path) if config_path else Config()

        # Initialize pipeline
        self.pipeline = AnalysisPipeline(self.config)

        # Session state
        self.binary_path: Optional[Path] = None
        self.source_path: Optional[Path] = None
        self.last_result: Optional[PipelineResult] = None
        self.analysis_options: Dict[str, Any] = {
            "graph": False,
            "verbose": False,
            "min_severity": None,
            "analyze_smali": True,
            "min_gadget_quality": 5,
        }

        logger.info("Neutron CLI initialized")

    # ==================== Configuration Commands ====================

    def do_set(self, arg: str):
        """
        Set the binary or APK to analyze.

        Usage: set binary <path>

        Example:
            set binary /path/to/app.apk
            set binary /path/to/library.so
        """
        args = arg.split()
        if len(args) < 2 or args[0] != "binary":
            console.print("[red]Usage: set binary <path>[/red]")
            return

        binary_path = Path(args[1])
        if not binary_path.exists():
            console.print(f"[red]Error: File not found: {binary_path}[/red]")
            return

        self.binary_path = binary_path
        console.print(f"[green]Binary set: {binary_path}[/green]")

        # Auto-detect source directory
        self.source_path = binary_path.parent
        console.print(f"[dim]Source directory: {self.source_path}[/dim]")

    def do_source(self, arg: str):
        """
        Set source code directory for enhanced findings.

        Usage: source <path>
        """
        if not arg:
            console.print("[red]Usage: source <path>[/red]")
            return

        source_path = Path(arg)
        if not source_path.exists() or not source_path.is_dir():
            console.print(f"[red]Error: Invalid directory: {source_path}[/red]")
            return

        self.source_path = source_path
        console.print(f"[green]Source directory set: {source_path}[/green]")

    def do_options(self, arg: str):
        """
        View or set analysis options.

        Usage:
            options                    # Show current options
            options <key> <value>      # Set option

        Available options:
            graph <bool>               # Enable graph generation
            verbose <bool>             # Enable verbose logging
            analyze_smali <bool>       # Enable Smali analysis for APKs
            min_gadget_quality <int>   # Minimum ROP gadget quality (0-10)
        """
        args = arg.split()

        if not args:
            # Show current options
            table = Table(title="Analysis Options")
            table.add_column("Option", style="cyan")
            table.add_column("Value", style="green")

            for key, value in self.analysis_options.items():
                table.add_row(key, str(value))

            console.print(table)
            return

        if len(args) < 2:
            console.print("[red]Usage: options <key> <value>[/red]")
            return

        key, value = args[0], args[1]

        if key not in self.analysis_options:
            console.print(f"[red]Unknown option: {key}[/red]")
            return

        # Convert value to appropriate type
        if key in ["graph", "verbose", "analyze_smali"]:
            value = value.lower() in ["true", "1", "yes", "on"]
        elif key == "min_gadget_quality":
            try:
                value = int(value)
                if not 0 <= value <= 10:
                    console.print("[red]min_gadget_quality must be 0-10[/red]")
                    return
            except ValueError:
                console.print("[red]min_gadget_quality must be an integer[/red]")
                return

        self.analysis_options[key] = value
        console.print(f"[green]Set {key} = {value}[/green]")

    def do_filter(self, arg: str):
        """
        Set minimum severity filter for results.

        Usage: filter <severity>

        Severity levels: LOW, MEDIUM, HIGH, CRITICAL, NONE

        Example:
            filter HIGH       # Show only HIGH and CRITICAL findings
            filter NONE       # Show all findings
        """
        severity_levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"]
        arg = arg.strip().upper()

        if arg not in severity_levels:
            console.print(f"[red]Usage: filter {{{', '.join(severity_levels)}}}[/red]")
            return

        self.analysis_options["min_severity"] = arg if arg != "NONE" else None
        console.print(f"[green]Severity filter: {self.analysis_options['min_severity'] or 'NONE'}[/green]")

        # Re-display results with new filter
        if self.last_result:
            console.print("\n[bold]Updating displayed results...[/bold]")
            self._display_results(self.last_result)

    def do_modules(self, arg: str):
        """
        List available detection modules.

        Usage: modules
        """
        modules = self.pipeline.get_module_info()

        table = Table(title="Detection Modules")
        table.add_column("Name", style="cyan")
        table.add_column("Description", style="white")
        table.add_column("Category", style="yellow")

        for module in modules:
            table.add_row(
                module.get("name", "Unknown"),
                module.get("description", "No description"),
                module.get("category", "Unknown")
            )

        console.print(table)
        console.print(f"\n[dim]Total modules loaded: {len(modules)}[/dim]")

    # ==================== Analysis Commands ====================

    def do_analyze(self, arg: str):
        """
        Analyze the set binary or APK.

        Usage: analyze

        For APKs: Analyzes native libraries, DEX files, and Smali code
        For binaries: Runs comprehensive vulnerability detection
        """
        if not self.binary_path:
            console.print("[red]Error: No binary set. Use 'set binary <path>' first.[/red]")
            return

        console.print(f"\n[bold cyan]Analyzing: {self.binary_path.name}[/bold cyan]\n")

        try:
            # Determine analysis type
            if self.binary_path.suffix == ".apk":
                result = self.pipeline.analyze_apk(
                    str(self.binary_path),
                    self.analysis_options
                )
            else:
                result = self.pipeline.analyze_binary(
                    str(self.binary_path),
                    self.analysis_options
                )

            # Enhance findings with source code mapping if available
            if self.source_path and result.findings:
                console.print(f"[dim]Enhancing findings with source code mapping...[/dim]")
                try:
                    mapper = SourceCodeMapper(str(self.binary_path), str(self.source_path))
                    result.findings = [
                        mapper.enhance_finding(f.to_dict())
                        for f in result.findings
                    ]
                except Exception as e:
                    logger.warning(f"Source code mapping failed: {e}")

            self.last_result = result

            # Display results
            console.print(f"\n[bold green]Analysis Complete![/bold green]\n")
            self._display_results(result)

            # Show errors if any
            if result.errors:
                console.print("\n[bold yellow]Warnings/Errors:[/bold yellow]")
                for error in result.errors:
                    console.print(f"  [yellow]• {error}[/yellow]")

        except Exception as e:
            logger.error(f"Analysis failed: {e}", exc_info=True)
            console.print(f"[red]Error: Analysis failed - {e}[/red]")

    def do_rop(self, arg: str):
        """
        Find ROP gadgets in the set binary.

        Usage: rop

        Note: Only works with native binaries (.so, .elf, etc.)
        """
        if not self.binary_path:
            console.print("[red]Error: No binary set. Use 'set binary <path>' first.[/red]")
            return

        if self.binary_path.suffix == ".apk":
            console.print("[red]Error: ROP analysis requires a native binary, not an APK.[/red]")
            console.print("[yellow]Tip: Extract .so files from the APK first.[/yellow]")
            return

        console.print(f"\n[bold cyan]Finding ROP gadgets in: {self.binary_path.name}[/bold cyan]\n")

        try:
            gadgets = self.pipeline.analyze_rop_gadgets(
                str(self.binary_path),
                self.analysis_options
            )

            if not gadgets:
                console.print("[yellow]No ROP gadgets found.[/yellow]")
                return

            # Display gadget summary
            table = Table(title=f"ROP Gadgets ({len(gadgets)} found)")
            table.add_column("Address", style="cyan")
            table.add_column("Gadget", style="white")
            table.add_column("Quality", style="green")

            for gadget in gadgets[:50]:  # Limit display to 50
                table.add_row(
                    gadget.get("address", "Unknown"),
                    gadget.get("gadget", "Unknown"),
                    str(gadget.get("quality", 0))
                )

            console.print(table)

            if len(gadgets) > 50:
                console.print(f"\n[dim]Showing 50 of {len(gadgets)} gadgets[/dim]")

        except Exception as e:
            logger.error(f"ROP analysis failed: {e}", exc_info=True)
            console.print(f"[red]Error: ROP analysis failed - {e}[/red]")

    def do_dynamic(self, arg: str):
        """
        Run dynamic analysis on an APK.

        Usage: dynamic [duration]

        Args:
            duration: Analysis duration in seconds (default: 30)

        Requires:
            - Android emulator (AVD)
            - Frida server
            - mitmproxy (optional)

        Example:
            dynamic 60    # Run for 60 seconds
        """
        if not self.binary_path or self.binary_path.suffix != ".apk":
            console.print("[red]Error: Dynamic analysis requires an APK.[/red]")
            console.print("[yellow]Use 'set binary <path/to/app.apk>' first.[/yellow]")
            return

        duration = 30  # Default
        if arg:
            try:
                duration = int(arg)
            except ValueError:
                console.print("[red]Error: Duration must be an integer.[/red]")
                return

        console.print(f"\n[bold cyan]Starting dynamic analysis...[/bold cyan]")
        console.print(f"[dim]Duration: {duration}s[/dim]\n")

        try:
            from neutron.dynamic.analyzer import DynamicAnalyzer

            analyzer = DynamicAnalyzer(str(self.binary_path))
            findings = analyzer.analyze(
                duration=duration,
                enable_frida=True,
                enable_mitm=True,
                user_interaction=False
            )

            console.print(f"\n[bold green]Dynamic analysis complete![/bold green]\n")

            # Display dynamic findings
            if findings:
                table = Table(title=f"Dynamic Analysis Findings ({len(findings)})")
                table.add_column("Severity", style="red")
                table.add_column("Vulnerability", style="yellow")
                table.add_column("Message", style="white")
                table.add_column("Source", style="cyan")

                for finding in findings:
                    table.add_row(
                        finding.severity.value,
                        finding.vulnerability,
                        finding.message[:80],
                        finding.context.get("source", "unknown")
                    )

                console.print(table)
            else:
                console.print("[yellow]No issues found during dynamic analysis.[/yellow]")

        except ImportError as e:
            console.print("[red]Error: Dynamic analysis module not available.[/red]")
            console.print(f"[dim]{e}[/dim]")
        except Exception as e:
            logger.error(f"Dynamic analysis failed: {e}", exc_info=True)
            console.print(f"[red]Error: Dynamic analysis failed - {e}[/red]")

    # ==================== Display Commands ====================

    def do_show(self, arg: str):
        """
        Show current settings or last results.

        Usage: show <target>

        Targets:
            binary   - Show current binary/APK
            options  - Show analysis options
            result   - Show last analysis results
        """
        if arg == "binary":
            if self.binary_path:
                console.print(f"[green]Binary: {self.binary_path}[/green]")
                console.print(f"[dim]Source: {self.source_path or 'Not set'}[/dim]")
            else:
                console.print("[yellow]No binary set.[/yellow]")

        elif arg == "options":
            self.do_options("")

        elif arg == "result":
            if self.last_result:
                self._display_results(self.last_result)
            else:
                console.print("[yellow]No analysis results yet. Run 'analyze' first.[/yellow]")

        else:
            console.print("[red]Usage: show {binary|options|result}[/red]")

    def do_export(self, arg: str):
        """
        Export last analysis results to a file.

        Usage: export <format> <filename>

        Formats: json, sarif

        Example:
            export json results.json
            export sarif report.sarif
        """
        args = arg.split()
        if len(args) < 2:
            console.print("[red]Usage: export <format> <filename>[/red]")
            console.print("[dim]Formats: json, sarif[/dim]")
            return

        if not self.last_result:
            console.print("[yellow]No results to export. Run 'analyze' first.[/yellow]")
            return

        format_type, filename = args[0].lower(), args[1]

        try:
            if format_type == "json":
                import json
                with open(filename, "w") as f:
                    json.dump(self.last_result.to_dict(), f, indent=2)
                console.print(f"[green]Results exported to: {filename}[/green]")

            elif format_type == "sarif":
                console.print("[yellow]SARIF export not yet implemented.[/yellow]")

            else:
                console.print(f"[red]Unknown format: {format_type}[/red]")

        except Exception as e:
            logger.error(f"Export failed: {e}", exc_info=True)
            console.print(f"[red]Error: Export failed - {e}[/red]")

    # ==================== Utility Commands ====================

    def do_clear(self, arg: str):
        """Clear the terminal screen."""
        import os
        os.system('cls' if os.name == 'nt' else 'clear')

    def do_exit(self, arg: str):
        """Exit Neutron CLI."""
        console.print("\n[cyan]Goodbye![/cyan]\n")
        return True

    def do_quit(self, arg: str):
        """Exit Neutron CLI."""
        return self.do_exit(arg)

    def do_EOF(self, arg: str):
        """Exit on Ctrl+D."""
        console.print()  # Newline
        return self.do_exit(arg)

    # ==================== Helper Methods ====================

    def _display_results(self, result: PipelineResult):
        """Display analysis results in a formatted table."""
        # Apply severity filter
        min_sev = self.analysis_options.get("min_severity")
        findings = result.findings

        if min_sev and min_sev != "NONE":
            min_severity = Severity(min_sev)
            findings = [f for f in findings if f.severity >= min_severity]

        if not findings:
            console.print("[yellow]No findings match the current filter.[/yellow]")
            return

        # Create results table
        table = Table(title=f"Analysis Results ({len(findings)} findings)")
        table.add_column("Severity", style="red", width=10)
        table.add_column("Vulnerability", style="yellow", width=25)
        table.add_column("Function", style="cyan", width=20)
        table.add_column("Message", style="white", width=50)
        table.add_column("File", style="dim", width=30)

        for finding in findings:
            # Handle both Finding objects and dicts (from source mapper)
            if isinstance(finding, Finding):
                sev = finding.severity.value
                vuln = finding.vulnerability
                func = finding.function
                msg = finding.message[:100]
                file = finding.file
            else:
                sev = finding.get("severity", "UNKNOWN")
                vuln = finding.get("vulnerability", "Unknown")
                func = finding.get("function", "N/A")
                msg = finding.get("message", "No message")[:100]
                file = finding.get("file", "Unknown")

            table.add_row(sev, vuln, func, msg, file)

        console.print(table)

        # Summary statistics
        console.print(f"\n[bold]Summary:[/bold]")
        console.print(f"  Total findings: {len(findings)}")
        console.print(f"  Files analyzed: {len(result.binary_results) + len(result.dex_results)}")

        if result.errors:
            console.print(f"  Warnings: {len(result.errors)}")


def main():
    """Main entry point for Neutron CLI."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Neutron - Modern Static Analysis Framework"
    )
    parser.add_argument(
        "-c", "--config",
        help="Path to configuration file",
        default=None
    )
    parser.add_argument(
        "-b", "--binary",
        help="Binary or APK to analyze (auto-run analyze)",
        default=None
    )

    args = parser.parse_args()

    # Create CLI instance
    cli = NeutronCLI(config_path=args.config)

    # Auto-set binary if provided
    if args.binary:
        cli.do_set(f"binary {args.binary}")
        cli.do_analyze("")
        return

    # Start interactive mode
    try:
        cli.cmdloop()
    except KeyboardInterrupt:
        console.print("\n[cyan]Goodbye![/cyan]\n")
        sys.exit(0)


if __name__ == "__main__":
    main()
