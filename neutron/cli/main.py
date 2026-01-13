#!/usr/bin/env python3
"""
Neutron CLI - Main entry point.

Modern command-line interface for Neutron analysis framework.
"""

import sys
import argparse
from pathlib import Path
from typing import Optional

from neutron import __version__
from neutron.core.config import Config
from neutron.core.logger import setup_logging, get_logger
from neutron.analysis.pipeline import AnalysisPipeline
from neutron.reporting.reporter import Reporter


def create_parser() -> argparse.ArgumentParser:
    """
    Create argument parser for CLI.

    Returns:
        Configured ArgumentParser
    """
    parser = argparse.ArgumentParser(
        prog="neutron",
        description="Neutron - Android APK and Binary Security Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze an APK
  neutron analyze app.apk

  # Analyze a native library
  neutron analyze libfoo.so

  # Use custom config
  neutron --config my_config.yaml analyze app.apk

  # Output specific formats
  neutron analyze app.apk --output json,html

  # Filter by severity
  neutron analyze app.apk --min-severity HIGH

  # List detection modules
  neutron modules --list
        """
    )

    # Global options
    parser.add_argument(
        "--version",
        action="version",
        version=f"Neutron v{__version__}"
    )

    parser.add_argument(
        "--config",
        type=str,
        help="Path to configuration file (default: neutron.yaml)"
    )

    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose output"
    )

    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging"
    )

    # Subcommands
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Analyze command
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze a binary or APK file"
    )
    analyze_parser.add_argument(
        "target",
        type=str,
        help="Path to binary or APK file"
    )
    analyze_parser.add_argument(
        "--output", "-o",
        type=str,
        default="console,json",
        help="Output formats (comma-separated): console, json, html (default: console,json)"
    )
    analyze_parser.add_argument(
        "--output-dir",
        type=str,
        help="Output directory for reports (default: from config)"
    )
    analyze_parser.add_argument(
        "--min-severity",
        type=str,
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity to report"
    )
    analyze_parser.add_argument(
        "--max-findings",
        type=int,
        help="Maximum number of findings to report"
    )

    # Modules command
    modules_parser = subparsers.add_parser(
        "modules",
        help="Manage detection modules"
    )
    modules_parser.add_argument(
        "--list", "-l",
        action="store_true",
        help="List all available modules"
    )
    modules_parser.add_argument(
        "--info",
        type=str,
        help="Show info for specific module"
    )

    # Config command
    config_parser = subparsers.add_parser(
        "config",
        help="Configuration management"
    )
    config_parser.add_argument(
        "--create",
        action="store_true",
        help="Create default configuration file"
    )
    config_parser.add_argument(
        "--show",
        action="store_true",
        help="Show current configuration"
    )
    config_parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate configuration"
    )

    return parser


def cmd_analyze(args, config: Config) -> int:
    """
    Execute analyze command.

    Args:
        args: Parsed arguments
        config: Configuration object

    Returns:
        Exit code
    """
    logger = get_logger("neutron.cli")

    target = Path(args.target)
    if not target.exists():
        logger.error(f"Target file not found: {target}")
        return 1

    logger.info(f"Analyzing: {target}")

    # Override config with CLI args
    if args.min_severity:
        config.analysis.min_severity = args.min_severity
    if args.max_findings:
        config.analysis.max_findings = args.max_findings
    if args.verbose:
        config.analysis.verbose = True

    # Initialize pipeline
    try:
        pipeline = AnalysisPipeline(config)
    except Exception as e:
        logger.error(f"Failed to initialize pipeline: {e}", exc_info=args.debug)
        return 1

    # Run analysis
    try:
        if target.suffix == ".apk":
            logger.info("Detected APK file")
            result = pipeline.analyze_apk(str(target))
        else:
            logger.info("Analyzing as binary file")
            result = pipeline.analyze_binary(str(target))

    except KeyboardInterrupt:
        logger.warning("Analysis interrupted by user")
        return 130
    except Exception as e:
        logger.error(f"Analysis failed: {e}", exc_info=args.debug)
        return 1

    # Generate reports
    output_dir = args.output_dir or config.analysis.output_dir
    reporter = Reporter(output_dir)

    formats = [f.strip() for f in args.output.split(",")]
    try:
        reporter.report(
            result.to_dict(),
            formats=formats,
            output_prefix=target.stem
        )
    except Exception as e:
        logger.error(f"Failed to generate reports: {e}", exc_info=args.debug)
        return 1

    # Return code based on findings
    if not result.success:
        logger.warning("Analysis completed with errors")
        return 2

    logger.info("Analysis completed successfully")
    return 0


def cmd_modules(args, config: Config) -> int:
    """
    Execute modules command.

    Args:
        args: Parsed arguments
        config: Configuration object

    Returns:
        Exit code
    """
    from neutron.core.logger import get_console
    from rich.table import Table

    console = get_console()

    try:
        pipeline = AnalysisPipeline(config)
        modules = pipeline.get_module_info()

        if args.list:
            # Create table
            table = Table(title="Detection Modules", show_lines=True)
            table.add_column("Name", style="cyan")
            table.add_column("Version", style="green")
            table.add_column("Category", style="yellow")
            table.add_column("Severity", style="red")
            table.add_column("Status", style="blue")

            for mod in modules:
                status = "✓ Enabled" if mod["enabled"] else "✗ Disabled"
                table.add_row(
                    mod["name"],
                    mod["version"],
                    mod["category"],
                    mod["severity"],
                    status
                )

            console.print(table)
            console.print(f"\nTotal modules: {len(modules)}")

        elif args.info:
            # Find module
            module = next(
                (m for m in modules if m["name"] == args.info),
                None
            )
            if module:
                console.print(f"\n[bold cyan]{module['name']}[/bold cyan]")
                console.print(f"Version: {module['version']}")
                console.print(f"Category: {module['category']}")
                console.print(f"Severity: {module['severity']}")
                console.print(f"Description: {module['description']}")
            else:
                console.print(f"[red]Module not found: {args.info}[/red]")
                return 1

        return 0

    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        return 1


def cmd_config(args, config: Config) -> int:
    """
    Execute config command.

    Args:
        args: Parsed arguments
        config: Configuration object

    Returns:
        Exit code
    """
    from neutron.core.logger import get_console
    import yaml

    console = get_console()

    if args.create:
        output_path = "neutron.yaml"
        if Path(output_path).exists():
            console.print(f"[yellow]Config file already exists: {output_path}[/yellow]")
            console.print("Delete it first or use a different name")
            return 1

        config.save(output_path)
        console.print(f"[green]Created configuration file: {output_path}[/green]")
        return 0

    elif args.show:
        console.print("\n[bold cyan]Current Configuration:[/bold cyan]\n")
        console.print(yaml.dump(config.to_dict(), default_flow_style=False))
        return 0

    elif args.validate:
        # Basic validation
        from neutron.analysis.ghidra_analyzer import GhidraAnalyzer

        console.print("Validating configuration...")

        try:
            # Check Ghidra
            _ = GhidraAnalyzer(config.ghidra)
            console.print("[green]✓ Ghidra configuration valid[/green]")
        except Exception as e:
            console.print(f"[red]✗ Ghidra configuration invalid: {e}[/red]")
            return 1

        console.print("[green]Configuration is valid[/green]")
        return 0

    return 0


def main() -> int:
    """
    Main entry point for Neutron CLI.

    Returns:
        Exit code
    """
    parser = create_parser()
    args = parser.parse_args()

    # Show help if no command
    if not args.command:
        parser.print_help()
        return 0

    # Load configuration
    try:
        config = Config(args.config) if hasattr(args, 'config') and args.config else Config()
    except Exception as e:
        print(f"Error loading configuration: {e}", file=sys.stderr)
        return 1

    # Setup logging
    log_level = "DEBUG" if args.debug else config.logging.level
    if args.verbose:
        log_level = "INFO"

    try:
        setup_logging(
            level=log_level,
            log_file=config.logging.log_file,
            console_output=config.logging.console_output
        )
    except Exception as e:
        print(f"Error setting up logging: {e}", file=sys.stderr)
        return 1

    # Create output directories
    config.create_output_directories()

    # Execute command
    try:
        if args.command == "analyze":
            return cmd_analyze(args, config)
        elif args.command == "modules":
            return cmd_modules(args, config)
        elif args.command == "config":
            return cmd_config(args, config)
        else:
            parser.print_help()
            return 1
    except KeyboardInterrupt:
        print("\nInterrupted by user", file=sys.stderr)
        return 130
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
        if args.debug:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
