#!/usr/bin/env python3
"""
Neutron CLI - Main entry point for the command-line interface.
"""

import click
from rich.console import Console
from pathlib import Path

from cli.commands import scan, results, explore, rop, apk, config, utils

console = Console()


@click.group(context_settings={'help_option_names': ['-h', '--help']})
@click.version_option(version="2.0.0", prog_name="Neutron")
@click.pass_context
def cli(ctx):
    """
    ⚡ Neutron - Advanced Static Security Analysis Framework

    A powerful binary and mobile application security scanner with 44 detection
    modules covering 98% of OWASP Top 10 and 88% of common CWEs.

    \b
    Quick Start:
      neutron scan binary /path/to/app              # Scan a binary
      neutron scan apk /path/to/app.apk             # Scan an APK
      neutron results show                          # View results
      neutron explore finding 0                     # Explore a finding

    \b
    Features:
      • 44 vulnerability detection modules
      • Native binary analysis (ELF, Mach-O, PE)
      • Android APK analysis (Smali + native libs)
      • Dynamic analysis with Frida
      • Beautiful HTML/PDF reports
      • CI/CD integration (SARIF export)

    \b
    Documentation: https://github.com/yourusername/neutron
    Report bugs: https://github.com/yourusername/neutron/issues
    """
    # Ensure context object exists
    ctx.ensure_object(dict)
    ctx.obj['console'] = console


# Register command groups
cli.add_command(scan.scan)
cli.add_command(results.results)
cli.add_command(explore.explore)
cli.add_command(rop.rop)
cli.add_command(apk.apk)
cli.add_command(config.config)
cli.add_command(utils.utils)


def main():
    """Entry point for the CLI."""
    try:
        cli(obj={})
    except KeyboardInterrupt:
        console.print("\n[yellow]Operation cancelled by user.[/yellow]")
        raise SystemExit(1)
    except Exception as e:
        console.print(f"[red]Fatal error: {e}[/red]")
        if click.get_current_context().obj.get('verbose'):
            console.print_exception()
        raise SystemExit(1)


if __name__ == "__main__":
    main()
