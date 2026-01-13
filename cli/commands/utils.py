"""
Utility commands for system diagnostics and maintenance.
"""

import click
import shutil
import sys
from rich.console import Console
from rich.table import Table
from rich import box

console = Console()


@click.group()
def utils():
    """
    🔧 Utility commands for diagnostics and maintenance.

    Check dependencies, validate installation, and manage Neutron's
    internal state.
    """
    pass


@utils.command()
def check_deps():
    """
    Check for required dependencies.

    Verifies that all required tools and libraries are installed and
    accessible, including:
    • Ghidra
    • Python packages
    • Analysis tools (apktool, frida, etc.)

    \b
    Example:
      neutron utils check-deps
    """
    console.print("[bold cyan]Checking Neutron dependencies...[/bold cyan]\n")

    dependencies = [
        ("Ghidra", "analyzeHeadless", "11.0+", check_ghidra),
        ("Python", "python3", f"{sys.version_info.major}.{sys.version_info.minor}", lambda: True),
        ("apktool", "apktool", "2.7+", lambda: shutil.which("apktool") is not None),
        ("frida", "frida", "16.0+", lambda: shutil.which("frida") is not None),
        ("mobsfscan", "mobsfscan", "0.3+", lambda: shutil.which("mobsfscan") is not None),
    ]

    table = Table(show_header=True, header_style="bold magenta", box=box.ROUNDED)
    table.add_column("Tool", style="cyan")
    table.add_column("Required", style="yellow")
    table.add_column("Installed", style="green")
    table.add_column("Status", justify="center")

    all_ok = True

    for name, command, required, check_func in dependencies:
        installed = "✓" if check_func() else "NOT FOUND"
        status = "✓" if check_func() else "✗"

        if not check_func():
            all_ok = False

        table.add_row(name, required, installed, status)

    console.print(table)

    if all_ok:
        console.print("\n[green]✓ All dependencies satisfied![/green]")
    else:
        console.print("\n[yellow]⚠ Some dependencies are missing.[/yellow]")
        console.print("[yellow]Run 'neutron utils doctor' for installation guidance.[/yellow]")


@utils.command()
def doctor():
    """
    Diagnose installation issues.

    Performs comprehensive diagnostics and provides detailed guidance for
    fixing any issues found.

    \b
    Example:
      neutron utils doctor
    """
    console.print("[bold cyan]Running Neutron diagnostics...[/bold cyan]\n")

    # Check Python version
    if sys.version_info < (3, 8):
        console.print("[red]✗ Python 3.8+ required[/red]")
        console.print(f"  Current: Python {sys.version_info.major}.{sys.version_info.minor}")
    else:
        console.print(f"[green]✓ Python {sys.version_info.major}.{sys.version_info.minor}[/green]")

    # Check Ghidra
    if not check_ghidra():
        console.print("[red]✗ Ghidra not found[/red]")
        console.print("  Install from: https://ghidra-sre.org/")
        console.print("  Set GHIDRA_INSTALL_DIR environment variable")
    else:
        console.print("[green]✓ Ghidra installed[/green]")

    # Check Python packages
    try:
        import rich
        console.print(f"[green]✓ rich {rich.__version__}[/green]")
    except ImportError:
        console.print("[red]✗ rich not installed[/red]")
        console.print("  Run: pip install rich")

    try:
        import click
        console.print(f"[green]✓ click {click.__version__}[/green]")
    except ImportError:
        console.print("[red]✗ click not installed[/red]")
        console.print("  Run: pip install click")

    try:
        import z3
        console.print("[green]✓ z3-solver installed[/green]")
    except ImportError:
        console.print("[red]✗ z3-solver not installed[/red]")
        console.print("  Run: pip install z3-solver")

    console.print("\n[cyan]For complete setup instructions, see:[/cyan]")
    console.print("https://github.com/yourusername/neutron/blob/main/README.md")


@utils.command()
def clear_sessions():
    """
    Clear all saved scan sessions.

    Deletes all saved scan results and session data. Use with caution!

    \b
    Example:
      neutron utils clear-sessions
    """
    from cli.utils.session import SessionManager

    if not click.confirm("Are you sure you want to delete all sessions?"):
        console.print("[yellow]Cancelled.[/yellow]")
        return

    session_mgr = SessionManager()
    count = session_mgr.clear_all()

    console.print(f"[green]✓ Deleted {count} sessions.[/green]")


def check_ghidra():
    """Check if Ghidra is installed and accessible."""
    import os
    ghidra_path = "/opt/ghidra/ghidra_11.3.1_PUBLIC/support/analyzeHeadless"
    return os.path.exists(ghidra_path) or shutil.which("analyzeHeadless") is not None
