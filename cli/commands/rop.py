"""
ROP gadget finding and exploit generation commands.
"""

import click
from rich.console import Console

console = Console()


@click.group()
def rop():
    """
    🔗 ROP gadget finding and exploit chain generation.

    Find ROP gadgets in binaries and automatically generate exploitation
    chains for discovered vulnerabilities.
    """
    pass


@rop.command()
@click.argument('binary_path', type=click.Path(exists=True))
@click.option('--max-depth', type=int, default=6, help='Maximum instructions before ret')
@click.option('--pattern', help='Filter gadgets by pattern (e.g., "pop rdi")')
@click.option('--export', type=click.Path(), help='Export gadgets to file')
def find(binary_path, max_depth, pattern, export):
    """Find ROP gadgets in a binary."""
    console.print("[yellow]ROP gadget finding in new CLI not yet implemented.[/yellow]")
    console.print("[yellow]Use legacy CLI for now: python main.py[/yellow]")


@rop.command()
@click.argument('binary_path', type=click.Path(exists=True))
@click.option('--bss', type=str, required=True, help='Writable memory address (hex)')
@click.option('--type', type=click.Choice(['execve_bash', 'reverse_shell', 'shellcode']),
              required=True, help='Chain type')
@click.option('--export', type=click.Path(), help='Export chain to file')
def chain(binary_path, bss, type, export):
    """Build a ROP chain."""
    console.print("[yellow]ROP chain building in new CLI not yet implemented.[/yellow]")
    console.print("[yellow]Use legacy CLI for now: python main.py[/yellow]")
