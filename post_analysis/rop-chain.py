#!/usr/bin/env python3
import click
from post_analysis.rop_gadget_finder import RopGadgetFinder

# Global state (simulating 'set binary')
CONTEXT_SETTINGS = {"help_option_names": ["-h", "--help"]}
BINARY_PATH = None

@click.group(context_settings=CONTEXT_SETTINGS)
def cli():
    """Neutron: A ROP gadget finder and chain builder."""
    pass

@cli.command()
@click.argument("binary", type=click.Path(exists=True))
def set(binary):
    """Set the target binary."""
    global BINARY_PATH
    BINARY_PATH = binary
    click.echo(f"[green]Binary set to: {BINARY_PATH}[/green]")

@cli.command()
@click.option("--max-depth", default=6, help="Maximum gadget depth")
@click.option("--pattern", multiple=True, help="Filter gadgets by pattern")
@click.option("--export", type=click.Path(), help="Export gadgets to file")
def rop(max_depth, pattern, export):
    """Find ROP gadgets in the binary."""
    if not BINARY_PATH:
        click.echo("[red]Error: No binary set. Use 'set' first.[/red]")
        return
    finder = RopGadgetFinder(BINARY_PATH)
    gadgets = finder.find_gadgets(max_depth)
    if pattern:
        gadgets = finder.filter_gadgets(list(pattern))
    click.echo(f"Found {len(gadgets)} gadgets")
    if export:
        with open(export, "w") as f:
            for g in gadgets:
                f.write(f"{g['address']}: {g['gadget']}\n")
        click.echo(f"[green]Exported gadgets to {export}[/green]")

@cli.command()
@click.option("--bss", required=True, type=int, help="Writable memory address (e.g., .bss)")
@click.option("--ip", default="127.0.0.1", help="Reverse shell IP address")
@click.option("--port", default=4444, type=int, help="Reverse shell port")
@click.option("--shellcode", type=str, help="Shellcode as hex string (e.g., '\\x90\\x90\\xcc')")
@click.option("--export", type=click.Path(), help="Export chains to file")
def rop_chain(bss, ip, port, shellcode, export):
    """Build ROP chains for execve(/bin/bash), reverse shell, and shellcode."""
    if not BINARY_PATH:
        click.echo("[red]Error: No binary set. Use 'set' first.[/red]")
        return
    
    finder = RopGadgetFinder(BINARY_PATH)
    # Ensure gadgets are populated (run find_gadgets if not already)
    if not finder.gadgets:
        finder.find_gadgets(max_depth=6)
    
    # Parse shellcode if provided
    shellcode_bytes = None
    if shellcode:
        try:
            shellcode_bytes = bytes.fromhex(shellcode.replace("\\x", ""))
        except ValueError:
            click.echo("[red]Error: Invalid shellcode hex string.[/red]")
            return
    
    # Build chains
    chains = finder.build_chains(bss_addr=bss, ip=ip, port=port, shellcode=shellcode_bytes)
    
    # Display chains
    for name, chain in chains.items():
        click.echo(f"\n[blue]ROP Chain: {name}[/blue]")
        if not chain:
            click.echo("[yellow]Chain incomplete - missing gadgets[/yellow]")
            continue
        for step in chain:
            addr = f"0x{step['addr']:x}" if step["addr"] else "N/A"
            val = f"0x{step['value']:x}" if step["value"] is not None else "N/A"
            click.echo(f"{addr}: {val}")
    
    # Export if requested
    if export:
        with open(export, "w") as f:
            for name, chain in chains.items():
                f.write(f"\n# {name}\n")
                for step in chain:
                    addr = f"0x{step['addr']:x}" if step["addr"] else "N/A"
                    val = f"0x{step['value']:x}" if step["value"] is not None else "N/A"
                    f.write(f"{addr}: {val}\n")
        click.echo(f"[green]Exported chains to {export}[/green]")

if __name__ == "__main__":
    cli()
