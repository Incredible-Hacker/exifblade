"""Command-line interface for ExifBlade."""

import sys
import click
from rich.console import Console
from rich.panel import Panel

from .engine import ExifEngine
from .formatters import (
    format_extraction,
    format_injection,
    format_wipe,
    format_generation
)
from .menu import main as menu_main

console = Console()
VERSION = "0.1.0"

BANNER = """
[bold red]
 ███████╗██╗  ██╗██╗███████╗██████╗ ██╗      █████╗ ██████╗ ███████╗
 ██╔════╝╚██╗██╔╝██║██╔════╝██╔══██╗██║     ██╔══██╗██╔══██╗██╔════╝
 █████╗   ╚███╔╝ ██║█████╗  ██████╔╝██║     ███████║██║  ██║█████╗  
 ██╔══╝   ██╔██╗ ██║██╔══╝  ██╔══██╗██║     ██╔══██║██║  ██║██╔══╝  
 ███████╗██╔╝ ██╗██║██║     ██████╔╝███████╗██║  ██║██████╔╝███████╗
 ╚══════╝╚═╝  ╚═╝╚═╝╚═╝     ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝
[/bold red]
[dim]  Malicious Metadata Generator & EXIF Forensics Tool[/dim]
[dim red]  Version {version} | github.com/incrediblehacker[/dim red]
""".format(version=VERSION)


def show_banner():
    console.print(BANNER)
    console.print("[bold yellow]  ⚡ For authorized penetration testing and red team operations only ⚡[/bold yellow]\n")


@click.group(invoke_without_command=True)
@click.option("--menu", is_flag=True, help="Launch the interactive menu mode")
@click.version_option(version=VERSION)
@click.pass_context
def main(ctx, menu):
    """ExifBlade - Malicious Metadata Generator & EXIF Forensics Tool"""
    if menu or ctx.invoked_subcommand is None:
        menu_main()
        ctx.exit()
    pass


@main.command()
@click.option("--file", "-f", required=True, help="Target file path")
@click.option("--deep", is_flag=True, help="Deep scan for suspicious patterns")
def extract(file, deep):
    """Extract all metadata from a file."""
    engine = ExifEngine()
    try:
        result = engine.extract(file, deep=deep)
        format_extraction(result)
    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {e}")


@main.command()
@click.option("--file", "-f", required=True, help="Target file path")
@click.option("--payload", "-p", required=True, help="Payload string to inject")
@click.option("--field", default="Comment", help="EXIF field to target (default: Comment)")
@click.option("--out", "-o", help="Output file path")
def inject(file, payload, field, out):
    """Inject malicious/custom metadata into a file."""
    engine = ExifEngine()
    result = engine.inject(file, payload, field, out)
    format_injection(result)


@main.command()
@click.option("--file", "-f", required=True, help="Target file path")
@click.option("--out", "-o", help="Output file path")
def wipe(file, out):
    """Strip all metadata from a file."""
    engine = ExifEngine()
    result = engine.wipe(file, out)
    format_wipe(result)


@main.command()
@click.option("--type", "-t", required=True, type=click.Choice(["jpg", "png", "pdf", "docx", "mp3"]), help="File type to generate")
@click.option("--payload", "-p", default="all", help="Payload type (xss, sqli, xxe, ssti, cmd, lfi, rfi, all)")
@click.option("--custom", help="Custom payload string")
@click.option("--out", "-o", help="Output filename")
def generate(type, payload, custom, out):
    """Generate a file with weaponized metadata."""
    engine = ExifEngine()
    result = engine.generate(type, payload, out, custom)
    format_generation(result)


@main.command()
def menu():
    """Launch the interactive menu mode."""
    menu_main()


# Override main to show banner and handle default menu
def run():
    if len(sys.argv) == 1:
        menu_main()
    else:
        # Check if they just want help or version
        if sys.argv[1] not in ["--help", "--version", "menu"]:
            show_banner()
        main()


if __name__ == "__main__":
    run()
