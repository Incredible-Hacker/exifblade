"""Rich formatters for displaying ExifBlade results."""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
from rich.columns import Columns
from rich.tree import Tree

from .models import ExtractionResult, InjectionResult, WipeResult, GenerationResult

console = Console()

def format_extraction(result: ExtractionResult) -> None:
    """Format and display metadata extraction results."""
    info = result.file_info
    
    # Header Panel
    header_text = Text()
    header_text.append(f"📂 File: ", style="bold white")
    header_text.append(f"{info.filename}", style="cyan")
    header_text.append(f"  |  Format: ", style="bold white")
    header_text.append(f"{info.format}", style="yellow")
    header_text.append(f"  |  Scan: ", style="bold white")
    header_text.append(f"{'Deep' if result.deep_scan else 'Standard'}", style="magenta")

    console.print(Panel(
        header_text,
        title="[bold red]ExifBlade[/bold red] · Extraction Results",
        border_style="red",
        box=box.ROUNDED
    ))

    # File Info Table
    info_table = Table(show_header=False, box=box.SIMPLE, border_style="dim")
    info_table.add_row("MIME Type", info.mime_type or "Unknown")
    info_table.add_row("Size", f"{info.size_bytes:,} bytes")
    if info.width and info.height:
        info_table.add_row("Dimensions", f"{info.width} x {info.height} px")
    
    console.print(Panel(info_table, title="[bold cyan]File Information[/bold cyan]", border_style="cyan", expand=False))

    # Metadata Sections
    for section_name, section_data in result.metadata.items():
        if not section_data:
            continue
            
        table = Table(
            title=f"[bold yellow]{section_name}[/bold yellow]",
            box=box.ROUNDED,
            border_style="dim",
            show_header=True,
            header_style="bold green",
            expand=True
        )
        table.add_column("Field", style="green", ratio=1)
        table.add_column("Value", style="white", ratio=3)

        for key, value in section_data.items():
            # Check if this field has a finding
            is_suspicious = any(f.tag == f"{section_name} > {key}" for f in result.findings)
            flag = "🚨 " if is_suspicious else ""
            table.add_row(f"{flag}{key}", str(value)[:500])
        
        console.print(table)
        console.print()

    # Findings Summary
    if result.findings:
        findings_tree = Tree("[bold red]🚨 SUSPICIOUS METADATA DETECTED[/bold red]")
        for f in result.findings:
            node = findings_tree.add(f"[bold red]{f.tag}[/bold red]")
            node.add(f"[yellow]Value:[/yellow] {f.value[:200]}")
            node.add(f"[red]Matched Patterns:[/red] {', '.join(f.patterns)}")
            node.add(f"[bold white]Severity:[/bold white] [{ 'red' if f.severity == 'HIGH' else 'yellow' }]{f.severity}[/]")
            
        console.print(Panel(findings_tree, border_style="red", box=box.HEAVY))
    else:
        console.print("[bold green]✅ No suspicious patterns detected in metadata.[/bold green]\n")


def format_injection(result: InjectionResult) -> None:
    """Format and display injection results."""
    if result.success:
        console.print(Panel(
            f"[bold green]✅ Payload injected successfully[/bold green]\n\n"
            f"[white]Field:[/white]   [yellow]{result.field}[/yellow]\n"
            f"[white]Payload:[/white] [red]{result.payload}[/red]\n"
            f"[white]Output:[/white]  [cyan]{result.file_path}[/cyan]",
            title="[bold green]Injection Success[/bold green]",
            border_style="green"
        ))
    else:
        console.print(Panel(
            f"[bold red]❌ Injection failed[/bold red]\n\n"
            f"[white]Error:[/white] [yellow]{result.error}[/yellow]",
            title="[bold red]Error[/bold red]",
            border_style="red"
        ))


def format_wipe(result: WipeResult) -> None:
    """Format and display wiping results."""
    if result.success:
        saved = result.original_size - result.new_size
        console.print(Panel(
            f"[bold green]✅ Metadata wiped successfully[/bold green]\n\n"
            f"[white]Output:[/white]      [cyan]{result.file_path}[/cyan]\n"
            f"[white]Size Before:[/white] [yellow]{result.original_size:,} bytes[/yellow]\n"
            f"[white]Size After:[/white]  [yellow]{result.new_size:,} bytes[/yellow]\n"
            f"[white]Reduction:[/white]   [green]{saved:,} bytes removed[/green]",
            title="[bold green]Wipe Complete[/bold green]",
            border_style="green"
        ))
    else:
        console.print(Panel(
            f"[bold red]❌ Wiping failed[/bold red]\n\n"
            f"[white]Error:[/white] [yellow]{result.error}[/yellow]",
            title="[bold red]Error[/bold red]",
            border_style="red"
        ))


def format_generation(result: GenerationResult) -> None:
    """Format and display generation results."""
    if result.success:
        console.print(Panel(
            f"[bold green]✅ Weaponized file generated[/bold green]\n\n"
            f"[white]Type:[/white]    [yellow]{result.file_type.upper()}[/yellow]\n"
            f"[white]Payload:[/white] [red]{result.payload_type}[/red]\n"
            f"[white]Output:[/white]  [cyan]{result.file_path}[/cyan]",
            title="[bold green]Generation Success[/bold green]",
            border_style="green"
        ))
    else:
        console.print(Panel(
            f"[bold red]❌ Generation failed[/bold red]\n\n"
            f"[white]Error:[/white] [yellow]{result.error}[/yellow]",
            title="[bold red]Error[/bold red]",
            border_style="red"
        ))
