"""Interactive menu system for ExifBlade."""

import os
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.prompt import Prompt, Confirm
from rich.panel import Panel
from rich.table import Table
from rich import box

from .engine import ExifEngine
from .formatters import (
    format_extraction,
    format_injection,
    format_wipe,
    format_generation
)

console = Console()
VERSION = "0.1.0"


class ExifBladeMenu:
    """Interactive menu system for ExifBlade."""

    def __init__(self):
        self.engine = ExifEngine()

    def clear_screen(self):
        """Clear the terminal screen."""
        os.system('cls' if os.name == 'nt' else 'clear')

    def show_banner(self):
        """Display the ExifBlade banner."""
        banner = """
[bold red]
 ███████╗██╗  ██╗██╗███████╗██████╗ ██╗      █████╗ ██████╗ ███████╗
 ██╔════╝╚██╗██╔╝██║██╔════╝██╔══██╗██║     ██╔══██╗██╔══██╗██╔════╝
 █████╗   ╚███╔╝ ██║█████╗  ██████╔╝██║     ███████║██║  ██║█████╗  
 ██╔══╝   ██╔██╗ ██║██╔══╝  ██╔══██╗██║     ██╔══██║██║  ██║██╔══╝  
 ███████╗██╔╝ ██╗██║██║     ██████╔╝███████╗██║  ██║██████╔╝███████╗
 ╚══════╝╚═╝  ╚═╝╚═╝╚═╝     ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝
[/bold red]
[dim]  Version {version} - Malicious Metadata Tool[/dim]
""".format(version=VERSION)
        console.print(banner)

    def show_main_menu(self) -> str:
        """Display main menu and return user's choice."""
        menu_text = """
[bold red]┌─────────────────────────────────────────────┐
│              ⚔️  EXIFBLADE MENU              │
├─────────────────────────────────────────────┤[/bold red]
  [1] Extract Metadata (Forensics)
  [2] Inject Payload (Injection)
  [3] Wipe Metadata (Anonymize)
  [4] Generate Weaponized File
  [5] Help / About

  [bold white][0] Exit[/bold white]
[bold red]└─────────────────────────────────────────────┘[/bold red]
"""
        console.print(menu_text)
        choice = Prompt.ask(
            "[bold]Select an option[/bold]",
            choices=["0", "1", "2", "3", "4", "5"],
            default="0"
        )
        return choice

    def option_extract(self):
        """Handle metadata extraction."""
        self.clear_screen()
        self.show_banner()
        console.print("[bold cyan]═══ Metadata Extraction ═══[/bold cyan]\n")

        file_path = Prompt.ask("[bold]Enter file path[/bold] (or 'back')")
        if file_path.lower() == "back": return

        if not os.path.exists(file_path):
            console.print(f"[red]Error: File not found: {file_path}[/red]")
            Prompt.ask("\nPress Enter to continue...")
            return

        deep = Confirm.ask("[bold]Enable Deep Scan?[/bold] (detects suspicious patterns)", default=True)

        console.print(f"\n[dim]🔍 Analyzing {file_path}...[/dim]")
        try:
            result = self.engine.extract(file_path, deep=deep)
            format_extraction(result)
        except Exception as e:
            console.print(f"[red]Error during extraction: {e}[/red]")

        Prompt.ask("\nPress Enter to continue...")

    def option_inject(self):
        """Handle payload injection."""
        self.clear_screen()
        self.show_banner()
        console.print("[bold red]═══ Payload Injection ═══[/bold red]\n")

        file_path = Prompt.ask("[bold]Enter file path[/bold] (or 'back')")
        if file_path.lower() == "back": return

        if not os.path.exists(file_path):
            console.print(f"[red]Error: File not found: {file_path}[/red]")
            Prompt.ask("\nPress Enter to continue...")
            return

        payload = Prompt.ask("[bold]Enter payload string[/bold]")
        field = Prompt.ask("[bold]Select field[/bold]", choices=["Comment", "Artist", "Copyright", "Software", "Make", "Model", "Description"], default="Comment")
        
        out = Prompt.ask("[bold]Output path[/bold] (leave blank to overwrite original)", default="")
        out = out if out else None

        console.print(f"\n[dim]💉 Injecting...[/dim]")
        result = self.engine.inject(file_path, payload, field, out)
        format_injection(result)

        Prompt.ask("\nPress Enter to continue...")

    def option_wipe(self):
        """Handle metadata wiping."""
        self.clear_screen()
        self.show_banner()
        console.print("[bold magenta]═══ Metadata Wiping ═══[/bold magenta]\n")

        file_path = Prompt.ask("[bold]Enter file path[/bold] (or 'back')")
        if file_path.lower() == "back": return

        if not os.path.exists(file_path):
            console.print(f"[red]Error: File not found: {file_path}[/red]")
            Prompt.ask("\nPress Enter to continue...")
            return

        out = Prompt.ask("[bold]Output path[/bold] (leave blank to overwrite original)", default="")
        out = out if out else None

        if Confirm.ask(f"[yellow]Are you sure you want to wipe metadata from {file_path}?[/yellow]", default=True):
            console.print(f"\n[dim]🧹 Wiping...[/dim]")
            result = self.engine.wipe(file_path, out)
            format_wipe(result)

        Prompt.ask("\nPress Enter to continue...")

    def select_option(self, title: str, options: list, default_index: int = 0) -> str:
        """Display a numbered list of options and return the selected value."""
        console.print(f"\n[bold white]{title}:[/bold white]")
        for i, opt in enumerate(options, 1):
            console.print(f"  [{i}] {opt.upper() if len(opt) <= 4 else opt.capitalize()}")
        
        choice = Prompt.ask(
            "\n[bold]Select an option[/bold]",
            choices=[str(i) for i in range(1, len(options) + 1)],
            default=str(default_index + 1)
        )
        return options[int(choice) - 1]

    def option_generate(self):
        """Handle weaponized file generation with visual selection."""
        self.clear_screen()
        self.show_banner()
        console.print("[bold yellow]═══ Weaponized File Generation ═══[/bold yellow]")

        file_types = ["jpg", "png", "pdf", "docx", "mp3"]
        file_type = self.select_option("Select File Type", file_types, 0)

        payload_types = ["all", "xss", "sqli", "xxe", "ssti", "cmd", "lfi", "rfi"]
        payload_type = self.select_option("Select Payload Type", payload_types, 0)
        
        console.print()
        custom = Prompt.ask("[bold]Custom payload?[/bold] (leave blank for default)", default="")
        custom = custom if custom else None

        out = Prompt.ask("[bold]Output filename[/bold] (leave blank for auto)", default="")
        out = out if out else None

        console.print(f"\n[dim]⚙️  Generating...[/dim]")
        result = self.engine.generate(file_type, payload_type, out, custom)
        format_generation(result)

        Prompt.ask("\nPress Enter to continue...")

    def option_help(self):
        """Show help/about information."""
        self.clear_screen()
        self.show_banner()
        console.print("[bold red]═══ Help / About ═══[/bold red]\n")
        
        help_text = """
ExifBlade is a tool for metadata forensics and weaponization.

[bold cyan]Extraction:[/bold cyan] Deep scan metadata for suspicious patterns (XSS, SQLi, etc.)
[bold red]Injection:[/bold red] Insert payloads into standard EXIF fields to test app sanitization.
[bold magenta]Wiping:[/bold magenta] Strip all metadata for anonymization.
[bold yellow]Generation:[/bold yellow] Create test files with pre-embedded malicious payloads.

[bold white]Supported Formats:[/bold white] JPG, PNG, PDF, DOCX, MP3.

[italic red]Authorized use only.[/italic red]
"""
        console.print(Panel(help_text, border_style="red", box=box.ROUNDED))
        Prompt.ask("\nPress Enter to continue...")

    def run(self):
        """Run the menu loop."""
        while True:
            self.clear_screen()
            self.show_banner()
            choice = self.show_main_menu()

            if choice == "0":
                console.print("\n[bold red]Goodbye![/bold red]\n")
                sys.exit(0)
            elif choice == "1":
                self.option_extract()
            elif choice == "2":
                self.option_inject()
            elif choice == "3":
                self.option_wipe()
            elif choice == "4":
                self.option_generate()
            elif choice == "5":
                self.option_help()


def main():
    """Entry point for interactive mode."""
    menu = ExifBladeMenu()
    menu.run()
