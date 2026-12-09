"""
cli.py
Entrypoint minimal Delvate — tahap ini cuma buat test apakah llm_router jalan.
Skill (recon, vuln_analysis, report, dll) akan ditambahkan bertahap.
"""

from rich.console import Console
from rich.panel import Panel
from rich.align import Align
from rich.text import Text
import pyfiglet

try:
    from rich_gradient import Gradient
    HAS_GRADIENT = True
except ImportError:
    HAS_GRADIENT = False

from core.llm_router import LLMRouter

console = Console()

# ansi_shadow
# dos_rebel
def show_banner():
    ascii_art = pyfiglet.figlet_format("DELVATE", font="ansi_shadow")

    if HAS_GRADIENT:
        banner = Gradient(ascii_art, colors=["grey", "cyan"])
    else:
        banner = Text(ascii_art, style="bold cyan")

    console.print(Align.center(banner))
    console.print(Align.center(Text("AI-assisted pentest CLI — authorized use only", style="dim italic")))
    console.print()


def main():
    show_banner()

    try:
        router = LLMRouter()
    except RuntimeError as e:
        console.print(f"[bold red]Setup error:[/bold red] {e}")
        console.print("Pastikan .env sudah diisi minimal satu provider (NVIDIA_API_KEY atau GROQ_API_KEY).")
        return

    console.print(f"[dim]Provider aktif: {', '.join(router.available)}[/dim]\n")

    # Mode test sementara: ketik pertanyaan, AI jawab
    console.print(Panel("Tuliskan perintah (ketik 'exit' untuk keluar)", border_style="cyan"))

    while True:
        user_input = console.input("[bold cyan]> [/bold cyan]")
        if user_input.strip().lower() == "exit":
            break
        try:
            reply = router.ask(user_input)
            console.print(Panel(reply, border_style="cyan", title="Delvate"))
        except RuntimeError as e:
            console.print(f"[bold red]Error:[/bold red] {e}")


if __name__ == "__main__":
    main()