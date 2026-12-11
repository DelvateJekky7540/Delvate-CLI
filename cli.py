"""
cli.py
Entrypoint minimal Delvate — tahap ini cuma buat test apakah llm_router jalan.
Skill (recon, vuln_analysis, report, dll) akan ditambahkan bertahap.
"""

from rich.console import Console
from rich.panel import Panel
from rich.align import Align
from rich.text import Text
from rich.markdown import Markdown
from rich.theme import Theme
import pyfiglet

try:
    from rich_gradient import Gradient
    HAS_GRADIENT = True
except ImportError:
    HAS_GRADIENT = False

from core.llm_router import LLMRouter
from core.session import start_session
from skills.recon import run_passive_recon

# 1 warna aksen untuk SEMUA elemen struktural markdown (heading, bullet, link).
# Teks biasa (paragraf) dibiarkan warna default terminal biar kontras & gampang dibaca.
ACCENT = "#00d9ff"

delvate_theme = Theme({
    "markdown.h1": f"bold {ACCENT}",
    "markdown.h2": f"bold {ACCENT}",
    "markdown.h3": f"bold {ACCENT}",
    "markdown.h4": f"bold {ACCENT}",
    "markdown.item.bullet": ACCENT,
    "markdown.item.number": ACCENT,
    "markdown.code": f"bold {ACCENT}",
    "markdown.code_block": "white on grey11",
    "markdown.link": f"underline {ACCENT}",
    "markdown.link_url": "dim",
    "markdown.block_quote": "dim italic",
    "markdown.hr": "dim",
})

console = Console(theme=delvate_theme)

SYSTEM_PROMPT = (
    "Kamu adalah asisten AI bernama Delvate, CLI pentest untuk authorized testing. "
    "Format SELALU jawabanmu dalam Markdown: gunakan heading (##), bold, "
    "bullet list, dan code block (```) jika relevan, agar terbaca rapi di terminal."
)

# ansi_shadow
# dos_rebel
def show_banner():
    ascii_art = pyfiglet.figlet_format("DELVATE", font="ansi_shadow")

    if HAS_GRADIENT:
        banner = Gradient(ascii_art, colors=["#00d9ff", "#0057ff"])
    else:
        banner = Text(ascii_art, style="bold cyan")

    console.print(Align.center(banner))
    console.print(Align.center(Text("AI-assisted pentest CLI — authorized use only", style="dim italic")))
    console.print()


def main():
    show_banner()

    try:
        router = LLMRouter()
        session = start_session(console)
    except RuntimeError as e:
        console.print(f"[bold red]Setup error:[/bold red] {e}")
        console.print("Pastikan .env sudah diisi minimal satu provider (NVIDIA_API_KEY atau GROQ_API_KEY).")
        return

    console.print(f"[dim]Provider aktif: {', '.join(router.available)}[/dim]\n")

    # Mode test sementara: ketik pertanyaan, AI jawab
    console.print(Panel("Tuliskan perintah, '/recon' untuk passive recon, atau 'exit' untuk keluar", border_style=ACCENT))

    while True:
        user_input = console.input(f"[bold {ACCENT}]❯[/bold {ACCENT}] ")
        stripped = user_input.strip()

        if stripped.lower() == "exit":
            break

        if stripped.lower() == "/recon":
            console.print()
            run_passive_recon(session, console)
            console.print()
            continue

        try:
            reply = router.ask(user_input, system=SYSTEM_PROMPT)
            console.print()
            console.print(Panel(
                Markdown(reply),
                title=f"[bold {ACCENT}]Delvate[/bold {ACCENT}]",
                title_align="left",
                border_style=ACCENT,
                padding=(1, 2),
            ))
            console.print()
        except RuntimeError as e:
            console.print(f"[bold red]Error:[/bold red] {e}")


if __name__ == "__main__":
    main()