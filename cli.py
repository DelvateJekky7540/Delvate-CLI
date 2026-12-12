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
from core.session import start_session, Finding
from core.nuclei_wrapper import run_nuclei_scan, summarize_finding
from skills.recon import run_passive_recon
from skills.vuln_analysis.generic import triage_findings
from skills.report import save_report
from skills.exploit_assist import build_poc_text
import skills.vuln_analysis.wordpress as vuln_wordpress
import skills.vuln_analysis.laravel as vuln_laravel
import skills.vuln_analysis.codeigniter as vuln_codeigniter

STACK_CHECK_MODULES = {
    "wordpress": vuln_wordpress,
    "laravel": vuln_laravel,
    "codeigniter": vuln_codeigniter,
}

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
    console.print(Panel(
        "Tuliskan perintah, '/recon' (passive recon), '/scan' (active scan), "
        "'/stackcheck' (cek spesifik stack), '/verify' (review temuan), "
        "'/poc' (susun PoC non-destruktif), '/report' (generate laporan), "
        "atau 'exit' untuk keluar",
        border_style=ACCENT,
    ))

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

        if stripped.lower() == "/scan":
            console.print()
            if not session.is_active_allowed():
                console.print(
                    f"[bold red]Scan aktif ditolak.[/bold red] testing_level sesi ini "
                    f"'{session.testing_level}', bukan 'active'. "
                    "Pastikan otorisasi sudah dikonfirmasi sebelum active scanning."
                )
                console.print()
                continue

            try:
                console.print(f"[dim]Menjalankan nuclei scan ke {session.target}...[/dim]")
                raw_findings = run_nuclei_scan(session.target)
                findings = [summarize_finding(f) for f in raw_findings]

                if not findings:
                    console.print("[yellow]Tidak ada temuan dari nuclei.[/yellow]\n")
                    continue

                # Simpan tiap temuan ke session.findings (data dari nuclei langsung,
                # bukan hasil tebakan AI) biar bisa dipakai /report nanti.
                for f in findings:
                    session.add_finding(Finding(
                        title=f.get("name") or f.get("template_id") or "Temuan tanpa nama",
                        cwe=f.get("cwe"),
                        cve=f.get("cve"),
                        severity=f.get("severity"),
                        cvss_score=f.get("cvss_score"),
                        endpoint=f.get("matched_at"),
                        description=f.get("description") or "",
                    ))

                console.print(f"[green]✓[/green] {len(findings)} temuan ditemukan & disimpan ke sesi. Triase dengan AI...\n")
                triage_result = triage_findings(findings, router)
                console.print(Panel(
                    Markdown(triage_result),
                    title=f"[bold {ACCENT}]Triase Temuan[/bold {ACCENT}]",
                    title_align="left",
                    border_style=ACCENT,
                    padding=(1, 2),
                ))
            except RuntimeError as e:
                console.print(f"[bold red]Scan error:[/bold red] {e}")

            console.print()
            continue

        if stripped.lower() == "/stackcheck":
            console.print()
            stack = session.stack_detected
            if not stack or stack == "unknown":
                console.print(
                    "[yellow]Stack belum terdeteksi atau tidak didukung.[/yellow] "
                    "Jalankan '/recon' dulu untuk deteksi stack.\n"
                )
                continue

            module = STACK_CHECK_MODULES.get(stack)
            if not module:
                console.print(f"[yellow]Belum ada modul cek spesifik untuk stack '{stack}'.[/yellow]\n")
                continue

            if not session.is_active_allowed():
                console.print(
                    f"[bold red]Cek ditolak.[/bold red] testing_level sesi ini "
                    f"'{session.testing_level}', bukan 'active'. Cek ini melakukan beberapa "
                    "request ke endpoint spesifik, perlu otorisasi active."
                )
                console.print()
                continue

            console.print(f"[dim]Menjalankan cek spesifik {stack} ke {session.target}...[/dim]")
            results = module.run_checks(session.target)

            if not results:
                console.print("[yellow]Tidak ada temuan dari cek spesifik stack ini.[/yellow]\n")
                continue

            for r in results:
                session.add_finding(Finding(
                    title=r["title"],
                    cwe=r.get("cwe"),
                    severity=r.get("severity"),
                    endpoint=r.get("endpoint"),
                    description=r.get("description", ""),
                ))

            console.print(f"[green]✓[/green] {len(results)} temuan ditemukan & disimpan ke sesi:\n")
            for r in results:
                console.print(f"  - [{r.get('severity', 'unknown').upper()}] {r['title']} (CWE: {r.get('cwe', '-')})")
            console.print()
            continue

        if stripped.lower() == "/verify":
            console.print()
            pending = [f for f in session.findings if f.verified is None]

            if not pending:
                console.print("[dim]Tidak ada temuan yang menunggu verifikasi.[/dim]\n")
                continue

            console.print(f"[bold]{len(pending)} temuan menunggu verifikasi.[/bold] "
                          "Review manual diperlukan sebelum masuk laporan.\n")

            for f in pending:
                detail = f"**{f.title}**\n\n- Severity: {f.severity or 'unknown'}"
                if f.cwe:
                    detail += f"\n- CWE: {f.cwe}"
                if f.endpoint:
                    detail += f"\n- Endpoint: `{f.endpoint}`"
                if f.description:
                    detail += f"\n\n{f.description}"

                console.print(Panel(Markdown(detail), border_style=ACCENT, padding=(1, 2)))
                answer = console.input("Valid? (y = valid / n = false positive / s = skip untuk nanti): ").strip().lower()

                if answer == "y":
                    f.verified = True
                    console.print("[green]✓ Ditandai valid.[/green]\n")
                elif answer == "n":
                    f.verified = False
                    console.print("[yellow]✗ Ditandai false positive (tidak akan masuk laporan).[/yellow]\n")
                else:
                    console.print("[dim]Dilewati, bisa direview lagi nanti lewat /verify.[/dim]\n")

            continue

        if stripped.lower() == "/poc":
            console.print()
            if not session.findings:
                console.print("[dim]Belum ada temuan di sesi ini.[/dim]\n")
                continue

            console.print("[bold]Daftar temuan:[/bold]")
            for i, f in enumerate(session.findings, 1):
                status = "✓ valid" if f.verified else ("✗ ditolak" if f.verified is False else "belum direview")
                has_poc = " [dim](sudah ada PoC)[/dim]" if f.poc else ""
                console.print(f"  {i}. {f.title} — CWE: {f.cwe or '-'} — {status}{has_poc}")

            choice = console.input("\nPilih nomor temuan untuk disusun PoC-nya (atau kosongkan untuk batal): ").strip()
            if not choice.isdigit() or not (1 <= int(choice) <= len(session.findings)):
                console.print("[dim]Dibatalkan.[/dim]\n")
                continue

            finding = session.findings[int(choice) - 1]
            if not finding.cwe:
                console.print(f"[yellow]Temuan ini tidak punya CWE tercatat, tidak bisa dicocokkan ke template.[/yellow]\n")
                continue

            poc_text = build_poc_text(finding.cwe, endpoint=finding.endpoint)
            console.print(Panel(
                Markdown(poc_text),
                title=f"[bold {ACCENT}]PoC Non-Destruktif — {finding.title}[/bold {ACCENT}]",
                title_align="left",
                border_style=ACCENT,
                padding=(1, 2),
            ))

            save = console.input("Simpan PoC ini ke temuan? (y/n): ").strip().lower()
            if save == "y":
                finding.poc = poc_text
                console.print("[green]✓ PoC tersimpan.[/green]\n")
            else:
                console.print("[dim]Tidak disimpan.[/dim]\n")

            continue

        if stripped.lower() == "/report":
            console.print()
            filepath = save_report(session)
            console.print(f"[green]✓[/green] Laporan tersimpan di: [bold]{filepath}[/bold]")
            console.print(f"[dim]Total temuan di laporan: {len(session.findings)}[/dim]")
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