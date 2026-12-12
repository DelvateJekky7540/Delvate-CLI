"""
core/session.py

State sesi Delvate: target yang sedang ditest, jenis program (scope/otorisasi),
level testing yang diizinkan, stack yang terdeteksi, dan temuan yang terkumpul.

Semua skill (recon, vuln_analysis, exploit_assist, report) membaca/menulis
lewat 1 objek Session yang sama sepanjang sesi CLI berjalan.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone

VALID_PROGRAM_TYPES = ["bugcrowd", "vdp", "csirt", "client-authorized"]

# Default testing_level per jenis program.
# CSIRT default-nya PASSIVE karena biasanya butuh kontak resmi dulu
# sebelum testing aktif dilakukan (lihat core/disclosure.py untuk gating lanjut).
DEFAULT_TESTING_LEVEL = {
    "bugcrowd": "active",
    "vdp": "active",
    "csirt": "passive-only",
    "client-authorized": "active",
}


@dataclass
class Finding:
    title: str
    cwe: str | None = None
    cve: str | None = None
    severity: str | None = None      # low | medium | high | critical
    cvss_score: float | None = None
    endpoint: str | None = None
    description: str = ""
    poc: str = ""
    found_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    # Hasil scan/triase AI dianggap "butuh verifikasi manual" sampai operator
    # eksplisit konfirmasi lewat /verify. Delvate TIDAK pernah otomatis
    # menandai sesuatu valid — manusia yang memutuskan.
    verified: bool | None = None  # None = belum direview, True = valid, False = ditolak (false positive)


@dataclass
class Session:
    target: str = ""
    program_type: str = ""              # bugcrowd | vdp | csirt | client-authorized
    testing_level: str = ""             # passive-only | active-pending | active
    scope_notes: str = ""               # catatan scope (domain in-scope/out-of-scope, dll)
    stack_detected: str | None = None   # wordpress | laravel | codeigniter | unknown
    csirt_contact: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def summary(self) -> str:
        lines = [
            f"Target        : {self.target or '-'}",
            f"Program       : {self.program_type or '-'}",
            f"Testing level : {self.testing_level or '-'}",
            f"Stack         : {self.stack_detected or 'belum terdeteksi'}",
            f"Temuan        : {len(self.findings)} item",
        ]
        return "\n".join(lines)

    def is_active_allowed(self) -> bool:
        """True kalau testing aktif (bukan cuma passive recon) boleh dijalankan."""
        return self.testing_level == "active"


def start_session(console) -> Session:
    """
    Alur interaktif awal: tanya target, program, lalu konfirmasi otorisasi.
    `console` adalah instance rich.console.Console dari cli.py, dipakai
    biar output tetap konsisten dengan tema Delvate.
    """
    console.print("[bold]Setup sesi baru[/bold]\n")

    target = console.input("Target domain/IP: ").strip()

    while True:
        program_type = console.input(
            f"Jenis program ({'/'.join(VALID_PROGRAM_TYPES)}): "
        ).strip().lower()
        if program_type in VALID_PROGRAM_TYPES:
            break
        console.print(f"[yellow]Pilihan tidak valid. Pilih salah satu: {', '.join(VALID_PROGRAM_TYPES)}[/yellow]")

    confirm = console.input(
        f"Konfirmasi: kamu punya izin eksplisit untuk menguji '{target}' "
        f"lewat jalur '{program_type}'? (y/n): "
    ).strip().lower()

    if confirm != "y":
        console.print("[bold red]Sesi dibatalkan.[/bold red] Delvate hanya untuk authorized testing.")
        raise SystemExit(0)

    session = Session(
        target=target,
        program_type=program_type,
        testing_level=DEFAULT_TESTING_LEVEL[program_type],
    )

    if program_type == "csirt":
        console.print(
            "[yellow]Catatan:[/yellow] jalur CSIRT defaultnya passive-only sampai ada "
            "kontak/izin resmi dikonfirmasi. Jalankan disclosure check sebelum testing aktif."
        )

    console.print(f"\n[green]Sesi dimulai.[/green]\n{session.summary()}\n")
    return session