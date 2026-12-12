"""
skills/report.py

Generate laporan markdown dari session.findings. Severity & CWE/CVE diambil
langsung dari data nuclei (lihat core/nuclei_wrapper.summarize_finding),
bukan hasil tebakan AI — CVSS numerik presisi SENGAJA di-skip dulu di versi
ini (lihat diskusi: severity kategori sudah cukup untuk kebanyakan program).

Template beda sedikit tergantung session.program_type, karena nada/format
laporan ke CSIRT biasanya lebih formal dibanding ke platform bug bounty.
"""

from datetime import datetime, timezone
from pathlib import Path

from core.session import Session

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]


def _group_by_severity(findings) -> dict[str, list]:
    groups: dict[str, list] = {s: [] for s in SEVERITY_ORDER}
    for f in findings:
        sev = (f.severity or "unknown").lower()
        groups.setdefault(sev, []).append(f)
    return groups


def _render_finding(f, index: int) -> str:
    lines = [f"### {index}. {f.title}", ""]
    lines.append(f"- **Severity**: {f.severity or 'unknown'}")
    if f.cwe:
        lines.append(f"- **CWE**: {f.cwe}")
    if f.cve:
        lines.append(f"- **CVE**: {f.cve}")
    if f.endpoint:
        lines.append(f"- **Endpoint**: `{f.endpoint}`")
    lines.append("")
    if f.description:
        lines.append(f.description.strip())
        lines.append("")
    if f.poc:
        lines.append("**Proof of Concept:**")
        lines.append("```")
        lines.append(f.poc.strip())
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def generate_report(session: Session) -> str:
    """
    Generate isi laporan markdown (string). Penyimpanan ke file dilakukan
    terpisah oleh save_report() biar fungsi ini gampang di-test/dipakai ulang.

    Hanya finding dengan verified == True yang masuk laporan — hasil scan/AI
    mentah tidak otomatis dianggap valid, harus lewat /verify dulu.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    program_label = {
        "bugcrowd": "Bug Bounty (Bugcrowd)",
        "vdp": "Vulnerability Disclosure Program",
        "csirt": "CSIRT Disclosure",
        "client-authorized": "Authorized Client Engagement",
    }.get(session.program_type, session.program_type or "-")

    verified_findings = [f for f in session.findings if f.verified is True]
    pending_count = sum(1 for f in session.findings if f.verified is None)
    rejected_count = sum(1 for f in session.findings if f.verified is False)

    header = [
        f"# Laporan Keamanan — {session.target}",
        "",
        f"- **Target**: {session.target}",
        f"- **Program**: {program_label}",
        f"- **Stack terdeteksi**: {session.stack_detected or 'belum terdeteksi'}",
        f"- **Dibuat**: {now}",
        f"- **Total temuan terverifikasi**: {len(verified_findings)}",
    ]
    if pending_count:
        header.append(f"- ⚠️ **{pending_count} temuan lain belum direview** (jalankan `/verify`, tidak dimasukkan ke laporan ini)")
    if rejected_count:
        header.append(f"- **{rejected_count} temuan ditandai false positive** (tidak dimasukkan)")
    header += ["", "---", ""]

    if not verified_findings:
        body = ["_Belum ada temuan terverifikasi. Jalankan `/verify` setelah `/scan` untuk mengonfirmasi temuan._"]
    else:
        groups = _group_by_severity(verified_findings)
        body = []
        counter = 1
        for sev in SEVERITY_ORDER:
            items = groups.get(sev) or []
            if not items:
                continue
            body.append(f"## Severity: {sev.upper()} ({len(items)} temuan)")
            body.append("")
            for f in items:
                body.append(_render_finding(f, counter))
                counter += 1

    footer = []
    if session.program_type == "csirt":
        footer = [
            "---",
            "",
            "_Laporan ini disusun untuk disclosure resmi lewat jalur CSIRT. "
            "Harap tinjau kebijakan responsible disclosure instansi terkait "
            "sebelum publikasi lebih lanjut._",
        ]

    return "\n".join(header + body + footer)


def save_report(session: Session, reports_dir: str = "./reports") -> Path:
    """Generate dan simpan laporan ke file, return path file yang dibuat."""
    content = generate_report(session)

    Path(reports_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_target = session.target.replace("/", "_").replace(":", "_") or "unknown-target"
    filename = f"{safe_target}_{timestamp}.md"
    filepath = Path(reports_dir) / filename

    filepath.write_text(content, encoding="utf-8")
    return filepath