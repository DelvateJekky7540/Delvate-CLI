"""
skills/vuln_analysis/generic.py

Triase hasil scan nuclei pakai LLM. Scope tugas LLM DIBATASI SENGAJA:
- Prioritaskan severity & urutan follow-up
- Mapping ke CWE yang relevan
- Tandai mana yang butuh verifikasi manual

LLM TIDAK diminta generate payload/exploit baru di luar yang sudah
terdeteksi nuclei — itu urusan skills/exploit_assist.py dengan template
yang sudah ditentukan manusia, bukan hasil generate bebas.
"""

import json

TRIAGE_SYSTEM_PROMPT = (
    "Kamu membantu triase hasil vulnerability scan (nuclei) untuk authorized "
    "penetration testing. Tugasmu HANYA:\n"
    "1. Prioritaskan temuan berdasarkan severity dan urutan follow-up yang masuk akal\n"
    "2. Petakan tiap temuan ke CWE yang relevan jika bisa\n"
    "3. Tandai temuan mana yang butuh verifikasi manual sebelum dilaporkan\n\n"
    "JANGAN membuat payload/exploit baru di luar yang sudah terdeteksi scanner. "
    "Jawab dalam format Markdown yang rapi."
)


def triage_findings(findings: list[dict], llm_router) -> str:
    """
    findings: list hasil summarize_finding() dari core/nuclei_wrapper.py
    llm_router: instance LLMRouter dari core/llm_router.py
    """
    if not findings:
        return "Tidak ada temuan untuk ditriase."

    findings_json = json.dumps(findings, indent=2, ensure_ascii=False)
    prompt = (
        f"Berikut {len(findings)} temuan dari nuclei scan (format JSON):\n\n"
        f"```json\n{findings_json}\n```\n\n"
        "Triase temuan-temuan ini sesuai instruksi yang sudah kamu terima."
    )

    return llm_router.ask(prompt, system=TRIAGE_SYSTEM_PROMPT)


def group_by_severity(findings: list[dict]) -> dict[str, list[dict]]:
    """Kelompokkan findings berdasarkan severity, untuk ditampilkan sebagai tabel ringkas."""
    groups: dict[str, list[dict]] = {}
    for f in findings:
        sev = (f.get("severity") or "unknown").lower()
        groups.setdefault(sev, []).append(f)
    return groups