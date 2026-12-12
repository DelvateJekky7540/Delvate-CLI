"""
core/nuclei_wrapper.py

Wrapper tipis di atas binary `nuclei` (ProjectDiscovery). Tugasnya CUMA
menjalankan scan dan parse output JSONL jadi list of dict — tidak ada
logic AI di sini. Triase/interpretasi hasil dilakukan terpisah di
skills/vuln_analysis/generic.py.

Prasyarat: nuclei harus sudah terinstall dan ada di PATH.
https://github.com/projectdiscovery/nuclei
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def is_nuclei_available() -> bool:
    return shutil.which("nuclei") is not None


def run_nuclei_scan(target: str, templates: str = "cves,exposures,misconfiguration", timeout: int = 300) -> list[dict]:
    """
    Jalankan nuclei terhadap target, return list temuan (tiap item = 1 dict
    hasil parse JSONL).

    templates: tag template nuclei yang dipakai, pisah koma.
               Default: cves, exposures, misconfiguration (relatif aman/non-destruktif).
    timeout:   batas waktu eksekusi nuclei dalam detik.
    """
    if not is_nuclei_available():
        raise RuntimeError(
            "Binary 'nuclei' tidak ditemukan di PATH. "
            "Install dulu: https://github.com/projectdiscovery/nuclei#install-nuclei"
        )

    with tempfile.TemporaryDirectory() as tmp_dir:
        output_path = Path(tmp_dir) / "nuclei_out.jsonl"

        cmd = [
            "nuclei",
            "-u", target,
            "-tags", templates,
            "-jsonl",
            "-o", str(output_path),
            "-silent",
        ]

        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Nuclei scan timeout setelah {timeout} detik.")

        if not output_path.exists():
            return []

        findings = []
        with open(output_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

        return findings


def summarize_finding(raw: dict) -> dict:
    """
    Ambil field penting dari 1 raw finding nuclei jadi bentuk ringkas,
    biar gampang dipakai skill lain (vuln_analysis, report).
    """
    info = raw.get("info", {})
    return {
        "template_id": raw.get("template-id"),
        "name": info.get("name"),
        "severity": info.get("severity"),
        "tags": info.get("tags", []),
        "matched_at": raw.get("matched-at") or raw.get("host"),
        "description": info.get("description"),
        "reference": info.get("reference", []),
    }
