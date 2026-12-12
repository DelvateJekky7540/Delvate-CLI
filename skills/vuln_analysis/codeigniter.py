"""
skills/vuln_analysis/codeigniter.py

Cek pola umum CodeIgniter:
- File config ter-expose (application/config/database.php, dll)
- Debug/error reporting aktif (menampilkan path server lengkap)
"""

import requests

REQUEST_TIMEOUT = 8
USER_AGENT = "Delvate-VulnCheck/0.1 (authorized-testing)"

CONFIG_PATHS = [
    "application/config/database.php",
    "application/config/config.php",
    "system/application/config/database.php",  # struktur CI versi lama
]


def check_config_exposure(target: str) -> dict | None:
    for scheme in ("https", "http"):
        for path in CONFIG_PATHS:
            url = f"{scheme}://{target}/{path}"
            try:
                resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
                # File config PHP yang tidak di-parse server akan terlihat sebagai raw PHP source
                if resp.status_code == 200 and "<?php" in resp.text and "$config" in resp.text:
                    return {
                        "title": "CodeIgniter Config File Exposure",
                        "cwe": "CWE-540",
                        "severity": "critical",
                        "endpoint": url,
                        "description": "File konfigurasi CodeIgniter dapat diakses sebagai raw source "
                                       "(tidak ter-parse PHP engine), berpotensi membocorkan kredensial "
                                       "database. REDACT isi sebelum masuk laporan.",
                    }
            except requests.RequestException:
                continue
    return None


def check_error_reporting(target: str) -> dict | None:
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/this-path-should-not-exist-delvate-check"
        try:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
            if "Fatal error" in resp.text and ("/var/www" in resp.text or "/home/" in resp.text or "on line" in resp.text):
                return {
                    "title": "CodeIgniter Verbose Error Reporting",
                    "cwe": "CWE-209",
                    "severity": "medium",
                    "endpoint": url,
                    "description": "Error PHP menampilkan path server lengkap, mengindikasikan "
                                   "display_errors aktif di environment produksi.",
                }
        except requests.RequestException:
            continue
    return None


def run_checks(target: str) -> list[dict]:
    results = []
    for check in (check_config_exposure, check_error_reporting):
        result = check(target)
        if result:
            results.append(result)
    return results