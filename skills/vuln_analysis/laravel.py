"""
skills/vuln_analysis/laravel.py

Cek pola umum Laravel:
- .env file ter-expose (berisi APP_KEY, DB credential, dll)
- Debug mode aktif (APP_DEBUG=true) -> stack trace lengkap ter-expose ke publik
"""

import requests

REQUEST_TIMEOUT = 8
USER_AGENT = "Delvate-VulnCheck/0.1 (authorized-testing)"


def check_env_exposure(target: str) -> dict | None:
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/.env"
        try:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
            if resp.status_code == 200 and ("APP_KEY" in resp.text or "DB_CONNECTION" in resp.text):
                return {
                    "title": "Laravel .env File Exposure",
                    "cwe": "CWE-200",
                    "severity": "critical",
                    "endpoint": url,
                    "description": "File .env dapat diakses publik dan berisi konfigurasi sensitif "
                                   "(APP_KEY, kredensial database, dll). REDACT isi sebelum masuk laporan.",
                }
        except requests.RequestException:
            continue
    return None


def check_debug_mode(target: str) -> dict | None:
    """
    Trigger halaman yang kemungkinan error (path tidak valid) dan cek apakah
    stack trace Laravel (Whoops/Ignition) muncul — indikasi APP_DEBUG=true.
    """
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/this-path-should-not-exist-delvate-check"
        try:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
            if resp.status_code == 500 and ("Whoops" in resp.text or "Ignition" in resp.text or "Stack trace" in resp.text):
                return {
                    "title": "Laravel Debug Mode Enabled (APP_DEBUG=true)",
                    "cwe": "CWE-209",
                    "severity": "high",
                    "endpoint": url,
                    "description": "Aplikasi menampilkan stack trace lengkap saat error, mengindikasikan "
                                   "APP_DEBUG=true di environment produksi. Bisa bocorkan path internal, "
                                   "query database, dan detail konfigurasi lain.",
                }
        except requests.RequestException:
            continue
    return None


def run_checks(target: str) -> list[dict]:
    results = []
    for check in (check_env_exposure, check_debug_mode):
        result = check(target)
        if result:
            results.append(result)
    return results