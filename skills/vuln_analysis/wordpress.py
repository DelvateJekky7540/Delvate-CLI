"""
skills/vuln_analysis/wordpress.py

Cek pola umum WordPress yang sering jadi temuan di bug bounty/VDP:
- User enumeration lewat wp-json REST API
- XML-RPC masih aktif (bisa dipakai brute force/amplification)
- Versi WordPress ter-expose lewat readme.html / meta generator

Semua request di sini GET biasa ke endpoint publik — tidak ada exploitation,
cuma deteksi exposure/misconfiguration.
"""

import re
import requests

REQUEST_TIMEOUT = 8
USER_AGENT = "Delvate-VulnCheck/0.1 (authorized-testing)"


def check_user_enumeration(target: str) -> dict | None:
    """wp-json/wp/v2/users sering expose username tanpa autentikasi."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/wp-json/wp/v2/users"
        try:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
            if resp.status_code == 200 and isinstance(resp.json(), list) and resp.json():
                usernames = [u.get("slug") for u in resp.json() if u.get("slug")]
                return {
                    "title": "WordPress User Enumeration via REST API",
                    "cwe": "CWE-200",
                    "severity": "low",
                    "endpoint": url,
                    "description": f"Endpoint wp-json mengizinkan enumerasi username tanpa autentikasi. "
                                   f"Username ditemukan: {', '.join(usernames[:5])}"
                                   f"{'...' if len(usernames) > 5 else ''}",
                }
        except (requests.RequestException, ValueError):
            continue
    return None


def check_xmlrpc_enabled(target: str) -> dict | None:
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/xmlrpc.php"
        try:
            resp = requests.post(
                url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT},
                data="<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName></methodCall>",
            )
            if resp.status_code == 200 and "methodResponse" in resp.text:
                return {
                    "title": "WordPress XML-RPC Enabled",
                    "cwe": "CWE-16",
                    "severity": "low",
                    "endpoint": url,
                    "description": "xmlrpc.php aktif dan merespons request. Berpotensi disalahgunakan "
                                   "untuk brute-force amplification (system.multicall) atau pingback DDoS.",
                }
        except requests.RequestException:
            continue
    return None


def check_version_disclosure(target: str) -> dict | None:
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/readme.html"
        try:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
            if resp.status_code == 200:
                match = re.search(r"Version\s+([\d.]+)", resp.text)
                if match:
                    return {
                        "title": "WordPress Version Disclosure",
                        "cwe": "CWE-200",
                        "severity": "info",
                        "endpoint": url,
                        "description": f"Versi WordPress ({match.group(1)}) ter-expose lewat readme.html. "
                                       "Cek apakah versi ini punya CVE publik yang relevan.",
                    }
        except requests.RequestException:
            continue
    return None


def run_checks(target: str) -> list[dict]:
    """Jalankan semua check WordPress, return list finding (dict) yang ketemu."""
    results = []
    for check in (check_user_enumeration, check_xmlrpc_enabled, check_version_disclosure):
        result = check(target)
        if result:
            results.append(result)
    return results