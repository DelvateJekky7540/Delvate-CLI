"""
skills/recon.py

Passive recon dasar:
- Resolve DNS
- Cek /.well-known/security.txt
- Fetch header + body halaman utama
- Deteksi tech stack (WordPress / Laravel / CodeIgniter) dari header & body

Active recon (port scan, dll) sengaja dipisah dan di-gate oleh
session.is_active_allowed() — passive-only (misal jalur CSIRT) tidak akan
memicu request yang lebih "mencolok".
"""

import socket
import requests

from core.session import Session

REQUEST_TIMEOUT = 8
USER_AGENT = "Delvate-Recon/0.1 (authorized-testing)"


def resolve_dns(target: str) -> str | None:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def fetch_security_txt(target: str) -> str | None:
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/.well-known/security.txt"
        try:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
            if resp.status_code == 200 and resp.text.strip():
                return resp.text
        except requests.RequestException:
            continue
    return None


def fetch_homepage(target: str) -> tuple[dict, str] | tuple[None, None]:
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}"
        try:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
            return dict(resp.headers), resp.text
        except requests.RequestException:
            continue
    return None, None


def detect_stack(headers: dict, body: str) -> str:
    headers_lower = {k.lower(): v.lower() for k, v in headers.items()} if headers else {}
    body_lower = body.lower() if body else ""
    set_cookie = headers_lower.get("set-cookie", "")

    if "wp-content" in body_lower or "wp-json" in body_lower or "wordpress" in headers_lower.get("x-powered-by", ""):
        return "wordpress"
    if "laravel_session" in set_cookie or "xsrf-token" in set_cookie:
        return "laravel"
    if "ci_session" in set_cookie:
        return "codeigniter"
    return "unknown"


def run_passive_recon(session: Session, console) -> None:
    """
    Jalankan passive recon terhadap session.target, update session.stack_detected,
    dan print hasilnya pakai console (instance rich.console.Console dari cli.py).
    """
    target = session.target
    if not target:
        console.print("[bold red]Session belum punya target.[/bold red]")
        return

    console.print(f"[bold]Passive recon untuk:[/bold] {target}\n")

    # 1. DNS
    ip = resolve_dns(target)
    if ip:
        console.print(f"[green]✓[/green] DNS resolve: {target} -> {ip}")
    else:
        console.print(f"[yellow]![/yellow] DNS tidak bisa di-resolve untuk {target}")

    # 2. security.txt
    sec_txt = fetch_security_txt(target)
    if sec_txt:
        console.print(f"[green]✓[/green] security.txt ditemukan:")
        console.print(sec_txt[:500])
    else:
        console.print(f"[yellow]![/yellow] security.txt tidak ditemukan di {target}")

    # 3. Homepage fetch + stack detection
    headers, body = fetch_homepage(target)
    if headers is not None:
        stack = detect_stack(headers, body)
        session.stack_detected = stack
        console.print(f"[green]✓[/green] Stack terdeteksi: [bold]{stack}[/bold]")
        server_header = headers.get("Server") or headers.get("server")
        if server_header:
            console.print(f"  Server header: {server_header}")
    else:
        console.print(f"[yellow]![/yellow] Gagal fetch homepage {target} (unreachable/timeout)")

    console.print()

    if session.testing_level == "passive-only":
        console.print(
            "[yellow]Catatan:[/yellow] sesi ini passive-only (CSIRT belum dikonfirmasi). "
            "Recon aktif (port scan, fuzzing) tidak dijalankan."
        )
    elif not session.is_active_allowed():
        console.print(
            f"[yellow]Catatan:[/yellow] testing_level saat ini '{session.testing_level}', "
            "recon aktif belum dijalankan."
        )
    else:
        console.print("[dim]Testing level 'active' — recon aktif (nuclei, dll) bisa dilanjutkan.[/dim]")
