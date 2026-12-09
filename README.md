# Delvate

> Toolkit CLI berbasis AI untuk penetration testing yang authorized, bug bounty, dan responsible vulnerability disclosure.

## ⚠️ Catatan Legal & Scope

Delvate dibuat **khusus** untuk security testing pada target yang kamu miliki sendiri atau memiliki izin eksplisit untuk diuji — program bug bounty (misal Bugcrowd), Vulnerability Disclosure Program (VDP), atau disclosure resmi lewat CSIRT.

**Testing tanpa izin terhadap sistem yang bukan milikmu adalah ilegal.** Tool ini punya logic scope-gating bawaan, tapi tanggung jawab penggunaan secara legal tetap ada di tangan operator/pengguna.

## Fitur

- **Recon** — reconnaissance pasif/aktif + fingerprinting tech stack (WordPress, Laravel, CodeIgniter, dll)
- **Vuln Analysis** — cek OWASP Top 10, deteksi spesifik per stack, integrasi Nuclei dengan triase berbasis AI
- **Exploit Assist** — generate PoC non-destruktif untuk validasi laporan (bukan eksploitasi agresif)
- **Report Generator** — mapping ke CWE, scoring CVSS otomatis, laporan markdown dengan format siap pakai untuk Bugcrowd / VDP / CSIRT
- **Tutor Mode** — penjelasan metodologi pentest sesuai kebutuhan (PTES, OWASP Testing Guide)

## Kenapa dibuat

Kebanyakan AI assistant menolak membantu workflow pentest karena konteks yang ambigu. Delvate mengatasi ini dengan mewajibkan metadata scope/otorisasi eksplisit per sesi — sehingga AI bisa bernalar terhadap temuan nyata tanpa harus menebak-nebak niat pengguna.

## Tech Stack

- Python (CLI pakai `typer`/`click`, tampilan pakai `rich`)
- LLM provider: NVIDIA NIM, Groq (dengan failover), opsional router [FreeLLMAPI](https://github.com/tashfeenahmed/freellmapi)
- [Nuclei](https://github.com/projectdiscovery/nuclei) untuk scanning berbasis signature

## Setup

```bash
git clone https://github.com/username-kamu/delvate.git
cd delvate
cp .env.example .env     # isi API key kamu
pip install -r requirements.txt
python cli.py
```

## Status

🚧 Masih tahap pengembangan awal — belum fully functional. Arsitektur dan dokumentasi masih berjalan.

## Alur Disclosure

Delvate membedakan jenis engagement, masing-masing dengan perilaku default berbeda:

| Jenis program | Level testing default |
|---|---|
| Bug bounty (Bugcrowd, dll) | Aktif (sesuai scope yang dipublikasikan) |
| VDP | Aktif (sesuai scope yang dipublikasikan) |
| CSIRT | Pasif saja sampai ada kontak resmi terkonfirmasi |
| Client-authorized | Aktif (sesuai perjanjian yang ditandatangani) |

Lihat [`docs/responsible-disclosure-norms.md`](docs/responsible-disclosure-norms.md) untuk detail lebih lanjut.

## Lisensi

MIT — lihat [LICENSE](LICENSE)

## Kontribusi

Belum dibuka untuk kontribusi — akan diupdate setelah arsitektur inti stabil.