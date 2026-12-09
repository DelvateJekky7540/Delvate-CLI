"""
core/config.py
Load konfigurasi dari .env dan sediakan sebagai constant yang bisa diimport
modul lain (llm_router, skills, dll).
"""

import os
from dotenv import load_dotenv

load_dotenv()  # baca file .env di root project


def _get(key: str, default: str = "") -> str:
    return os.getenv(key, default)


# --- LLM Providers ---
NVIDIA_API_KEY = _get("NVIDIA_API_KEY")
GROQ_API_KEY = _get("GROQ_API_KEY")

FREELLMAPI_BASE_URL = _get("FREELLMAPI_BASE_URL")
FREELLMAPI_KEY = _get("FREELLMAPI_KEY")

# --- App config ---
LOG_LEVEL = _get("LOG_LEVEL", "info")
REPORTS_DIR = _get("REPORTS_DIR", "./reports")


def validate() -> list[str]:
    """
    Cek provider mana saja yang siap dipakai (API key sudah diisi).
    Return list nama provider yang available.
    """
    available = []
    if NVIDIA_API_KEY:
        available.append("nvidia")
    if GROQ_API_KEY:
        available.append("groq")
    if FREELLMAPI_BASE_URL and FREELLMAPI_KEY:
        available.append("freellmapi")
    return available
