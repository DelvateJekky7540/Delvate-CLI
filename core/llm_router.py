"""
core/llm_router.py
Router sederhana dengan failover antar provider LLM.
Semua provider diasumsikan OpenAI-compatible (base_url + api_key + model name).

Urutan coba: provider pertama di PROVIDER_PRIORITY -> kalau gagal/limit -> next.
"""

from openai import OpenAI, APIError, RateLimitError
from core import config

# Urutan prioritas provider. Bisa diubah sesuai kebutuhan.
PROVIDER_PRIORITY = ["nvidia"]

PROVIDER_SETTINGS = {
    "nvidia": {
        "base_url": "https://integrate.api.nvidia.com/v1",
        "api_key": config.NVIDIA_API_KEY,
        "default_model": "nvidia/nemotron-3-ultra-550b-a55b",
    },
    # "groq": {
    #     "base_url": "https://api.groq.com/openai/v1",
    #     "api_key": config.GROQ_API_KEY,
    #     "default_model": "llama-3.3-70b-versatile",
    # },
    # "freellmapi": {
    #     "base_url": config.FREELLMAPI_BASE_URL,
    #     "api_key": config.FREELLMAPI_KEY,
    #     "default_model": "auto",  # FreeLLMAPI router yang pilih model
    # },
}


class LLMRouter:
    def __init__(self):
        self.available = [p for p in PROVIDER_PRIORITY if p in config.validate()]
        if not self.available:
            raise RuntimeError(
                "Tidak ada provider LLM yang siap. Cek isi .env kamu."
            )
        self._clients = {}

    def _get_client(self, provider: str) -> OpenAI:
        if provider not in self._clients:
            settings = PROVIDER_SETTINGS[provider]
            self._clients[provider] = OpenAI(
                base_url=settings["base_url"],
                api_key=settings["api_key"],
            )
        return self._clients[provider]

    def ask(self, prompt: str, system: str | None = None) -> str:
        """
        Kirim prompt ke provider pertama yang available.
        Kalau gagal (rate limit/error), otomatis coba provider berikutnya.
        """
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        last_error = None
        for provider in self.available:
            try:
                client = self._get_client(provider)
                model = PROVIDER_SETTINGS[provider]["default_model"]
                response = client.chat.completions.create(
                    model=model,
                    messages=messages,
                )
                return response.choices[0].message.content
            except (RateLimitError, APIError) as e:
                last_error = e
                print(f"[!] Provider '{provider}' gagal ({e}), coba provider berikutnya...")
                continue

        raise RuntimeError(f"Semua provider gagal. Error terakhir: {last_error}")
