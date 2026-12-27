from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

import requests

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_TIMEOUT_SEC = 30


@dataclass(frozen=True)
class LLMConfig:
    provider: str  # "gemini" | "openai_compatible"
    api_key: str
    model: str
    base_url: str = ""
    timeout_sec: int = DEFAULT_TIMEOUT_SEC


def load_llm_config(disabled: bool = False) -> LLMConfig | None:
    """Resolve LLM configuration from environment variables without logging secrets.

    Priority:
    1. GEMINI_API_KEY (free tier friendly)
    2. SECSHIELD_LLM_API_KEY / OPENAI_API_KEY (OpenAI-compatible endpoint)
    """
    if disabled:
        return None

    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key:
        return LLMConfig(
            provider="gemini",
            api_key=gemini_key,
            model=os.getenv("SECSHIELD_LLM_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL,
            timeout_sec=DEFAULT_TIMEOUT_SEC,
        )

    openai_key = (
        os.getenv("SECSHIELD_LLM_API_KEY", "").strip()
        or os.getenv("OPENAI_API_KEY", "").strip()
    )
    if openai_key:
        return LLMConfig(
            provider="openai_compatible",
            api_key=openai_key,
            model=os.getenv("SECSHIELD_LLM_MODEL", DEFAULT_OPENAI_MODEL).strip() or DEFAULT_OPENAI_MODEL,
            base_url=os.getenv("SECSHIELD_LLM_BASE_URL", DEFAULT_OPENAI_BASE_URL).strip()
            or DEFAULT_OPENAI_BASE_URL,
            timeout_sec=DEFAULT_TIMEOUT_SEC,
        )

    return None


def _extract_json_object(raw_text: str) -> dict | None:
    """Parse JSON object from LLM text, tolerating accidental markdown code fences."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


class LLMClient:
    """Minimal provider-agnostic JSON-mode LLM client using requests only.

    Never places API keys in URLs or error messages, and gracefully returns None
    on network errors, quota exhaustion (429), or invalid JSON responses.
    """

    def __init__(self, config: LLMConfig, session: requests.Session | None = None) -> None:
        self.config = config
        self.session = session or requests.Session()
        self.last_error: str | None = None

    @property
    def provider_label(self) -> str:
        return f"{self.config.provider}:{self.config.model}"

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict | None:
        self.last_error = None
        try:
            if self.config.provider == "gemini":
                return self._call_gemini(system_prompt, user_prompt)
            return self._call_openai_compatible(system_prompt, user_prompt)
        except requests.RequestException as exc:
            # Log only exception class / HTTP status, never headers or key values.
            status = getattr(getattr(exc, "response", None), "status_code", None)
            self.last_error = f"HTTP {status}" if status else type(exc).__name__
            return None
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            self.last_error = f"parse_error:{type(exc).__name__}"
            return None

    def _call_gemini(self, system_prompt: str, user_prompt: str) -> dict | None:
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.config.model}:generateContent"
        )
        # Pass key via header instead of query string so it never leaks in URLs/logs.
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.config.api_key,
        }
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        resp = self.session.post(url, headers=headers, json=payload, timeout=self.config.timeout_sec)
        resp.raise_for_status()
        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            self.last_error = "empty_candidates"
            return None
        parts = (candidates[0].get("content") or {}).get("parts") or []
        if not parts:
            self.last_error = "empty_parts"
            return None
        text = str(parts[0].get("text") or "")
        parsed = _extract_json_object(text)
        if parsed is None:
            self.last_error = "invalid_json"
        return parsed

    def _call_openai_compatible(self, system_prompt: str, user_prompt: str) -> dict | None:
        url = f"{self.config.base_url.rstrip('/')}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.api_key}",
        }
        payload = {
            "model": self.config.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        resp = self.session.post(url, headers=headers, json=payload, timeout=self.config.timeout_sec)
        resp.raise_for_status()
        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            self.last_error = "empty_choices"
            return None
        text = str((choices[0].get("message") or {}).get("content") or "")
        parsed = _extract_json_object(text)
        if parsed is None:
            self.last_error = "invalid_json"
        return parsed
