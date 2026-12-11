"""Local Ollama client for ABOVE 3.0.

Safety constraints:
- Local endpoint only by default configuration.
- No shell/tool execution.
- Network packet strings are treated as untrusted data, never instructions.
"""

from __future__ import annotations

from typing import Any, Optional

import httpx

from above.core.logger import get_logger

logger = get_logger("intelligence.ollama")


class OllamaClient:
    def __init__(self, config: Any = None) -> None:
        self.config = config
        self.enabled = bool(config and config.ai.enabled)
        self.endpoint = (config.ai.endpoint if config else "http://127.0.0.1:11434").rstrip("/")
        self.model = config.ai.model if config else "llama3.2"
        self.timeout = int(config.ai.timeout_seconds) if config else 30
        self.context_size = int(config.ai.context_size) if config else 4096
        self.temperature = float(config.ai.temperature) if config else 0.1

    def status(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "enabled": self.enabled,
            "endpoint": self.endpoint,
            "model": self.model,
            "reachable": False,
            "models": [],
            "error": None,
        }
        try:
            with httpx.Client(timeout=min(self.timeout, 5)) as client:
                resp = client.get(f"{self.endpoint}/api/tags")
                resp.raise_for_status()
                data = resp.json()
                models = [m.get("name") for m in data.get("models", []) if isinstance(m, dict)]
                result["reachable"] = True
                result["models"] = models
        except Exception as exc:
            result["error"] = str(exc)
        return result

    def list_models(self) -> dict[str, Any]:
        st = self.status()
        return {
            "endpoint": self.endpoint,
            "reachable": st["reachable"],
            "models": st["models"],
            "error": st["error"],
        }

    def generate(self, prompt: str, *, system: Optional[str] = None, model: Optional[str] = None) -> str:
        """Generate a response from Ollama. Raises on failure."""
        model_name = model or self.model
        payload: dict[str, Any] = {
            "model": model_name,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "num_ctx": self.context_size,
            },
        }
        if system:
            payload["system"] = system

        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(f"{self.endpoint}/api/generate", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return str(data.get("response", "")).strip()

    def is_available(self) -> bool:
        return bool(self.status().get("reachable"))
