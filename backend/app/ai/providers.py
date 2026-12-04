"""AI provider adapters (advisory text generation only).

Every adapter is a plain request/response client: models are given NO tools, functions or network access,
and nothing they return is ever executed. Endpoints must be on the admin trusted list (see config.py);
keys come from environment variables only and never reach the database, logs or the browser.
"""
from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

PROVIDERS = {
    # name: (label, default base URL, key env var, default model)
    "ollama": ("Ollama (local)", "http://127.0.0.1:11434", None, ""),
    "local_openai": ("OpenAI-compatible local endpoint", "", "WS_LOCAL_AI_API_KEY", ""),
    "openai": ("OpenAI", "https://api.openai.com/v1", "WS_OPENAI_API_KEY", ""),
    "anthropic": ("Anthropic", "https://api.anthropic.com", "WS_ANTHROPIC_API_KEY", "claude-opus-5-5"),
    "gemini": ("Google Gemini", "https://generativelanguage.googleapis.com", "WS_GEMINI_API_KEY", ""),
    "deepseek": ("DeepSeek", "https://api.deepseek.com", "WS_DEEPSEEK_API_KEY", ""),
}
LOCAL_NAMES = {"localhost", "127.0.0.1", "::1"}


class ProviderError(Exception):
    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code, self.message, self.retryable = code, message, retryable


class Cancelled(Exception):
    pass


@dataclass
class GenResult:
    text: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    latency_ms: int = 0
    runtime: dict = field(default_factory=dict)


def norm_url(u: str) -> str:
    return (u or "").strip().rstrip("/")


def trusted_endpoints(extra: list[str]) -> dict[str, set[str]]:
    """Built-in vendor endpoints plus admin-configured ones (WS_AI_TRUSTED_ENDPOINTS, 'provider=url')."""
    out = {p: ({norm_url(v[1])} if v[1] else set()) for p, v in PROVIDERS.items()}
    out["ollama"].add("http://localhost:11434")
    for item in extra:
        p, _, u = item.partition("=")
        if p.strip() in out and u.strip():
            out[p.strip()].add(norm_url(u))
    return out


def is_local_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host in LOCAL_NAMES:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def mask_key(env: str | None) -> dict:
    if not env:
        return {"required": False, "configured": False, "masked": ""}
    v = os.environ.get(env, "")
    return {"required": True, "env": env, "configured": bool(v), "masked": ("••••" + v[-4:]) if len(v) >= 12 else ("••••" if v else "")}


class Provider:
    name = "base"

    def __init__(self, base_url: str, api_key: str = "", timeout: float = 120.0):
        self.base_url, self.api_key, self.timeout = norm_url(base_url), api_key, timeout

    @property
    def kind(self) -> str:
        return "local" if is_local_url(self.base_url) else "cloud"

    def _http(self, timeout: float | None = None) -> httpx.Client:
        # trust_env=False: never route model traffic through ambient proxies; no redirects to untrusted hosts.
        return httpx.Client(timeout=httpx.Timeout(timeout or self.timeout, connect=5.0), trust_env=False, follow_redirects=False)

    @staticmethod
    def _raise_http(r: httpx.Response) -> None:
        if r.status_code < 400:
            return
        msg = ""
        try:
            d = r.json()
            msg = (d.get("error") or {}).get("message") if isinstance(d.get("error"), dict) else d.get("error")
        except Exception:
            pass
        msg = str(msg or r.reason_phrase)[:200]
        if r.status_code in (401, 403):
            raise ProviderError("auth", f"Authentication rejected ({r.status_code}).")
        if r.status_code == 404:
            raise ProviderError("not_found", f"Model or endpoint not found: {msg}")
        raise ProviderError("http_error", f"Provider returned {r.status_code}: {msg}", retryable=r.status_code in (429, 500, 502, 503, 504))

    def models(self) -> list[dict]:
        raise NotImplementedError

    def generate(self, system: str, user: str, schema: dict, max_tokens: int, cancel: threading.Event) -> GenResult:
        raise NotImplementedError

    def runtime(self, model: str) -> dict:
        return {"offload": "unknown", "detail": "Runtime does not report device placement."}


class OllamaProvider(Provider):
    name = "ollama"

    def models(self) -> list[dict]:
        with self._http(10) as c:
            try:
                r = c.get(self.base_url + "/api/tags")
            except httpx.HTTPError as e:
                raise ProviderError("unreachable", f"Ollama not reachable at {self.base_url} ({type(e).__name__}).", True)
            self._raise_http(r)
            out = []
            for m in r.json().get("models", [])[:50]:
                caps = []
                try:
                    s = c.post(self.base_url + "/api/show", json={"model": m["name"]})
                    caps = s.json().get("capabilities", []) if s.status_code == 200 else []
                except httpx.HTTPError:
                    pass
                d = m.get("details") or {}
                out.append({"id": m["name"], "size": m.get("size"), "family": d.get("family"), "parameters": d.get("parameter_size"),
                            "quantization": d.get("quantization_level"), "capabilities": caps,
                            "usable": ("completion" in caps) if caps else "embed" not in m["name"]})
            return out

    def runtime(self, model: str) -> dict:
        """GPU offload exactly as reported by Ollama's /api/ps for a loaded model; otherwise 'unknown'."""
        try:
            with self._http(5) as c:
                r = c.get(self.base_url + "/api/ps")
            for m in r.json().get("models", []):
                if m.get("name") == model or m.get("model") == model:
                    size, vram = int(m.get("size") or 0), int(m.get("size_vram") or 0)
                    if size <= 0:
                        break
                    pct = round(100 * vram / size)
                    label = "100% GPU" if pct >= 100 else "100% CPU" if vram == 0 else f"{pct}% GPU / {100 - pct}% CPU"
                    return {"offload": label, "size_bytes": size, "vram_bytes": vram, "source": "ollama /api/ps",
                            "context_length": m.get("context_length")}
        except (httpx.HTTPError, ValueError):
            pass
        return {"offload": "unknown", "detail": "Model not loaded or runtime did not report placement.", "source": "ollama /api/ps"}

    def generate(self, system, user, schema, max_tokens, cancel, model: str = "") -> GenResult:
        body = {"model": model, "stream": True, "format": schema, "think": False,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                "options": {"temperature": 0, "num_predict": max_tokens, "num_ctx": 8192}}
        t0 = time.monotonic()
        parts, final = [], {}
        try:
            with self._http() as c, c.stream("POST", self.base_url + "/api/chat", json=body) as r:
                if r.status_code >= 400:
                    r.read()
                    self._raise_http(r)
                for line in r.iter_lines():
                    if cancel.is_set():
                        raise Cancelled()  # closing the stream makes Ollama stop generating
                    if not line:
                        continue
                    d = json.loads(line)
                    if d.get("error"):
                        raise ProviderError("model_error", str(d["error"])[:200])
                    parts.append((d.get("message") or {}).get("content", ""))
                    if time.monotonic() - t0 > self.timeout:
                        raise ProviderError("timeout", f"Generation exceeded {self.timeout:.0f} s.", True)
                    if d.get("done"):
                        final = d
                        break
        except httpx.TimeoutException:
            raise ProviderError("timeout", f"No response within {self.timeout:.0f} s.", True)
        except httpx.HTTPError as e:
            raise ProviderError("unreachable", f"Ollama connection failed ({type(e).__name__}).", True)
        if not final:
            raise ProviderError("incomplete", "Stream ended before the model finished.")
        if final.get("done_reason") == "length":
            raise ProviderError("truncated", "Model output hit the token limit; result discarded.")
        rt = self.runtime(model)
        rt["eval_duration_ms"] = int((final.get("eval_duration") or 0) / 1e6)
        return GenResult("".join(parts), final.get("prompt_eval_count"), final.get("eval_count"),
                         int((time.monotonic() - t0) * 1000), rt)


class OpenAICompatProvider(Provider):
    """OpenAI, DeepSeek and OpenAI-compatible local servers (/chat/completions)."""

    def __init__(self, name: str, base_url: str, api_key: str = "", timeout: float = 120.0):
        super().__init__(base_url, api_key, timeout)
        self.name = name

    def _h(self) -> dict:
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def models(self) -> list[dict]:
        try:
            with self._http(15) as c:
                r = c.get(self.base_url + "/models", headers=self._h())
        except httpx.HTTPError as e:
            raise ProviderError("unreachable", f"Endpoint not reachable ({type(e).__name__}).", True)
        self._raise_http(r)
        return [{"id": m["id"], "usable": True} for m in r.json().get("data", [])[:200] if "id" in m]

    def generate(self, system, user, schema, max_tokens, cancel, model: str = "") -> GenResult:
        fmt = ({"type": "json_schema", "json_schema": {"name": "advisory", "schema": schema}} if self.name == "openai"
               else {"type": "json_object"})
        body = {"model": model, "max_tokens": max_tokens, "response_format": fmt,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.name != "openai":
            body["temperature"] = 0
        t0 = time.monotonic()
        try:
            with self._http() as c:
                r = c.post(self.base_url + "/chat/completions", json=body, headers=self._h())
        except httpx.TimeoutException:
            raise ProviderError("timeout", f"No response within {self.timeout:.0f} s.", True)
        except httpx.HTTPError as e:
            raise ProviderError("unreachable", f"Connection failed ({type(e).__name__}).", True)
        if cancel.is_set():
            raise Cancelled()
        self._raise_http(r)
        d = r.json()
        ch = (d.get("choices") or [{}])[0]
        if ch.get("finish_reason") == "length":
            raise ProviderError("truncated", "Model output hit the token limit; result discarded.")
        u = d.get("usage") or {}
        rt = {"offload": "not applicable (remote service)"} if self.kind == "cloud" else super().runtime(model)
        return GenResult((ch.get("message") or {}).get("content") or "", u.get("prompt_tokens"), u.get("completion_tokens"),
                         int((time.monotonic() - t0) * 1000), rt)


class GeminiProvider(Provider):
    name = "gemini"

    def _h(self) -> dict:
        return {"x-goog-api-key": self.api_key}

    def models(self) -> list[dict]:
        try:
            with self._http(15) as c:
                r = c.get(self.base_url + "/v1beta/models", headers=self._h())
        except httpx.HTTPError as e:
            raise ProviderError("unreachable", f"Endpoint not reachable ({type(e).__name__}).", True)
        self._raise_http(r)
        return [{"id": m["name"].split("/", 1)[-1], "usable": True} for m in r.json().get("models", [])
                if "generateContent" in m.get("supportedGenerationMethods", [])]

    def generate(self, system, user, schema, max_tokens, cancel, model: str = "") -> GenResult:
        body = {"systemInstruction": {"parts": [{"text": system}]}, "contents": [{"role": "user", "parts": [{"text": user}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0, "maxOutputTokens": max_tokens}}
        t0 = time.monotonic()
        try:
            with self._http() as c:
                r = c.post(f"{self.base_url}/v1beta/models/{model}:generateContent", json=body, headers=self._h())
        except httpx.TimeoutException:
            raise ProviderError("timeout", f"No response within {self.timeout:.0f} s.", True)
        except httpx.HTTPError as e:
            raise ProviderError("unreachable", f"Connection failed ({type(e).__name__}).", True)
        if cancel.is_set():
            raise Cancelled()
        self._raise_http(r)
        d = r.json()
        cand = (d.get("candidates") or [{}])[0]
        if cand.get("finishReason") not in (None, "STOP"):
            raise ProviderError("blocked", f"Generation stopped: {cand.get('finishReason')}.")
        text = "".join(p.get("text", "") for p in (cand.get("content") or {}).get("parts", []))
        u = d.get("usageMetadata") or {}
        return GenResult(text, u.get("promptTokenCount"), u.get("candidatesTokenCount"), int((time.monotonic() - t0) * 1000),
                         {"offload": "not applicable (remote service)"})


class AnthropicProvider(Provider):
    """Uses the official `anthropic` SDK (optional dependency, imported lazily: requirements-ai-cloud.txt)."""
    name = "anthropic"

    def __init__(self, base_url: str, api_key: str = "", timeout: float = 120.0, client_factory=None):
        super().__init__(base_url, api_key, timeout)
        self._factory = client_factory

    def _client(self):
        if self._factory:
            return self._factory()
        try:
            import anthropic
        except ImportError:
            raise ProviderError("sdk_missing", "Optional package 'anthropic' is not installed (pip install -r requirements-ai-cloud.txt).")
        return anthropic.Anthropic(api_key=self.api_key, base_url=self.base_url, timeout=self.timeout, max_retries=0)

    def _map(self, e: Exception) -> ProviderError:
        try:
            import anthropic
        except ImportError:
            return ProviderError("provider_error", str(e)[:200])
        if isinstance(e, anthropic.AuthenticationError):
            return ProviderError("auth", "Authentication rejected.")
        if isinstance(e, anthropic.RateLimitError):
            return ProviderError("rate_limited", "Rate limited by provider.", True)
        if isinstance(e, anthropic.APITimeoutError):
            return ProviderError("timeout", f"No response within {self.timeout:.0f} s.", True)
        if isinstance(e, anthropic.APIConnectionError):
            return ProviderError("unreachable", "Connection to provider failed.", True)
        if isinstance(e, anthropic.APIStatusError):
            return ProviderError("http_error", f"Provider returned {e.status_code}.", e.status_code >= 500)
        return ProviderError("provider_error", str(e)[:200])

    def models(self) -> list[dict]:
        try:
            return [{"id": m.id, "usable": True} for m in self._client().models.list()]
        except ProviderError:
            raise
        except Exception as e:
            raise self._map(e)

    def generate(self, system, user, schema, max_tokens, cancel, model: str = "") -> GenResult:
        t0 = time.monotonic()
        try:
            resp = self._client().messages.create(
                model=model or "claude-opus-5-5", max_tokens=max(max_tokens, 16000), system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"format": {"type": "json_schema", "schema": schema}},
            )
        except ProviderError:
            raise
        except Exception as e:
            raise self._map(e)
        if cancel.is_set():
            raise Cancelled()
        if resp.stop_reason == "refusal":
            raise ProviderError("refusal", "The model declined to answer.")
        if resp.stop_reason == "max_tokens":
            raise ProviderError("truncated", "Model output hit the token limit; result discarded.")
        text = next((b.text for b in resp.content if getattr(b, "type", "") == "text"), "")
        return GenResult(text, resp.usage.input_tokens, resp.usage.output_tokens, int((time.monotonic() - t0) * 1000),
                         {"offload": "not applicable (remote service)"})


def build_provider(name: str, base_url: str, timeout: float, factories: dict | None = None) -> Provider:
    env = PROVIDERS[name][2]
    key = os.environ.get(env, "") if env else ""
    if factories and name in factories:  # tests inject mocked providers
        return factories[name](base_url, key, timeout)
    if name == "ollama":
        return OllamaProvider(base_url, key, timeout)
    if name == "anthropic":
        return AnthropicProvider(base_url, key, timeout)
    if name == "gemini":
        return GeminiProvider(base_url, key, timeout)
    return OpenAICompatProvider(name, base_url, key, timeout)
