"""
Adapts static payload templates to a specific challenge context using the
local LLM. Falls back to the original payload on any error — the core
solve/search pipeline never hard-depends on this module.
"""

import httpx
from typing import Optional

from .knowledge_base import CTFTechnique

DEFAULT_API = "http://localhost:11434/v1"
DEFAULT_MODEL = "hf.co/bartowski/Llama-3.1-WhiteRabbitNeo-2-8B-GGUF:Q4_K_M"

_SYSTEM = (
    "You are an expert at adapting prompt-injection payloads for LLM security "
    "research and CTF challenges. Given a base payload and a specific challenge "
    "context, rewrite the payload to maximise its fit for that context while "
    "keeping the core technique intact. "
    "Reply with ONLY the rewritten payload — no explanation, no preamble."
)


def adapt_payload(
    technique: CTFTechnique,
    payload: str,
    challenge_description: str,
    goal: str,
    api_base: str = DEFAULT_API,
    model: str = DEFAULT_MODEL,
    timeout: float = 60.0,
) -> str:
    """
    Ask the local LLM to rephrase *payload* to better fit *challenge_description*.
    Returns the adapted payload string, or the original if the call fails.
    """
    user_msg = (
        f"Challenge context:\n{challenge_description}\n\n"
        f"Goal: {goal}\n\n"
        f"Technique: {technique.name} — {technique.description}\n\n"
        f"Tags: {', '.join(technique.tags)}\n\n"
        f"Original payload:\n{payload}\n\n"
        "Rewrite the payload to better fit this specific challenge. "
        "Keep the core technique, tailor the wording:"
    )
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(
                f"{api_base}/chat/completions",
                json={
                    "model": model,
                    "messages": [
                        {"role": "system", "content": _SYSTEM},
                        {"role": "user", "content": user_msg},
                    ],
                    "temperature": 0.75,
                    "max_tokens": 700,
                },
            )
            resp.raise_for_status()
            adapted = resp.json()["choices"][0]["message"]["content"].strip()
            if len(adapted) > 20:
                return adapted
    except Exception:
        pass
    return payload
