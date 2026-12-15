"""SWT3 AI Witness SDK -- Fireworks AI Adapter.

Wraps an OpenAI client pointed at Fireworks AI with transparent witnessing.
Fireworks exposes an OpenAI-compatible API (chat.completions.create),
so this adapter delegates to the OpenAI proxy with provider="fireworks".

Usage:
    from swt3_ai.adapters.fireworks import wrap_fireworks

    witness = Witness(endpoint="...", api_key="...", tenant_id="...")
    client = openai.OpenAI(
        base_url="https://api.fireworks.ai/inference/v1",
        api_key="fw_...",
    )
    witnessed = wrap_fireworks(client, witness)

    response = witnessed.chat.completions.create(
        model="accounts/fireworks/models/llama-v3p1-70b-instruct",
        messages=[{"role": "user", "content": "Hello"}],
    )

Also auto-detected by witness.wrap() when the client's base_url
contains "fireworks.ai".

Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
"""

from __future__ import annotations

from typing import Any, TYPE_CHECKING

from .openai import _OpenAIProxy

if TYPE_CHECKING:
    from ..witness import Witness

DEFAULT_FIREWORKS_BASE_URL = "https://api.fireworks.ai/inference/v1"


def wrap_fireworks(client: Any, witness: "Witness") -> "_OpenAIProxy":
    """Wrap an OpenAI client pointed at Fireworks AI with transparent witnessing.

    Identical to the OpenAI adapter but tags all InferenceRecords with
    provider="fireworks" for accurate lineage tracking.
    """
    return _OpenAIProxy(client, witness, path="", provider="fireworks")


def fireworks_client(
    witness: "Witness",
    api_key: str | None = None,
    **kwargs: Any,
) -> "_OpenAIProxy":
    """Create a witnessed Fireworks AI client in one call.

    Args:
        witness: Witness instance for anchoring.
        api_key: Fireworks API key (default: FIREWORKS_API_KEY env var).
        **kwargs: Additional kwargs passed to OpenAI().

    Returns:
        Witnessed proxy that behaves like an OpenAI client.
    """
    try:
        from openai import OpenAI
    except ImportError:
        raise ImportError(
            "openai package required for Fireworks AI adapter. "
            "Install: pip install openai"
        )

    client = OpenAI(
        base_url=DEFAULT_FIREWORKS_BASE_URL,
        api_key=api_key,
        **kwargs,
    )
    return wrap_fireworks(client, witness)


def is_fireworks_url(client: Any) -> bool:
    """Check if an OpenAI client is pointed at Fireworks AI."""
    base_url = _get_base_url(client)
    return "fireworks.ai" in base_url


def _get_base_url(client: Any) -> str:
    """Extract base_url string from a client."""
    base_url = getattr(client, "base_url", None)
    if base_url is None:
        return ""
    return str(base_url)
