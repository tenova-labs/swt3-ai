"""SWT3 AI Witness SDK -- OpenRouter Adapter.

Wraps an OpenAI client pointed at OpenRouter with transparent witnessing.
OpenRouter exposes an OpenAI-compatible API (chat.completions.create),
so this adapter delegates to the OpenAI proxy with provider="openrouter".

Usage:
    from swt3_ai.adapters.openrouter import wrap_openrouter

    witness = Witness(endpoint="...", api_key="...", tenant_id="...")
    client = openai.OpenAI(
        base_url="https://api.openrouter.ai/v1",
        api_key="sk-or-...",
    )
    witnessed = wrap_openrouter(client, witness)

    response = witnessed.chat.completions.create(
        model="anthropic/claude-sonnet-4-6",
        messages=[{"role": "user", "content": "Hello"}],
    )

Also auto-detected by witness.wrap() when the client's base_url
contains "api.openrouter.ai".

Limitation: OpenRouter routing metadata (x-model, x-provider response
headers) is NOT auto-extracted.  The OpenAI SDK does not expose HTTP
response headers.  Users who need AI-ROUTE.2 witnessing should call
witness.witness_routing_decision() manually.

Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
"""

from __future__ import annotations

from typing import Any, TYPE_CHECKING

from .openai import _OpenAIProxy

if TYPE_CHECKING:
    from ..witness import Witness

DEFAULT_OPENROUTER_BASE_URL = "https://api.openrouter.ai/v1"


def wrap_openrouter(client: Any, witness: "Witness") -> "_OpenAIProxy":
    """Wrap an OpenAI client pointed at OpenRouter with transparent witnessing.

    Identical to the OpenAI adapter but tags all InferenceRecords with
    provider="openrouter" for accurate lineage tracking.
    """
    return _OpenAIProxy(client, witness, path="", provider="openrouter")


def openrouter_client(
    witness: "Witness",
    api_key: str | None = None,
    **kwargs: Any,
) -> "_OpenAIProxy":
    """Create a witnessed OpenRouter client in one call.

    Args:
        witness: Witness instance for anchoring.
        api_key: OpenRouter API key (default: OPENROUTER_API_KEY env var).
        **kwargs: Additional kwargs passed to OpenAI().

    Returns:
        Witnessed proxy that behaves like an OpenAI client.
    """
    try:
        from openai import OpenAI
    except ImportError:
        raise ImportError(
            "openai package required for OpenRouter adapter. "
            "Install: pip install openai"
        )

    client = OpenAI(
        base_url=DEFAULT_OPENROUTER_BASE_URL,
        api_key=api_key,
        **kwargs,
    )
    return wrap_openrouter(client, witness)


def is_openrouter_url(client: Any) -> bool:
    """Check if an OpenAI client is pointed at OpenRouter (strict hostname)."""
    base_url = _get_base_url(client)
    return "://api.openrouter.ai" in base_url


def _get_base_url(client: Any) -> str:
    """Extract base_url string from a client."""
    base_url = getattr(client, "base_url", None)
    if base_url is None:
        return ""
    return str(base_url)
