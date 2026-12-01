"""SWT3 AI Witness SDK -- xAI Grok Adapter.

Wraps an OpenAI client pointed at xAI's API with transparent witnessing.
xAI exposes an OpenAI-compatible API (chat.completions.create),
so this adapter delegates to the OpenAI proxy with provider="xai".

Usage:
    from swt3_ai.adapters.grok import wrap_grok

    witness = Witness(endpoint="...", api_key="...", tenant_id="...")
    client = openai.OpenAI(
        base_url="https://api.x.ai/v1",
        api_key="xai-...",
    )
    witnessed = wrap_grok(client, witness)

    response = witnessed.chat.completions.create(
        model="grok-3",
        messages=[{"role": "user", "content": "Hello"}],
    )

Also auto-detected by witness.wrap() when the client's base_url
hostname is "api.x.ai".

Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
"""

from __future__ import annotations

from typing import Any, TYPE_CHECKING

from .openai import _OpenAIProxy

if TYPE_CHECKING:
    from ..witness import Witness

DEFAULT_GROK_BASE_URL = "https://api.x.ai/v1"


def wrap_grok(client: Any, witness: "Witness") -> "_OpenAIProxy":
    """Wrap an OpenAI client pointed at xAI with transparent witnessing.

    Identical to the OpenAI adapter but tags all InferenceRecords with
    provider="xai" for accurate lineage tracking.
    """
    return _OpenAIProxy(client, witness, path="", provider="xai")


def grok_client(
    witness: "Witness",
    api_key: str | None = None,
    **kwargs: Any,
) -> "_OpenAIProxy":
    """Create a witnessed xAI Grok client in one call.

    Args:
        witness: Witness instance for anchoring.
        api_key: xAI API key (default: XAI_API_KEY env var).
        **kwargs: Additional kwargs passed to OpenAI().

    Returns:
        Witnessed proxy that behaves like an OpenAI client.
    """
    try:
        from openai import OpenAI
    except ImportError:
        raise ImportError(
            "openai package required for xAI Grok adapter. "
            "Install: pip install openai"
        )

    client = OpenAI(
        base_url=DEFAULT_GROK_BASE_URL,
        api_key=api_key,
        **kwargs,
    )
    return wrap_grok(client, witness)


def is_grok_url(client: Any) -> bool:
    """Check if an OpenAI client is pointed at xAI (strict hostname match).

    Uses strict '://api.x.ai' prefix matching to avoid false positives
    with other .ai domains (context.ai, matrix.ai, etc.).
    """
    base_url = _get_base_url(client)
    return "://api.x.ai" in base_url


def _get_base_url(client: Any) -> str:
    """Extract base_url string from a client."""
    base_url = getattr(client, "base_url", None)
    if base_url is None:
        return ""
    return str(base_url)
