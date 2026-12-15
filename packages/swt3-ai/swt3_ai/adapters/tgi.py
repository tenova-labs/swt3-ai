"""SWT3 AI Witness SDK -- HuggingFace TGI Adapter.

Wraps an OpenAI client pointed at a HuggingFace Text Generation Inference
(TGI) server with transparent witnessing. TGI exposes an OpenAI-compatible
API at /v1/chat/completions.

Usage:
    from openai import OpenAI
    from swt3_ai.adapters.tgi import wrap_tgi

    witness = Witness(endpoint="...", api_key="...", tenant_id="...")
    client = OpenAI(base_url="http://localhost:8080/v1", api_key="na")
    witnessed = wrap_tgi(client, witness)

    response = witnessed.chat.completions.create(
        model="tgi",
        messages=[{"role": "user", "content": "Hello"}],
    )

NOT auto-detected by witness.wrap() because TGI's default port 8080 is
too generic. Use wrap_tgi() or tgi_client() explicitly.

Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
"""

from __future__ import annotations

from typing import Any, TYPE_CHECKING

from .openai import _OpenAIProxy

if TYPE_CHECKING:
    from ..witness import Witness

DEFAULT_TGI_BASE_URL = "http://localhost:8080/v1"


def wrap_tgi(client: Any, witness: "Witness") -> "_OpenAIProxy":
    """Wrap an OpenAI client (pointed at TGI) with transparent witnessing.

    Identical to the OpenAI adapter but tags all InferenceRecords with
    provider="tgi" for accurate lineage tracking.
    """
    return _OpenAIProxy(client, witness, path="", provider="tgi")


def tgi_client(
    witness: "Witness",
    base_url: str = DEFAULT_TGI_BASE_URL,
    api_key: str = "na",
    **kwargs: Any,
) -> "_OpenAIProxy":
    """Create a witnessed TGI client in one call.

    Args:
        witness: Witness instance for anchoring.
        base_url: TGI server URL (default: http://localhost:8080/v1).
        api_key: API key (TGI default: "na" -- not required).
        **kwargs: Additional kwargs passed to OpenAI().
    """
    try:
        from openai import OpenAI
    except ImportError:
        raise ImportError(
            "openai package required for TGI adapter. "
            "Install: pip install swt3-ai[openai]"
        )

    client = OpenAI(base_url=base_url, api_key=api_key, **kwargs)
    return wrap_tgi(client, witness)
