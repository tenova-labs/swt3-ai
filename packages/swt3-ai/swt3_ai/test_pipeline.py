"""SWT3 Pipeline Test -- end-to-end smoke test.

Mints a real anchor, verifies the fingerprint, and checks WAL persistence.
Works with zero config (creates a temp witness if no swt3.yaml).

Run with:
    swt3 test
    swt3 test --json

Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

# ── Colors (TTY-aware) ──

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
AMBER = "\033[33m"
CYAN = "\033[36m"
WHITE = "\033[37m"

if not sys.stdout.isatty():
    RESET = BOLD = DIM = RED = GREEN = AMBER = CYAN = WHITE = ""


@dataclass
class TestStep:
    name: str
    status: str = "pass"  # pass | fail | skip
    duration_ms: int = 0
    detail: str = ""
    error: str = ""


def _run_steps(use_config: bool) -> List[TestStep]:
    steps: List[TestStep] = []
    witness = None
    minted_fp = ""
    tenant_id = ""

    # Step 1: Config loaded
    t0 = time.monotonic()
    try:
        if use_config:
            from .config import load_full_config
            loaded = load_full_config()
            tenant_id = loaded.witness_kwargs.get("tenant_id", "")
            steps.append(TestStep(
                name="Config loaded",
                duration_ms=int((time.monotonic() - t0) * 1000),
                detail=f"tenant={tenant_id}" if tenant_id else "no tenant_id",
            ))
        else:
            tenant_id = f"SWT3_TEST_{int(time.time())}"
            steps.append(TestStep(
                name="Config loaded",
                duration_ms=int((time.monotonic() - t0) * 1000),
                detail=f"no swt3.yaml, using temp tenant={tenant_id}",
            ))
    except Exception as e:
        steps.append(TestStep(
            name="Config loaded",
            status="fail",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(e),
        ))
        return steps

    # Step 2: Witness created
    t0 = time.monotonic()
    wal_dir = tempfile.mkdtemp(prefix="swt3-test-")
    try:
        from .witness import Witness
        if use_config:
            from .config import load_full_config
            loaded = load_full_config()
            kw = dict(loaded.witness_kwargs)
            if not kw.get("wal_path"):
                kw["wal_path"] = wal_dir
            witness = Witness(**kw)
        else:
            witness = Witness(tenant_id=tenant_id, clearing_level=1, wal_path=wal_dir)
        steps.append(TestStep(
            name="Witness created",
            duration_ms=int((time.monotonic() - t0) * 1000),
        ))
    except Exception as e:
        steps.append(TestStep(
            name="Witness created",
            status="fail",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(e),
        ))
        return steps

    # Step 3: Anchor minted
    t0 = time.monotonic()
    try:
        result = witness.witness_governance_framework(
            controls_defined=10,
            controls_active=10,
        )
        minted_fp = result.anchor_fingerprint
        minted_proc = result.procedure_id  # AI-GOV.1
        if not minted_fp:
            raise ValueError("No fingerprint returned")
        steps.append(TestStep(
            name=f"Anchor minted ({minted_proc})",
            duration_ms=int((time.monotonic() - t0) * 1000),
            detail=f"fp={minted_fp}",
        ))
    except Exception as e:
        steps.append(TestStep(
            name="Anchor minted",
            status="fail",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(e),
        ))
        return steps

    # Step 4: Fingerprint verified
    t0 = time.monotonic()
    try:
        from .fingerprint import mint_fingerprint
        recomputed = mint_fingerprint(
            tenant_id,
            minted_proc,
            result.factor_a,
            result.factor_b,
            result.factor_c,
            result.fingerprint_timestamp_ms,
        )
        if recomputed != minted_fp:
            raise ValueError(f"Mismatch: {recomputed} != {minted_fp}")
        steps.append(TestStep(
            name="Fingerprint verified",
            duration_ms=int((time.monotonic() - t0) * 1000),
            detail="SHA-256 recompute matches",
        ))
    except Exception as e:
        steps.append(TestStep(
            name="Fingerprint verified",
            status="fail",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(e),
        ))

    # Step 5: WAL write confirmed
    t0 = time.monotonic()
    try:
        import re as _re
        safe = _re.sub(r"[^a-zA-Z0-9_-]", "_", tenant_id)
        wal_path = Path(os.path.join(wal_dir, f"{safe}.wal"))
        if not wal_path.is_file():
            raise FileNotFoundError(f"WAL not found: {wal_path}")
        # Read last line
        with open(wal_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        if not lines:
            raise ValueError("WAL is empty")
        last = json.loads(lines[-1].strip())
        if last.get("fingerprint") != minted_fp:
            raise ValueError(f"Last WAL entry fingerprint mismatch")
        steps.append(TestStep(
            name="WAL write confirmed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            detail=f"{len(lines)} entries in WAL",
        ))
    except Exception as e:
        steps.append(TestStep(
            name="WAL write confirmed",
            status="fail",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(e),
        ))

    # Step 6: API connectivity (optional)
    t0 = time.monotonic()
    api_key = os.environ.get("SWT3_API_KEY", "")
    endpoint = os.environ.get("SWT3_ENDPOINT", "https://sovereign.tenova.io")

    if use_config:
        try:
            from .config import load_full_config
            loaded = load_full_config()
            api_key = api_key or loaded.witness_kwargs.get("api_key", "")
            endpoint = loaded.witness_kwargs.get("endpoint", endpoint)
        except Exception:
            pass

    if not api_key:
        steps.append(TestStep(
            name="API connectivity",
            status="skip",
            duration_ms=int((time.monotonic() - t0) * 1000),
            detail="no api_key configured",
        ))
    else:
        try:
            from urllib.request import Request, urlopen
            url = f"{endpoint.rstrip('/')}/api/v1/health"
            req = Request(url, headers={"Authorization": f"Bearer {api_key}"})
            with urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            status_val = data.get("status", "unknown")
            if status_val != "ok":
                raise ValueError(f"API status: {status_val}")
            steps.append(TestStep(
                name="API connectivity",
                duration_ms=int((time.monotonic() - t0) * 1000),
                detail=f"status=ok",
            ))
        except Exception as e:
            steps.append(TestStep(
                name="API connectivity",
                status="fail",
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=str(e),
            ))

    # Cleanup temp WAL
    try:
        import shutil
        shutil.rmtree(wal_dir, ignore_errors=True)
    except Exception:
        pass

    return steps


def _print_results(steps: List[TestStep], use_json: bool = False) -> None:
    if use_json:
        passed = sum(1 for s in steps if s.status == "pass")
        failed = sum(1 for s in steps if s.status == "fail")
        skipped = sum(1 for s in steps if s.status == "skip")
        total_ms = sum(s.duration_ms for s in steps)
        print(json.dumps({
            "steps": [
                {
                    "name": s.name,
                    "status": s.status,
                    "duration_ms": s.duration_ms,
                    "detail": s.detail,
                    "error": s.error,
                }
                for s in steps
            ],
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total_ms": total_ms,
        }, indent=2))
        return

    print(f"\n  {CYAN}{BOLD}SWT3 Pipeline Test{RESET}\n")

    icons = {"pass": f"{GREEN}PASS{RESET}", "fail": f"{RED}FAIL{RESET}", "skip": f"{AMBER}SKIP{RESET}"}

    for i, s in enumerate(steps):
        icon = icons.get(s.status, "????")
        dots = "." * max(1, 34 - len(s.name))
        print(f"  {i + 1}. {s.name} {dots} {icon}  {DIM}({s.duration_ms}ms){RESET}")
        if s.error:
            print(f"     {RED}{s.error}{RESET}")
        elif s.detail and s.status == "skip":
            print(f"     {DIM}{s.detail}{RESET}")

    passed = sum(1 for s in steps if s.status == "pass")
    failed = sum(1 for s in steps if s.status == "fail")
    skipped = sum(1 for s in steps if s.status == "skip")
    total_ms = sum(s.duration_ms for s in steps)

    parts = [f"{passed}/{passed + failed} passed"]
    if skipped:
        parts.append(f"{skipped} skipped")
    summary = ", ".join(parts)

    print(f"\n  {summary}. Total: {total_ms}ms.")

    if failed == 0:
        print(f"  {GREEN}Pipeline is healthy.{RESET}\n")
    else:
        print(f"  {RED}Pipeline has failures.{RESET}\n")


def handle_test(args: List[str]) -> None:
    """CLI handler for `swt3 test`."""
    use_json = "--json" in args

    # Check if config exists
    has_config = Path("swt3.yaml").is_file() or Path(".swt3.yaml").is_file()

    steps = _run_steps(use_config=has_config)
    _print_results(steps, use_json=use_json)

    if any(s.status == "fail" for s in steps):
        sys.exit(1)
