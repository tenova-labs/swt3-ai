"""SWT3 Watch -- live tail of witness anchors.

Like `docker logs -f` or `stripe listen`, but for governance anchors.
Tails the local Write-Ahead Log and renders each anchor as it lands.

Run with:
    swt3 watch
    swt3 watch --filter AI-INF.1
    swt3 watch --json | jq .verdict
    swt3 watch --agent orchestrator --tail 0

Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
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

AGENT_COLORS = [CYAN, AMBER, GREEN, "\033[35m", "\033[34m", "\033[91m"]

if not sys.stdout.isatty():
    RESET = BOLD = DIM = RED = GREEN = AMBER = CYAN = WHITE = ""
    AGENT_COLORS = [""] * 6


def _agent_color(agent_id: str) -> str:
    if not agent_id:
        return ""
    idx = sum(ord(c) for c in agent_id) % len(AGENT_COLORS)
    return AGENT_COLORS[idx]


def _safe_tenant(tenant_id: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", tenant_id)


def _wal_path(tenant_id: str) -> Path:
    safe = _safe_tenant(tenant_id)
    return Path(os.path.join(tempfile.gettempdir(), "swt3-wal", f"{safe}.wal"))


def _resolve_tenant(args: List[str]) -> str:
    """Resolve tenant_id from --tenant flag or swt3.yaml."""
    # Check --tenant flag
    for i, a in enumerate(args):
        if a == "--tenant" and i + 1 < len(args):
            return args[i + 1]

    # Try swt3.yaml
    for name in ("swt3.yaml", ".swt3.yaml"):
        p = Path(name)
        if p.is_file():
            try:
                import yaml
                with open(p, "r", encoding="utf-8") as f:
                    raw = yaml.safe_load(f)
                if isinstance(raw, dict) and raw.get("tenant_id"):
                    return raw["tenant_id"]
            except Exception:
                pass

    # Check env
    env_val = os.environ.get("SWT3_TENANT_ID", "")
    if env_val:
        return env_val

    return ""


def _fmt_time_ms(ts_ms: int) -> str:
    try:
        dt = datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc)
        return dt.strftime("%H:%M:%S")
    except (OSError, ValueError):
        return "??:??:??"


def _parse_wal_line(line: str) -> Optional[dict]:
    """Parse a WAL JSONL line into a display dict."""
    line = line.strip()
    if not line:
        return None
    try:
        entry = json.loads(line)
    except json.JSONDecodeError:
        return None

    payload = entry.get("payload", {})
    proc = payload.get("procedure_id", "")
    if not proc:
        return None

    return {
        "procedure_id": proc,
        "verdict": payload.get("verdict", "PASS"),
        "agent_id": payload.get("agent_id", ""),
        "model_id": payload.get("ai_model_id", ""),
        "latency_ms": payload.get("ai_latency_ms"),
        "fingerprint": entry.get("fingerprint", ""),
        "timestamp_ms": payload.get("fingerprint_timestamp_ms", 0),
        "clearing_level": payload.get("clearing_level", 1),
        "seq": entry.get("seq", 0),
    }


def _render_line(rec: dict) -> str:
    """Render a single anchor as a formatted terminal line."""
    ts = _fmt_time_ms(rec["timestamp_ms"])
    agent = rec["agent_id"]
    proc = rec["procedure_id"]
    verdict = rec["verdict"]
    model = rec["model_id"] or "-"
    latency = f"{rec['latency_ms']}ms" if rec["latency_ms"] else "-"
    fp = rec["fingerprint"]

    ac = _agent_color(agent)
    vc = GREEN if verdict == "PASS" else RED if verdict == "FAIL" else AMBER

    agent_str = f"{ac}{agent[:20]:<20}{RESET}" if agent else f"{DIM}{'':<20}{RESET}"
    proc_str = f"{CYAN}{proc:<14}{RESET}"
    verdict_str = f"{vc}{verdict:<4}{RESET}"
    model_str = f"{model[:16]:<16}"
    latency_str = f"{latency:>7}"
    fp_str = f"{DIM}{fp}{RESET}"

    return f"  {DIM}{ts}{RESET}  {agent_str} {proc_str} {verdict_str}  {model_str} {latency_str}  {fp_str}"


def _render_json(rec: dict) -> str:
    """Render a single anchor as NDJSON."""
    return json.dumps(rec, separators=(",", ":"))


def _matches_filter(rec: dict, proc_filter: str, agent_filter: str) -> bool:
    if proc_filter:
        if not rec["procedure_id"].upper().startswith(proc_filter.upper()):
            return False
    if agent_filter:
        if agent_filter.lower() not in rec["agent_id"].lower():
            return False
    return True


def handle_watch(args: List[str]) -> None:
    """CLI handler for `swt3 watch`."""
    # Parse flags
    use_json = "--json" in args
    proc_filter = ""
    agent_filter = ""
    tail_count = 10

    for i, a in enumerate(args):
        if a == "--filter" and i + 1 < len(args):
            proc_filter = args[i + 1]
        elif a == "--agent" and i + 1 < len(args):
            agent_filter = args[i + 1]
        elif a == "--tail" and i + 1 < len(args):
            try:
                tail_count = int(args[i + 1])
            except ValueError:
                pass

    tenant_id = _resolve_tenant(args)
    if not tenant_id:
        print(f"\n  {RED}No tenant_id found.{RESET}", file=sys.stderr)
        print(f"  {DIM}Run: swt3 init (or pass --tenant <id>){RESET}\n", file=sys.stderr)
        sys.exit(1)

    wal = _wal_path(tenant_id)

    if not use_json:
        print(f"\n  {CYAN}{BOLD}SWT3 Watch{RESET} {DIM}--{RESET} {WHITE}{tenant_id}{RESET}")
        print(f"  {DIM}WAL: {wal}{RESET}")
        filters = []
        if proc_filter:
            filters.append(f"procedure={proc_filter}")
        if agent_filter:
            filters.append(f"agent={agent_filter}")
        if filters:
            print(f"  {DIM}Filters: {', '.join(filters)}{RESET}")
        print(f"  {DIM}Ctrl+C to stop.{RESET}")
        print()

    # Show tail of existing lines
    if wal.is_file() and tail_count > 0:
        try:
            with open(wal, "r", encoding="utf-8") as f:
                all_lines = f.readlines()
            tail_lines = all_lines[-tail_count:] if len(all_lines) > tail_count else all_lines
            for line in tail_lines:
                rec = _parse_wal_line(line)
                if rec and _matches_filter(rec, proc_filter, agent_filter):
                    if use_json:
                        print(_render_json(rec), flush=True)
                    else:
                        print(_render_line(rec), flush=True)
        except OSError:
            pass

    # Live tail
    count = 0
    start_time = time.monotonic()

    # Track file position
    file_pos = 0
    if wal.is_file():
        try:
            file_pos = os.path.getsize(wal)
        except OSError:
            pass

    try:
        waiting_printed = False
        while True:
            if not wal.is_file():
                if not waiting_printed and not use_json:
                    print(f"  {DIM}Waiting for first anchor...{RESET}", end="\r", flush=True)
                    waiting_printed = True
                time.sleep(0.25)
                continue

            try:
                current_size = os.path.getsize(wal)
            except OSError:
                time.sleep(0.25)
                continue

            if current_size <= file_pos:
                # File might have been rotated (smaller than before)
                if current_size < file_pos:
                    file_pos = 0
                else:
                    time.sleep(0.25)
                    continue

            # Read new content
            try:
                with open(wal, "r", encoding="utf-8") as f:
                    f.seek(file_pos)
                    new_data = f.read()
                    file_pos = f.tell()
            except OSError:
                time.sleep(0.25)
                continue

            if waiting_printed and not use_json:
                # Clear the waiting message
                print(" " * 40, end="\r", flush=True)
                waiting_printed = False

            for line in new_data.split("\n"):
                rec = _parse_wal_line(line)
                if not rec:
                    continue
                if not _matches_filter(rec, proc_filter, agent_filter):
                    continue

                count += 1
                if use_json:
                    print(_render_json(rec), flush=True)
                else:
                    print(_render_line(rec), flush=True)

            time.sleep(0.25)

    except KeyboardInterrupt:
        elapsed = time.monotonic() - start_time
        if elapsed < 60:
            dur = f"{elapsed:.0f}s"
        elif elapsed < 3600:
            dur = f"{int(elapsed // 60)}m {int(elapsed % 60)}s"
        else:
            dur = f"{int(elapsed // 3600)}h {int((elapsed % 3600) // 60)}m"

        if not use_json:
            print(f"\n\n  {DIM}{count} anchors observed in {dur}.{RESET}\n")
