"""SWT3 CLI -- swt3 exposure: regulatory exposure calculator.

Zero-friction, zero-network. Reads the bundled crosswalks.json to
determine which frameworks apply to a given jurisdiction and industry.

    swt3 exposure --jurisdiction EU
    swt3 exposure --jurisdiction US --industry fintech
    swt3 exposure --jurisdiction EU --json
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .crosswalk import _load


# ── Jurisdiction aliases (common names -> ISO codes used in data) ──

_JURISDICTION_ALIASES: Dict[str, List[str]] = {
    "eu": ["EU"],
    "us": ["US"],
    "uk": ["GB"],
    "gb": ["GB"],
    "china": ["CN"],
    "cn": ["CN"],
    "japan": ["JP"],
    "jp": ["JP"],
    "korea": ["KR"],
    "kr": ["KR"],
    "canada": ["CA"],
    "ca": ["CA"],
    "australia": ["AU"],
    "au": ["AU"],
    "singapore": ["SG"],
    "sg": ["SG"],
    "brazil": ["BR"],
    "br": ["BR"],
    "india": ["IN"],
    "global": [],  # matches all
}

# ── Industry -> namespace / keyword filter ──

_INDUSTRY_KEYWORDS: Dict[str, List[str]] = {
    "ai": ["AI", "NHI"],
    "construction": ["CON", "OSHA"],
    "healthcare": ["HCF", "HIPAA", "FDA", "MDR"],
    "fintech": ["FIN", "SR-11-7", "Basel", "PSD2"],
    "finance": ["FIN", "SR-11-7", "Basel", "PSD2"],
    "defense": ["CMMC", "NIST-800-171", "FedRAMP", "RMF", "ITAR"],
    "govcon": ["CMMC", "NIST-800-171", "FedRAMP", "RMF"],
    "energy": ["ADR", "NERC", "FERC", "EU-EED"],
    "automotive": ["ISO-26262", "UNECE", "EU-MACHINERY"],
    "manufacturing": ["EU-MACHINERY", "ISO-10218", "OSHA"],
    "telecom": ["FCC", "EU-EECC"],
    "insurance": ["NAIC", "Solvency"],
}


def _resolve_jurisdiction(raw: str) -> List[str]:
    """Resolve a jurisdiction string to ISO codes."""
    key = raw.lower().strip()
    if key in _JURISDICTION_ALIASES:
        return _JURISDICTION_ALIASES[key]
    # Assume it's an ISO code
    return [raw.upper()]


def _matches_industry(fw_id: str, fw_data: Dict[str, Any], industry: str) -> bool:
    """Check if a framework matches an industry filter."""
    keywords = _INDUSTRY_KEYWORDS.get(industry.lower(), [])
    if not keywords:
        return True  # unknown industry = show all
    searchable = f"{fw_id} {fw_data.get('name', '')} {fw_data.get('document', '')}".upper()
    return any(kw.upper() in searchable for kw in keywords)


def _days_until(date_str: str) -> Optional[int]:
    """Days until a deadline. Negative = overdue."""
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).days
        return delta
    except Exception:
        return None


def handle_exposure(args: List[str]) -> None:
    """Entry point for `swt3 exposure`."""
    # Parse flags
    jurisdiction = _get_flag(args, "--jurisdiction") or _get_flag(args, "-j")
    industry = _get_flag(args, "--industry") or _get_flag(args, "-i")
    use_json = "--json" in args
    use_md = "--markdown" in args or "--md" in args
    binding_filter = _get_flag(args, "--binding")  # mandatory, advisory, or None (all)
    show_all = "--all" in args

    if not jurisdiction and not industry and not show_all:
        _print_usage()
        return

    data = _load()
    frameworks = data.get("frameworks", {})
    by_framework = data.get("by_framework", {})

    # Filter
    jcodes = _resolve_jurisdiction(jurisdiction) if jurisdiction else []
    results: List[Dict[str, Any]] = []

    for fw_id, fw in frameworks.items():
        fw_jurisdictions = fw.get("jurisdictions", [])

        # Jurisdiction filter (empty jcodes = global = match all)
        if jcodes and not any(j in fw_jurisdictions for j in jcodes):
            continue

        # Industry filter
        if industry and not _matches_industry(fw_id, fw, industry):
            continue

        # Binding filter
        if binding_filter and fw.get("binding", "").lower() != binding_filter.lower():
            continue

        # Procedure count from by_framework
        proc_list = by_framework.get(fw_id, [])
        proc_count = len(proc_list) if isinstance(proc_list, list) else fw.get("procedure_count", 0)

        deadline = fw.get("enforcement_date", "")
        days_left = _days_until(deadline) if deadline else None

        results.append({
            "framework_id": fw_id,
            "name": fw.get("name", fw_id),
            "authority": fw.get("authority", ""),
            "document": fw.get("document", ""),
            "binding": fw.get("binding", "unknown"),
            "enforcement_date": deadline,
            "days_until_enforcement": days_left,
            "procedure_count": proc_count,
            "jurisdictions": fw_jurisdictions,
        })

    # Sort: mandatory first, then by deadline (soonest first), then name
    results.sort(key=lambda r: (
        0 if r["binding"] == "mandatory" else 1,
        r["days_until_enforcement"] if r["days_until_enforcement"] is not None else 99999,
        r["name"],
    ))

    if use_json:
        _output_json(results, jurisdiction, industry)
    elif use_md:
        _output_markdown(results, jurisdiction, industry)
    else:
        _output_table(results, jurisdiction, industry)


def _output_json(results: List[Dict[str, Any]], jurisdiction: Optional[str], industry: Optional[str]) -> None:
    output = {
        "query": {"jurisdiction": jurisdiction, "industry": industry},
        "framework_count": len(results),
        "mandatory_count": sum(1 for r in results if r["binding"] == "mandatory"),
        "total_procedures": sum(r["procedure_count"] for r in results),
        "frameworks": results,
    }
    print(json.dumps(output, indent=2))


def _output_markdown(results: List[Dict[str, Any]], jurisdiction: Optional[str], industry: Optional[str]) -> None:
    mandatory = sum(1 for r in results if r["binding"] == "mandatory")
    total_procs = sum(r["procedure_count"] for r in results)
    scope = []
    if jurisdiction:
        scope.append(f"Jurisdiction: {jurisdiction.upper()}")
    if industry:
        scope.append(f"Industry: {industry}")

    print(f"# Regulatory Exposure Report")
    print()
    if scope:
        print(f"**{' | '.join(scope)}**")
        print()
    print(f"- **{len(results)}** applicable frameworks ({mandatory} mandatory)")
    print(f"- **{total_procs}** total procedures required")
    print()
    print("| Framework | Binding | Deadline | Procedures |")
    print("|-----------|---------|----------|------------|")
    for r in results:
        deadline = r["enforcement_date"] or "-"
        days = r["days_until_enforcement"]
        if days is not None:
            if days < 0:
                deadline += f" (OVERDUE {abs(days)}d)"
            elif days < 365:
                deadline += f" ({days}d)"
        print(f"| {r['name']} | {r['binding']} | {deadline} | {r['procedure_count']} |")
    print()
    print("*Generated by swt3-ai. Zero network calls.*")


def _output_table(results: List[Dict[str, Any]], jurisdiction: Optional[str], industry: Optional[str]) -> None:
    tty = sys.stdout.isatty()
    B = "\033[1m" if tty else ""
    D = "\033[2m" if tty else ""
    R = "\033[0m" if tty else ""
    G = "\033[32m" if tty else ""
    Y = "\033[33m" if tty else ""
    RED = "\033[31m" if tty else ""
    C = "\033[36m" if tty else ""

    mandatory = sum(1 for r in results if r["binding"] == "mandatory")
    total_procs = sum(r["procedure_count"] for r in results)

    scope_parts = []
    if jurisdiction:
        scope_parts.append(f"Jurisdiction: {C}{jurisdiction.upper()}{R}")
    if industry:
        scope_parts.append(f"Industry: {C}{industry}{R}")

    sep = "\u2500" * 70

    print(f"\n  {B}SWT3 Exposure Report{R}")
    print(f"  {sep}")
    if scope_parts:
        print(f"  {' | '.join(scope_parts)}")
    print(f"  {B}{len(results)}{R} applicable frameworks ({RED if mandatory else D}{mandatory} mandatory{R})")
    print(f"  {B}{total_procs}{R} total procedures")
    print(f"  {sep}")

    if not results:
        print(f"\n  {D}No frameworks match this query.{R}")
        print(f"  {D}Try: swt3 exposure --jurisdiction EU{R}")
        print(f"  {D}     swt3 exposure --jurisdiction US --industry fintech{R}\n")
        return

    # Table
    # Column widths
    name_w = min(max(len(r["name"]) for r in results), 42)
    print()
    print(f"  {'Framework':<{name_w}}  {'Binding':<10}  {'Deadline':<22}  {'Procs':>5}")
    print(f"  {'\u2500' * name_w}  {'\u2500' * 10}  {'\u2500' * 22}  {'\u2500' * 5}")

    for r in results:
        name = r["name"]
        if len(name) > name_w:
            name = name[: name_w - 1] + "\u2026"

        binding = r["binding"]
        if binding == "mandatory":
            b_str = f"{RED}mandatory{R}"
        elif binding == "advisory":
            b_str = f"{D}advisory{R}"
        else:
            b_str = f"{D}{binding}{R}"

        deadline = r["enforcement_date"] or "-"
        days = r["days_until_enforcement"]
        if days is not None:
            if days < 0:
                deadline = f"{RED}{r['enforcement_date']} ({abs(days)}d overdue){R}"
            elif days < 180:
                deadline = f"{Y}{r['enforcement_date']} ({days}d){R}"
            elif days < 365:
                deadline = f"{G}{r['enforcement_date']} ({days}d){R}"
            else:
                deadline = f"{D}{r['enforcement_date']} ({days}d){R}"

        procs = r["procedure_count"]
        procs_str = f"{B}{procs}{R}" if procs > 50 else str(procs)

        # Pad binding manually since ANSI codes break alignment
        binding_pad = 10 - len(r["binding"])
        deadline_pad = 22 - len(r.get("enforcement_date", "-") or "-")
        if days is not None:
            tag = f" ({abs(days)}d{'overdue' if days < 0 else ''})" if days < 0 else f" ({days}d)"
            deadline_pad -= len(tag)

        print(f"  {name:<{name_w}}  {b_str}{' ' * max(binding_pad, 1)} {deadline}{' ' * max(0, 1)}  {procs_str:>5}")

    print(f"\n  {D}Zero network calls. Offline analysis from bundled crosswalks.json.{R}")
    print(f"  {D}Run swt3 crosswalk <procedure> for per-procedure mappings.{R}\n")


def _print_usage() -> None:
    tty = sys.stdout.isatty()
    B = "\033[1m" if tty else ""
    D = "\033[2m" if tty else ""
    R = "\033[0m" if tty else ""
    G = "\033[32m" if tty else ""
    C = "\033[36m" if tty else ""

    print(f"\n  {B}swt3 exposure{R} -- regulatory exposure calculator\n")
    print(f"  {B}Usage:{R}")
    print(f"    swt3 exposure {G}--jurisdiction{R} <code>  {D}ISO country or region (EU, US, UK, CN, ...){R}")
    print(f"    swt3 exposure {G}--industry{R} <name>      {D}Industry filter (ai, fintech, defense, ...){R}")
    print(f"    swt3 exposure {G}--all{R}                  {D}Show all frameworks{R}")
    print()
    print(f"  {B}Output:{R}")
    print(f"    {G}--json{R}       {D}Machine-readable JSON{R}")
    print(f"    {G}--markdown{R}   {D}Markdown table{R}")
    print(f"    {G}--binding{R} X  {D}Filter: mandatory or advisory{R}")
    print()
    print(f"  {B}Examples:{R}")
    print(f"    {C}swt3 exposure --jurisdiction EU{R}")
    print(f"    {C}swt3 exposure --jurisdiction US --industry fintech{R}")
    print(f"    {C}swt3 exposure --jurisdiction EU --binding mandatory{R}")
    print(f"    {C}swt3 exposure --all --json{R}")
    print()
    print(f"  {B}Jurisdictions:{R}")
    print(f"    {D}EU, US, UK, CN, JP, KR, CA, AU, SG, BR, IN, or any ISO 3166 code{R}")
    print()
    print(f"  {B}Industries:{R}")
    print(f"    {D}ai, construction, healthcare, fintech, defense, govcon,{R}")
    print(f"    {D}energy, automotive, manufacturing, telecom, insurance{R}")
    print()
    print(f"  {D}Zero network calls. Analysis from bundled crosswalks.json.{R}\n")


def _get_flag(args: List[str], flag: str) -> Optional[str]:
    """Extract --flag value from args list."""
    for i, a in enumerate(args):
        if a == flag and i + 1 < len(args):
            return args[i + 1]
    return None
