"""Version strings must come from swt3_ai.__version__, never a literal.

Hardcoded versions drifted for many releases (evidence metadata reported
0.6.1 while the package was 8.x).
"""
import re
import tomllib
from pathlib import Path

import swt3_ai
from swt3_ai import cli, doctor, mock_server, upgrade, verify_chain
from swt3_ai.exporters import chain_monitor

PKG = Path(swt3_ai.__file__).parent


def test_pyproject_matches_dunder_version():
    pyproject = tomllib.loads((PKG.parent / "pyproject.toml").read_text())
    assert pyproject["project"]["version"] == swt3_ai.__version__


def test_tool_banners_use_package_version():
    for module in (cli, doctor, mock_server, upgrade, verify_chain):
        assert module.VERSION == swt3_ai.__version__, module.__name__


def test_audit_report_metadata_default():
    assert chain_monitor.AuditReportMetadata().sdk_version == swt3_ai.__version__


def test_no_hardcoded_version_literals():
    # VERSION = "1.2.3" | sdk_version="1.2.3" | sdk_version: str = "1.2.3"
    pattern = re.compile(r"""\b(VERSION|sdk_version)\s*(?::[^=\n]*)?=\s*["']\d+\.\d+\.\d+["']""")
    offenders = []
    for path in PKG.rglob("*.py"):
        if path.name == "__init__.py" and path.parent == PKG:
            continue  # the single source of truth
        for i, line in enumerate(path.read_text().splitlines(), 1):
            if pattern.search(line):
                offenders.append(f"{path.relative_to(PKG.parent)}:{i}  {line.strip()}")
    assert offenders == [], "Hardcoded versions:\n" + "\n".join(offenders)
