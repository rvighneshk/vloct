#!/usr/bin/env python3
"""Build-time Nuclei template curator.

Keeps only a lean, high-signal, non-headless, non-code subset (<= 750 templates)
so Nuclei stays well below 280 MB RSS inside the 8 GB dev host memory budget.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

CATEGORY_CAPS = {
    "http/cves": 350,
    "http/misconfiguration": 150,
    "http/exposures": 150,
    "ssl": 50,
    "dns": 50,
}

MISCONFIG_PRIORITY_KEYWORDS = (
    "cors",
    "header",
    "csp",
    "hsts",
    "x-frame",
    "directory",
    "listing",
    "swagger",
    "openapi",
    "graphql",
    "actuator",
    "debug",
    "trace",
    "server-status",
    "phpinfo",
    "metrics",
    "prometheus",
    "kibana",
    "grafana",
    "jenkins",
    "docker",
    "kubernetes",
    "admin",
)


def _is_safe_http_template(text: str) -> bool:
    lowered = text.lower()
    if "\nheadless:" in lowered or "\ncode:" in lowered or "\njavascript:" in lowered:
        return False
    if "\nworkflows:" in lowered:
        return False
    return True


def _is_kev_cve_template(text: str) -> bool:
    lowered = text.lower()
    if "cve-id:" not in lowered:
        return False
    for line in lowered.splitlines():
        stripped = line.strip()
        if stripped.startswith("tags:") and ("kev" in stripped or "cisa" in stripped):
            return True
    return False


def prune_templates(root: Path) -> None:
    if not root.is_dir():
        raise SystemExit(f"Template root not found: {root}")

    keep_files: set[Path] = set()

    for rel_dir, cap in CATEGORY_CAPS.items():
        cat_dir = root / rel_dir
        if not cat_dir.is_dir():
            continue
        candidates = sorted(cat_dir.rglob("*.yaml"))

        selected: list[Path] = []
        fallback: list[Path] = []

        for path in candidates:
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if not _is_safe_http_template(content):
                continue

            if rel_dir == "http/cves":
                if _is_kev_cve_template(content):
                    selected.append(path)
            elif rel_dir == "http/misconfiguration":
                name_lower = path.name.lower()
                if any(kw in name_lower for kw in MISCONFIG_PRIORITY_KEYWORDS):
                    selected.append(path)
                else:
                    fallback.append(path)
            else:
                selected.append(path)

        chosen = selected[:cap]
        if len(chosen) < cap and fallback:
            chosen.extend(fallback[: cap - len(chosen)])
        keep_files.update(chosen)

    # Remove everything not in keep_files
    for item in list(root.iterdir()):
        if item.name == ".git":
            shutil.rmtree(item, ignore_errors=True)
            continue
        if item.is_file():
            if item not in keep_files:
                item.unlink(missing_ok=True)
        elif item.is_dir():
            for sub in list(item.rglob("*")):
                if sub.is_file() and sub not in keep_files:
                    sub.unlink(missing_ok=True)

    # Clean empty directories bottom-up
    for d in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if d.is_dir():
            try:
                next(d.iterdir())
            except StopIteration:
                d.rmdir()

    final_count = len(list(root.rglob("*.yaml")))
    print(f"[prune_templates] Retained {final_count} curated templates in {root}")
    if final_count == 0 or final_count > 800:
        raise SystemExit(f"Unexpected template count after pruning: {final_count}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: prune_templates.py <nuclei_templates_dir>")
    prune_templates(Path(sys.argv[1]))
