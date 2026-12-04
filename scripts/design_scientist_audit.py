#!/usr/bin/env python3
"""Deterministic Design Scientist Audit: W3C WCAG 2.1 AA Contrast (including Zebra Rows & Ticker), Layout, and Bundle Check."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path("/Users/kendallreid/dev/mac-guardian")


def hex_to_rgb(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def rel_luminance(rgb: tuple[int, int, int]) -> float:
    ch = []
    for v in rgb:
        s = v / 255.0
        ch.append(s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4)
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]


def contrast_ratio(hex_fg: str, hex_bg: str) -> float:
    l1 = rel_luminance(hex_to_rgb(hex_fg))
    l2 = rel_luminance(hex_to_rgb(hex_bg))
    return round((max(l1, l2) + 0.05) / (min(l1, l2) + 0.05), 2)


TOKEN_PAIRS = [
    ("dark_primary_on_canvas", "#f8fafc", "#08090c"),
    ("dark_primary_on_surface", "#f8fafc", "#101319"),
    ("dark_primary_on_row_alt", "#f8fafc", "#141821"),
    ("dark_secondary_on_surface", "#cbd5e1", "#101319"),
    ("dark_secondary_on_row_alt", "#cbd5e1", "#141821"),
    ("dark_muted_on_surface", "#94a3b8", "#101319"),
    ("dark_muted_on_row_alt", "#94a3b8", "#141821"),
    ("dark_muted_on_ticker", "#94a3b8", "#0d1016"),
    ("dark_cta_btn", "#08090c", "#f8fafc"),
    ("dark_danger_panic_btn", "#ffffff", "#b91c1c"),
    ("dark_pill_emerald", "#6ee7b7", "#0f2e22"),
    ("dark_pill_amber", "#fcd34d", "#33240d"),
    ("dark_pill_rose", "#fda4af", "#36151a"),
    ("dark_pill_cyan", "#67e8f9", "#0d2a33"),
    ("light_primary_on_canvas", "#0f172a", "#f3f5f8"),
    ("light_primary_on_surface", "#0f172a", "#ffffff"),
    ("light_primary_on_row_alt", "#0f172a", "#f6f8fb"),
    ("light_secondary_on_surface", "#334155", "#ffffff"),
    ("light_secondary_on_row_alt", "#334155", "#f6f8fb"),
    ("light_muted_on_surface", "#475569", "#ffffff"),
    ("light_muted_on_row_alt", "#475569", "#f6f8fb"),
    ("light_muted_on_ticker", "#475569", "#e9edf3"),
    ("light_cta_btn", "#ffffff", "#0f172a"),
    ("light_danger_panic_btn", "#ffffff", "#b91c1c"),
    ("light_pill_emerald", "#166534", "#dcfce7"),
    ("light_pill_amber", "#92400e", "#fef3c7"),
    ("light_pill_rose", "#991b1b", "#fee2e2"),
    ("light_pill_cyan", "#155e75", "#cffafe"),
]


def audit_wcag() -> tuple[list[dict], int]:
    results = []
    failures = 0
    for name, fg, bg in TOKEN_PAIRS:
        ratio = contrast_ratio(fg, bg)
        passed = ratio >= 4.5
        if not passed:
            failures += 1
        results.append({"pair": name, "fg": fg, "bg": bg, "ratio": ratio, "wcag_aa": passed})
    return results, failures


def audit_surfaces_and_layout() -> dict:
    expected_testids = [
        "audit-view",
        "intel-view",
        "panic-view",
        "controls-view",
        "copilot-view",
        "models-view",
        "inspector-drawer",
        "btn-panic-header",
        "btn-panic-lockdown",
        "btn-theme-toggle",
    ]
    tsx_text = "\n".join(p.read_text() for p in (ROOT / "src").rglob("*.tsx"))
    missing = [tid for tid in expected_testids if tid not in tsx_text]
    has_zebra_list = "mg-list" in (ROOT / "src/index.css").read_text()
    has_section_dividers = "mg-section-divider" in tsx_text
    has_wider_sidebar = "w-[276px]" in (ROOT / "src/App.tsx").read_text()
    app_bundle = ROOT / "src-tauri/target/release/bundle/macos/MacGuardian.app"
    return {
        "all_testids_present": len(missing) == 0,
        "has_zebra_list": has_zebra_list,
        "has_section_dividers": has_section_dividers,
        "has_wider_sidebar": has_wider_sidebar,
        "app_bundle_exists": app_bundle.exists(),
    }


def main() -> int:
    wcag_rows, wcag_failures = audit_wcag()
    layout = audit_surfaces_and_layout()
    min_ratio = min(r["ratio"] for r in wcag_rows)
    score = 10.0 - (wcag_failures * 0.5)
    summary = {
        "design_scientist_score": round(score, 2),
        "wcag_aa_failures": wcag_failures,
        "min_contrast_ratio": min_ratio,
        "pairs_checked": len(wcag_rows),
        "layout_verification": layout,
    }
    print(json.dumps(summary, indent=2))
    return 0 if score >= 9.5 and wcag_failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
