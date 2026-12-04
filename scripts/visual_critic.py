#!/usr/bin/env python3
"""Design Scientist DOM + WCAG AA + Viewport Critic for Mac Guardian."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from playwright.sync_api import Page, sync_playwright

VIEWPORTS = [(1440, 900), (1024, 768)]
SURFACES = [
    ("audit_dark", "dark", "audit"),
    ("intel_dark", "dark", "intel"),
    ("panic_dark", "dark", "panic"),
    ("controls_dark", "dark", "controls"),
    ("copilot_dark", "dark", "copilot"),
    ("models_dark", "dark", "models"),
    ("audit_light", "light", "audit"),
    ("intel_light", "light", "intel"),
    ("panic_light", "light", "panic"),
]

DOM_AUDIT_JS = """() => {
  const docOverflow = document.documentElement.scrollWidth > document.documentElement.clientWidth;

  function parseRgb(str) {
    const m = str && str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
    if (!m) return null;
    return { r: +m[1], g: +m[2], b: +m[3], a: m[4] !== undefined ? +m[4] : 1 };
  }

  function luminance(c) {
    const ch = [c.r, c.g, c.b].map(v => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
  }

  function contrast(fg, bg) {
    const l1 = luminance(fg);
    const l2 = luminance(bg);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }

  function effectiveBg(el) {
    let cur = el;
    while (cur) {
      const bg = parseRgb(getComputedStyle(cur).backgroundColor);
      if (bg && bg.a > 0.1) return bg;
      cur = cur.parentElement;
    }
    return parseRgb(getComputedStyle(document.body).backgroundColor) || { r: 8, g: 9, b: 10, a: 1 };
  }

  let clipping = 0;
  let contrastIssues = 0;
  const lowContrastSamples = [];
  const nodes = Array.from(document.querySelectorAll('button, a, h1, h2, h3, p, span, div, code')).slice(0, 240);

  for (const el of nodes) {
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) continue;
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) < 0.8) continue;

    if (el.tagName === 'BUTTON' && el.scrollWidth > el.clientWidth + 4 && style.overflowX === 'hidden' && style.textOverflow !== 'ellipsis') {
      clipping += 1;
    }
    if (el.innerText && el.innerText.trim().length > 0 && el.children.length === 0) {
      const fg = parseRgb(style.color);
      const bg = effectiveBg(el);
      if (fg && bg) {
        const ratio = contrast(fg, bg);
        const fontSize = parseFloat(style.fontSize) || 13.5;
        const minRatio = fontSize >= 18 ? 3.0 : 4.5;
        if (ratio < minRatio) {
          contrastIssues += 1;
          if (lowContrastSamples.length < 4) {
            lowContrastSamples.push({ text: el.innerText.slice(0, 32), ratio: Math.round(ratio * 100) / 100 });
          }
        }
      }
    }
  }

  const bodyBg = getComputedStyle(document.body).backgroundColor;
  const polarityValid = (
    bodyBg === 'rgb(8, 9, 10)' ||
    bodyBg === 'rgb(247, 247, 248)' ||
    bodyBg === 'rgb(255, 255, 255)'
  );

  return {
    docOverflow,
    clipping,
    contrastIssues,
    polarityValid,
    bodyBg,
    lowContrastSamples,
  };
}"""


def ensure_theme(page: Page, desired_theme: str) -> None:
    current = page.evaluate("() => document.documentElement.getAttribute('data-theme') || 'dark'")
    if current != desired_theme:
        page.locator('[data-testid="btn-theme-toggle"]').click()
        page.wait_for_timeout(150)


def open_surface(page: Page, theme: str, tab: str) -> None:
    ensure_theme(page, theme)
    page.locator(f'[data-testid="nav-{tab}"]').click()
    page.locator(f'[data-testid="{tab}-view"]').wait_for(state="visible", timeout=8000)
    if tab == "audit":
        rows = page.locator('[data-testid^="scan-row-"]')
        if rows.count() > 1:
            rows.nth(1).click()
    page.wait_for_timeout(180)


def score_dom_audit(audit: dict[str, Any]) -> float:
    score = 10.0
    if audit["docOverflow"]:
        score -= 3.5
    score -= min(3.0, audit["clipping"] * 0.5)
    score -= min(2.5, audit["contrastIssues"] * 0.25)
    if not audit["polarityValid"]:
        score -= 1.0
    return max(0.0, round(score, 2))


def run_critic(base_url: str, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    details: list[dict[str, Any]] = []
    overflow_failures = 0
    clipping_issues = 0
    contrast_issues = 0

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for width, height in VIEWPORTS:
            context = browser.new_context(viewport={"width": width, "height": height})
            page = context.new_page()
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector('[data-testid="nav-audit"]', timeout=15000)
            for name, theme, tab in SURFACES:
                open_surface(page, theme, tab)
                shot_path = out_dir / f"{name}_{width}x{height}.png"
                page.screenshot(path=str(shot_path), full_page=False)
                audit = page.evaluate(DOM_AUDIT_JS)
                surface_score = score_dom_audit(audit)
                if audit["docOverflow"]:
                    overflow_failures += 1
                clipping_issues += int(audit["clipping"])
                contrast_issues += int(audit["contrastIssues"])
                details.append(
                    {
                        "surface": name,
                        "viewport": f"{width}x{height}",
                        "score": surface_score,
                        "screenshot": str(shot_path),
                        **audit,
                    }
                )
            context.close()
        browser.close()

    avg_score = round(sum(d["score"] for d in details) / max(1, len(details)), 2)
    return {
        "score": avg_score,
        "overflow_failures": overflow_failures,
        "clipping_issues": clipping_issues,
        "contrast_issues": contrast_issues,
        "details": details,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Mac Guardian Design Scientist Critic")
    parser.add_argument("--url", default="http://localhost:4321", help="Mac Guardian URL")
    parser.add_argument("--out-dir", default="artifacts/visual_critic", help="Screenshot output dir")
    args = parser.parse_args()
    report = run_critic(args.url, Path(args.out_dir))
    print(json.dumps(report, indent=2))
    if report["score"] < 9.5 or report["overflow_failures"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
