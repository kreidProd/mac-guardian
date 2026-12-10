#!/usr/bin/env node
/**
 * Design Scientist DOM + WCAG AA + Viewport Critic for Mac Guardian
 * Audits all 6 views (audit, intel, panic, controls, copilot, models) across 1440x900 and 1024x768 in Dark & Light modes.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire('/Users/kendallreid/dev/agent-dash/package.json');
const { chromium, webkit } = require('playwright');

const BASE_URL = process.env.GUARDIAN_URL || 'http://localhost:4321';
const OUT_DIR = process.env.OUT_DIR || '/Users/kendallreid/dev/mac-guardian/artifacts/visual_critic';

const VIEWPORTS = [
  [1440, 900],
  [1024, 768],
];

const SURFACES = [
  ['audit_dark', 'dark', 'audit'],
  ['intel_dark', 'dark', 'intel'],
  ['panic_dark', 'dark', 'panic'],
  ['controls_dark', 'dark', 'controls'],
  ['copilot_dark', 'dark', 'copilot'],
  ['models_dark', 'dark', 'models'],
  ['audit_light', 'light', 'audit'],
  ['intel_light', 'light', 'intel'],
  ['panic_light', 'light', 'panic'],
];

const DOM_AUDIT_FN = () => {
  const docOverflow = document.documentElement.scrollWidth > document.documentElement.clientWidth;

  function parseRgb(str) {
    const m = str && str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (!m) return null;
    return { r: +m[1], g: +m[2], b: +m[3], a: m[4] !== undefined ? +m[4] : 1 };
  }

  function luminance(c) {
    const ch = [c.r, c.g, c.b].map((v) => {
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
  const nodes = Array.from(
    document.querySelectorAll('button, a, h1, h2, h3, p, span, div, code')
  ).slice(0, 240);

  for (const el of nodes) {
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) continue;
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) < 0.8) {
      continue;
    }
    if (
      el.tagName === 'BUTTON' &&
      el.scrollWidth > el.clientWidth + 4 &&
      style.overflowX === 'hidden' &&
      style.textOverflow !== 'ellipsis'
    ) {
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
            lowContrastSamples.push({
              text: el.innerText.slice(0, 32),
              ratio: Math.round(ratio * 100) / 100,
            });
          }
        }
      }
    }
  }

  const bodyBg = getComputedStyle(document.body).backgroundColor;
  const polarityValid =
    bodyBg === 'rgb(8, 9, 10)' ||
    bodyBg === 'rgb(247, 247, 248)' ||
    bodyBg === 'rgb(255, 255, 255)';

  return { docOverflow, clipping, contrastIssues, polarityValid, bodyBg, lowContrastSamples };
};

function scoreAudit(a) {
  let score = 10.0;
  if (a.docOverflow) score -= 3.5;
  score -= Math.min(3.0, a.clipping * 0.5);
  score -= Math.min(2.5, a.contrastIssues * 0.25);
  if (!a.polarityValid) score -= 1.0;
  return Math.max(0, Math.round(score * 100) / 100);
}

async function launchBrowser() {
  try {
    return await webkit.launch({ headless: true });
  } catch {
    return await chromium.launch({ headless: true, args: ['--single-process', '--no-zygote'] });
  }
}

async function run() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const browser = await launchBrowser();
  const details = [];
  let overflowFailures = 0;
  let clippingIssues = 0;
  let contrastIssues = 0;

  for (const [width, height] of VIEWPORTS) {
    const context = await browser.newContext({ viewport: { width, height } });
    const page = await context.newPage();
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    await page.waitForSelector('[data-testid="nav-audit"]', { timeout: 15000 });

    for (const [name, theme, tab] of SURFACES) {
      const curTheme = await page.evaluate(
        () => document.documentElement.getAttribute('data-theme') || 'dark'
      );
      if (curTheme !== theme) {
        await page.locator('[data-testid="btn-theme-toggle"]').click();
        await page.waitForTimeout(150);
      }
      await page.locator(`[data-testid="nav-${tab}"]`).click();
      await page.locator(`[data-testid="${tab}-view"]`).waitFor({ state: 'visible', timeout: 8000 });
      await page.waitForTimeout(180);

      const shotPath = path.join(OUT_DIR, `${name}_${width}x${height}.png`);
      await page.screenshot({ path: shotPath, fullPage: false });
      const audit = await page.evaluate(DOM_AUDIT_FN);
      const s = scoreAudit(audit);
      if (audit.docOverflow) overflowFailures += 1;
      clippingIssues += audit.clipping;
      contrastIssues += audit.contrastIssues;
      details.push({ surface: name, viewport: `${width}x${height}`, score: s, screenshot: shotPath, ...audit });
    }
    await context.close();
  }

  await browser.close();
  const avgScore = Math.round((details.reduce((acc, d) => acc + d.score, 0) / details.length) * 100) / 100;
  const report = {
    score: avgScore,
    overflow_failures: overflowFailures,
    clipping_issues: clippingIssues,
    contrast_issues: contrastIssues,
    details,
  };
  console.log(JSON.stringify(report, null, 2));
  if (avgScore < 9.5 || overflowFailures > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
