import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import type {
  GuardianModelsConfig,
  InstalledOllamaModel,
  ListenerEntry,
  ModelIntel,
  OutboundEntry,
  ParsedPosture,
  ScanDetail,
  ScanFinding,
  ScanSummary,
} from './types';

const ROOT_DIR = process.cwd();
const MODELS_FILE = path.join(ROOT_DIR, 'models.json');
const SCANS_DIR = path.join(ROOT_DIR, 'scans');
const BASELINE_FILE = path.join(ROOT_DIR, 'baseline.txt');

const DEFAULT_CONFIG: GuardianModelsConfig = {
  appName: 'Mac Guardian',
  activeModel: 'qwen3.8:27b',
  modelRoles: {
    security: 'qwen3.8:27b',
    code: 'qwen2.5-coder:32b',
    fast: 'gemma3:12b',
  },
  offlineModelGuide: [],
  onlineResearchChecklist: [],
};

export function readGuardianConfig(): GuardianModelsConfig {
  if (!fs.existsSync(MODELS_FILE)) return DEFAULT_CONFIG;
  try {
    const parsed = JSON.parse(fs.readFileSync(MODELS_FILE, 'utf8'));
    return { ...DEFAULT_CONFIG, ...parsed };
  } catch {
    return DEFAULT_CONFIG;
  }
}

export function writeGuardianConfig(next: GuardianModelsConfig): void {
  fs.writeFileSync(MODELS_FILE, JSON.stringify(next, null, 2) + '\n', 'utf8');
}

export function getMachineMetadata() {
  return {
    hostname: os.hostname(),
    arch: process.arch,
    ramGb: Math.round(os.totalmem() / 1024 ** 3),
    uptimeHours: Math.round(os.uptime() / 3600),
    baselineUpdatedAt: fs.existsSync(BASELINE_FILE)
      ? fs.statSync(BASELINE_FILE).mtime.toISOString()
      : null,
  };
}

export function listScanDates(): string[] {
  if (!fs.existsSync(SCANS_DIR)) return [];
  const dates = new Set<string>();
  for (const file of fs.readdirSync(SCANS_DIR)) {
    const match = file.match(/^(\d{4}-\d{2}-\d{2})\.(txt|report\.md)$/);
    if (match) dates.add(match[1]);
  }
  return [...dates].sort((a, b) => b.localeCompare(a));
}

function deriveStatus(foundCount: number, checkCount: number, raw: string): 'CLEAN' | 'REVIEW' | 'CRITICAL' {
  if (foundCount > 0 || raw.includes('[FOUND]')) return 'CRITICAL';
  if (checkCount > 0) return 'REVIEW';
  return 'CLEAN';
}

export function summarizeScanDate(date: string): ScanSummary {
  const txtPath = path.join(SCANS_DIR, `${date}.txt`);
  const repPath = path.join(SCANS_DIR, `${date}.report.md`);
  const hasRaw = fs.existsSync(txtPath);
  const hasReport = fs.existsSync(repPath);
  const rep = hasReport ? fs.readFileSync(repPath, 'utf8') : '';
  const raw = hasRaw ? fs.readFileSync(txtPath, 'utf8') : '';

  const foundCount = (rep.match(/^\[FOUND\]/gm) || []).length;
  const checkCount = (rep.match(/^\[CHECK\]/gm) || []).length;
  const targetStat = fs.statSync(hasReport ? repPath : txtPath);

  return {
    date,
    status: deriveStatus(foundCount, checkCount, hasReport ? '' : raw),
    foundCount,
    checkCount,
    hasReport,
    hasRaw,
    updatedAt: targetStat.mtime.toISOString(),
  };
}

function parseNetworkLines(rawText: string): { listeners: ListenerEntry[]; outbound: OutboundEntry[] } {
  const listeners: ListenerEntry[] = [];
  const outbound: OutboundEntry[] = [];
  for (const line of rawText.split('\n')) {
    const lm = line.match(/^\s*listen:\s+(\S+)\s+(\S+)\s+(\S+)/);
    if (lm) listeners.push({ process: lm[1], pid: lm[2], address: lm[3] });
    const om = line.match(/^\s*outbound by process:\s+(\d+)\s+(\S+)/);
    if (om) outbound.push({ count: Number(om[1]), process: om[2] });
  }
  return { listeners: listeners.slice(0, 30), outbound: outbound.slice(0, 14) };
}

function flagState(okPattern: RegExp, rawText: string, okWord = 'ENABLED', warnWord = 'REVIEW'): string {
  if (!rawText) return 'UNKNOWN';
  return okPattern.test(rawText) ? okWord : warnWord;
}

export function parsePosture(rawText: string): ParsedPosture {
  const net = parseNetworkLines(rawText);
  const fwOff = /Firewall is disabled|State = 0/i.test(rawText);
  const brewMatch = rawText.match(/Homebrew outdated \(\d+\):\s*(.+)/);
  const osMatch = rawText.match(/macOS:\s*(.+)/);

  return {
    sip: flagState(/System Integrity Protection status:\s*enabled/i, rawText),
    gatekeeper: flagState(/Gatekeeper:\s*assessments enabled/i, rawText),
    firewall: !rawText ? 'UNKNOWN' : fwOff ? 'DISABLED' : 'ENABLED',
    filevault: flagState(/FileVault is On/i, rawText),
    sshHygiene: flagState(/private key permissions look tight|directory found/i, rawText, 'TIGHT', 'CHECK'),
    macOSVersion: osMatch ? osMatch[1].trim() : 'macOS arm64',
    listeners: net.listeners,
    outbound: net.outbound,
    brewOutdated: brewMatch ? brewMatch[1].trim().split(/\s+/).filter(Boolean) : [],
  };
}

function extractFindings(reportMarkdown: string): ScanFinding[] {
  return reportMarkdown
    .split('\n')
    .filter((line) => line.startsWith('[FOUND]') || line.startsWith('[CHECK]'))
    .map((line) => ({
      severity: line.startsWith('[FOUND]') ? 'FOUND' : 'CHECK',
      detail: line.replace(/^\[(FOUND|CHECK)\]\s*/, ''),
    }));
}

export function readScanDetail(date: string): ScanDetail | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const txtPath = path.join(SCANS_DIR, `${date}.txt`);
  const repPath = path.join(SCANS_DIR, `${date}.report.md`);
  if (!fs.existsSync(txtPath) && !fs.existsSync(repPath)) return null;

  const summary = summarizeScanDate(date);
  const reportMarkdown = fs.existsSync(repPath) ? fs.readFileSync(repPath, 'utf8') : '';
  const rawScan = fs.existsSync(txtPath) ? fs.readFileSync(txtPath, 'utf8') : '';
  const baselineRaw = fs.existsSync(BASELINE_FILE) ? fs.readFileSync(BASELINE_FILE, 'utf8') : '';
  const sections = reportMarkdown.split(/^##\s+Plain-English.*$/m);

  return {
    ...summary,
    findings: extractFindings(reportMarkdown),
    aiNotes: sections.length > 1 ? sections[1].trim() : '',
    reportMarkdown,
    rawScan,
    posture: parsePosture(rawScan || baselineRaw),
  };
}

export function saveUpdatedReport(
  date: string,
  foundCount: number,
  findings: ScanFinding[],
  model: string,
  aiText: string
): void {
  const repPath = path.join(SCANS_DIR, `${date}.report.md`);
  const lines = findings.map((f) => `[${f.severity}] ${f.detail}`).join('\n');
  const content = `# Scan ${date} — ${foundCount} FOUND, new items:\n\n${lines}\n\n## Plain-English (AI via ${model}, advisory only)\n${aiText.trim()}\n`;
  fs.writeFileSync(repPath, content, 'utf8');
}

export function matchModelIntel(modelName: string, guide: ModelIntel[]): ModelIntel {
  const lower = modelName.toLowerCase();
  const sorted = [...guide].sort((a, b) => b.id.length - a.id.length);
  const hit = sorted.find((g) => lower.includes(g.id.toLowerCase()));
  if (hit) return hit;
  return {
    id: 'custom',
    label: modelName,
    role: 'Custom Local GGUF / Ollama Model',
    bestFor: 'Private local inference on Apple Silicon with zero cloud calls.',
    strengths: 'Zero token cost, full data sovereignty, instant offline availability.',
    ramFootprint: 'Fits within 48 GB unified RAM',
    researchFocus: 'Benchmark against Qwen3 and Gemma families on your security log diffs.',
  };
}

function parseManifestSizeGb(manifestPath: string): number {
  try {
    const raw = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const layers: { size?: number }[] = Array.isArray(raw.layers) ? raw.layers : [];
    const bytes = layers.reduce((acc, l) => acc + (l.size || 0), 0);
    return Number((bytes / 1024 ** 3).toFixed(2));
  } catch {
    return 0;
  }
}

export function discoverDiskOllamaModels(guide: ModelIntel[]): InstalledOllamaModel[] {
  const libDir = path.join(os.homedir(), '.ollama', 'models', 'manifests', 'registry.ollama.ai', 'library');
  if (!fs.existsSync(libDir)) return [];
  const results: InstalledOllamaModel[] = [];

  for (const familyDir of fs.readdirSync(libDir)) {
    const fullFamily = path.join(libDir, familyDir);
    if (!fs.statSync(fullFamily).isDirectory()) continue;
    for (const tag of fs.readdirSync(fullFamily)) {
      const tagFile = path.join(fullFamily, tag);
      if (!fs.statSync(tagFile).isFile()) continue;
      const name = `${familyDir}:${tag}`;
      results.push({
        name,
        sizeGb: parseManifestSizeGb(tagFile),
        family: familyDir,
        parameterSize: tag,
        quantization: 'GGUF',
        modifiedAt: fs.statSync(tagFile).mtime.toISOString(),
        loaded: false,
        intel: matchModelIntel(name, guide),
      });
    }
  }
  return results;
}
