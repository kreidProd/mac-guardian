import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  Bot,
  Cpu,
  Database,
  Moon,
  Play,
  RefreshCw,
  Shield,
  Sliders,
  Sun,
} from 'lucide-react';
import { guardianApi } from '@/lib/bridge';
import type {
  BootstrapPayload,
  IncidentReport,
  ModelRoles,
  PathInspection,
  ScanDetail,
} from '@/lib/types';
import { AuditView } from '@/components/AuditView';
import { ControlsView } from '@/components/ControlsView';
import { CopilotView } from '@/components/CopilotView';
import { DefenseIntelView } from '@/components/DefenseIntelView';
import { InspectorDrawer } from '@/components/InspectorDrawer';
import { ModelsView } from '@/components/ModelsView';
import { PanicConsoleView } from '@/components/PanicConsoleView';

type ActiveTab = 'audit' | 'intel' | 'panic' | 'controls' | 'copilot' | 'models';

const CACHE_KEY = 'mg_bootstrap_cache_v3';

const TAB_TITLES: Record<ActiveTab, string> = {
  audit: 'Continuous Security Audit & Log Timeline',
  intel: 'Post-Quantum Crypto (CNSA 2.0), Threat Datasets & Zero-Trust Posture',
  panic: 'Emergency Lockdown, Passive Route Attribution & ML-DSA-87 Vault',
  controls: 'System Protection Switches & LaunchAgents',
  copilot: 'Local Ollama Security Copilot ($0 Offline)',
  models: 'Offline Model Switcher & Monthly Recon Matrix',
};

function readLocalCache(): BootstrapPayload | null {
  try {
    const raw = window.localStorage.getItem(CACHE_KEY);
    return raw ? (JSON.parse(raw) as BootstrapPayload) : null;
  } catch {
    return null;
  }
}

function writeLocalCache(data: BootstrapPayload): void {
  try {
    window.localStorage.setItem(CACHE_KEY, JSON.stringify(data));
  } catch {
    // ignore storage quota
  }
}

function TelemetryTicker({ boot }: { boot: BootstrapPayload | null }) {
  const host = boot?.machine.hostname || 'Kendalls-MacBook-Pro';
  const online = boot?.intel.online ?? true;
  const localIp = boot?.intel.network.localIp || 'en0';
  const gateway = boot?.intel.network.gatewayIp || '—';
  const fwCtrl = boot?.controls.find((c) => c.id === 'firewall');
  const fwActive = fwCtrl?.enabled ?? false;
  const pqcSafe = (boot?.intel.pqc?.quantumSafeCount ?? 3) >= 3;
  const kevCount =
    boot?.intel.datasets.find((d) => d.id === 'cisa_kev')?.recordCount ?? 1810;

  return (
    <div
      className="h-9 px-7 border-b flex items-center justify-between gap-4 overflow-x-auto shrink-0 font-mono-tab text-[11px]"
      style={{ backgroundColor: 'var(--mg-ticker)', borderColor: 'var(--mg-border)' }}
    >
      <div className="flex items-center gap-5 whitespace-nowrap">
        <div className="flex items-center gap-1.5">
          <span style={{ color: 'var(--mg-muted)' }}>HOST</span>
          <span className="font-semibold">{host}</span>
        </div>
        <span style={{ color: 'var(--mg-border-strong)' }}>│</span>
        <div className="flex items-center gap-1.5">
          <span style={{ color: 'var(--mg-muted)' }}>LINK</span>
          <span
            className="font-bold"
            style={{ color: online ? 'var(--mg-emerald-fg)' : 'var(--mg-amber-fg)' }}
          >
            ● {online ? `ONLINE (${localIp})` : 'OFFLINE AIRGAP'}
          </span>
        </div>
        <span style={{ color: 'var(--mg-border-strong)' }}>│</span>
        <div className="flex items-center gap-1.5">
          <span style={{ color: 'var(--mg-muted)' }}>GATEWAY</span>
          <span className="font-semibold">{gateway}</span>
        </div>
        <span style={{ color: 'var(--mg-border-strong)' }}>│</span>
        <div className="flex items-center gap-1.5">
          <span style={{ color: 'var(--mg-muted)' }}>FIREWALL</span>
          <span
            className="font-bold"
            style={{ color: fwActive ? 'var(--mg-emerald-fg)' : 'var(--mg-amber-fg)' }}
          >
            ● {fwActive ? 'ACTIVE' : 'REVIEW'}
          </span>
        </div>
        <span style={{ color: 'var(--mg-border-strong)' }}>│</span>
        <div className="flex items-center gap-1.5">
          <span style={{ color: 'var(--mg-muted)' }}>PQC</span>
          <span
            className="font-bold"
            style={{ color: pqcSafe ? 'var(--mg-emerald-fg)' : 'var(--mg-amber-fg)' }}
          >
            ● {pqcSafe ? 'ML-KEM + ML-DSA-87' : 'UPGRADE'}
          </span>
        </div>
      </div>

      <div className="hidden xl:flex items-center gap-5 whitespace-nowrap">
        <div className="flex items-center gap-1.5">
          <span style={{ color: 'var(--mg-muted)' }}>CISA KEV</span>
          <span className="font-semibold">{kevCount.toLocaleString()} CVEs</span>
        </div>
        <span style={{ color: 'var(--mg-border-strong)' }}>│</span>
        <div className="flex items-center gap-1.5">
          <span style={{ color: 'var(--mg-muted)' }}>CORE</span>
          <span className="font-bold" style={{ color: 'var(--mg-emerald-fg)' }}>
            PURE RUST
          </span>
        </div>
      </div>
    </div>
  );
}

function KpiStrip({
  boot,
  selectedScan,
  onOpenTab,
}: {
  boot: BootstrapPayload | null;
  selectedScan: ScanDetail | null;
  onOpenTab: (t: ActiveTab) => void;
}) {
  const score = boot?.intel.postureScore ?? 92;
  const enabledDefenses = boot ? boot.controls.filter((c) => c.enabled).length : 0;
  const totalDefenses = boot ? boot.controls.length : 6;
  const openDeltas = selectedScan ? selectedScan.findings.length : 0;
  const online = boot?.intel.online ?? true;

  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <button
        type="button"
        onClick={() => onOpenTab('intel')}
        className="mg-card p-4 text-left cursor-pointer space-y-1 transition hover:opacity-95"
      >
        <div className="text-[11px] font-mono-tab uppercase tracking-wide" style={{ color: 'var(--mg-muted)' }}>
          Defense Posture Score
        </div>
        <div className="font-mono-tab text-xl font-bold">{score}/100</div>
        <div className="text-xs font-mono-tab" style={{ color: 'var(--mg-secondary)' }}>
          {online ? 'ONLINE · CNSA 2.0 + Live Feeds' : 'OFFLINE AIRGAP · Cached Feeds'}
        </div>
      </button>

      <button
        type="button"
        onClick={() => onOpenTab('audit')}
        className="mg-card p-4 text-left cursor-pointer space-y-1 transition hover:opacity-95"
      >
        <div className="text-[11px] font-mono-tab uppercase tracking-wide" style={{ color: 'var(--mg-muted)' }}>
          Selected Audit Status
        </div>
        <div className="font-mono-tab text-xl font-bold">
          {selectedScan?.status || 'READY'}
        </div>
        <div className="text-xs font-mono-tab" style={{ color: 'var(--mg-secondary)' }}>
          {selectedScan?.date || 'Auto-scanning'} · {openDeltas} delta(s)
        </div>
      </button>

      <button
        type="button"
        onClick={() => onOpenTab('controls')}
        className="mg-card p-4 text-left cursor-pointer space-y-1 transition hover:opacity-95"
      >
        <div className="text-[11px] font-mono-tab uppercase tracking-wide" style={{ color: 'var(--mg-muted)' }}>
          Active Defenses & Gateway
        </div>
        <div className="font-mono-tab text-xl font-bold">
          {enabledDefenses}/{totalDefenses} ON
        </div>
        <div className="text-xs font-mono-tab truncate" style={{ color: 'var(--mg-secondary)' }}>
          Router {boot?.intel.network.gatewayIp || '—'} · {boot?.intel.network.wildcardListeners.length || 0} wildcard port(s)
        </div>
      </button>

      <button
        type="button"
        onClick={() => onOpenTab('models')}
        className="mg-card p-4 text-left cursor-pointer space-y-1 transition hover:opacity-95"
      >
        <div className="text-[11px] font-mono-tab uppercase tracking-wide" style={{ color: 'var(--mg-muted)' }}>
          Local Ollama Engine
        </div>
        <div className="font-mono-tab text-xl font-bold truncate">
          {boot?.models.length || 0} Models
        </div>
        <div className="text-xs font-mono-tab truncate" style={{ color: 'var(--mg-secondary)' }}>
          {boot?.ollamaOnline ? 'Live daemon ($0)' : 'Offline disk manifests'}
        </div>
      </button>
    </div>
  );
}

function SidebarNavButton({
  id,
  label,
  badge,
  active,
  Icon,
  onSelect,
}: {
  id: ActiveTab;
  label: string;
  badge: string;
  active: boolean;
  Icon: React.ComponentType<{ className?: string }>;
  onSelect: (next: ActiveTab) => void;
}) {
  return (
    <button
      type="button"
      data-testid={`nav-${id}`}
      onClick={() => onSelect(id)}
      className="w-full h-10 px-3.5 rounded-lg flex items-center justify-between gap-2.5 text-[13.5px] font-medium transition cursor-pointer"
      style={{
        backgroundColor: active ? 'var(--mg-surface)' : 'transparent',
        color: active ? 'var(--mg-text)' : 'var(--mg-secondary)',
        border: active ? '1px solid var(--mg-border)' : '1px solid transparent',
        boxShadow: active ? 'var(--mg-shadow)' : 'none',
      }}
    >
      <div className="flex items-center gap-3 min-w-0">
        <Icon className="w-[17px] h-[17px] shrink-0" />
        <span className="truncate">{label}</span>
      </div>
      <span
        className="px-2 py-0.5 rounded text-[10px] font-mono-tab font-semibold shrink-0"
        style={{
          backgroundColor: active ? 'var(--mg-subtle)' : 'transparent',
          color: 'var(--mg-muted)',
        }}
      >
        {badge}
      </span>
    </button>
  );
}

function Sidebar({
  tab,
  boot,
  onSelectTab,
}: {
  tab: ActiveTab;
  boot: BootstrapPayload | null;
  onSelectTab: (next: ActiveTab) => void;
}) {
  const score = boot?.intel.postureScore ?? 92;
  const enabledCtrls = boot ? boot.controls.filter((c) => c.enabled).length : 6;
  const totalCtrls = boot ? boot.controls.length : 6;
  const fwActive = boot?.controls.find((c) => c.id === 'firewall')?.enabled ?? false;

  return (
    <aside
      className="w-[276px] shrink-0 border-r flex flex-col justify-between select-none"
      style={{ backgroundColor: 'var(--mg-sidebar)', borderColor: 'var(--mg-border)' }}
    >
      <div className="p-5 space-y-6 overflow-y-auto">
        <div className="flex items-center justify-between gap-2 px-1">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl mg-pill-emerald flex items-center justify-center">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="font-semibold text-[15px] leading-tight">Mac Guardian</div>
              <div className="text-[11px] font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                Rust Zero-Trust SOC
              </div>
            </div>
          </div>
          <span
            className={`px-2 py-0.5 rounded-md text-xs font-mono-tab font-bold ${
              score >= 85 ? 'mg-pill-emerald' : 'mg-pill-amber'
            }`}
          >
            {score}
          </span>
        </div>

        <div className="space-y-5">
          <div className="space-y-1.5">
            <div className="px-2 pb-1 flex items-center gap-2">
              <span
                className="text-[10.5px] font-mono-tab font-bold uppercase tracking-wider"
                style={{ color: 'var(--mg-muted)' }}
              >
                SOC Telemetry
              </span>
              <div className="flex-1 h-px" style={{ backgroundColor: 'var(--mg-border)' }} />
            </div>
            <SidebarNavButton
              id="audit"
              label="Audit & Timeline"
              badge={`${boot?.scans.length || 20}`}
              active={tab === 'audit'}
              Icon={Activity}
              onSelect={onSelectTab}
            />
            <SidebarNavButton
              id="intel"
              label="PQC & Zero-Trust"
              badge="CNSA2"
              active={tab === 'intel'}
              Icon={Database}
              onSelect={onSelectTab}
            />
          </div>

          <div className="space-y-1.5">
            <div className="px-2 pb-1 flex items-center gap-2">
              <span
                className="text-[10.5px] font-mono-tab font-bold uppercase tracking-wider"
                style={{ color: 'var(--mg-muted)' }}
              >
                Defense & Response
              </span>
              <div className="flex-1 h-px" style={{ backgroundColor: 'var(--mg-border)' }} />
            </div>
            <SidebarNavButton
              id="panic"
              label="Panic & Forensics"
              badge="ML-DSA"
              active={tab === 'panic'}
              Icon={AlertOctagon}
              onSelect={onSelectTab}
            />
            <SidebarNavButton
              id="controls"
              label="Controls & Agents"
              badge={`${enabledCtrls}/${totalCtrls}`}
              active={tab === 'controls'}
              Icon={Sliders}
              onSelect={onSelectTab}
            />
          </div>

          <div className="space-y-1.5">
            <div className="px-2 pb-1 flex items-center gap-2">
              <span
                className="text-[10.5px] font-mono-tab font-bold uppercase tracking-wider"
                style={{ color: 'var(--mg-muted)' }}
              >
                Offline AI Lab
              </span>
              <div className="flex-1 h-px" style={{ backgroundColor: 'var(--mg-border)' }} />
            </div>
            <SidebarNavButton
              id="copilot"
              label="Offline AI Chat"
              badge="$0"
              active={tab === 'copilot'}
              Icon={Bot}
              onSelect={onSelectTab}
            />
            <SidebarNavButton
              id="models"
              label="Models & Recon"
              badge={`${boot?.models.length || 0}`}
              active={tab === 'models'}
              Icon={Cpu}
              onSelect={onSelectTab}
            />
          </div>
        </div>
      </div>

      <div className="p-4 border-t" style={{ borderColor: 'var(--mg-border)' }}>
        <div className="mg-card overflow-hidden text-xs font-mono-tab">
          <div
            className="px-3.5 py-2 border-b text-[10px] font-bold uppercase tracking-wider flex items-center justify-between"
            style={{ backgroundColor: 'var(--mg-card-header)', borderColor: 'var(--mg-border)', color: 'var(--mg-muted)' }}
          >
            <span>System Telemetry</span>
            <span>{score}/100</span>
          </div>
          <div className="mg-list">
            <div className="px-3.5 py-2 flex items-center justify-between">
              <span style={{ color: 'var(--mg-muted)' }}>Host</span>
              <span className="truncate max-w-[140px] font-semibold">
                {boot?.machine.hostname || 'macOS arm64'}
              </span>
            </div>
            <div className="px-3.5 py-2 flex items-center justify-between">
              <span style={{ color: 'var(--mg-muted)' }}>Link</span>
              <span
                className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                  boot?.intel.online ? 'mg-pill-emerald' : 'mg-pill-amber'
                }`}
              >
                {boot?.intel.online ? 'ONLINE' : 'OFFLINE AIRGAP'}
              </span>
            </div>
            <div className="px-3.5 py-2 flex items-center justify-between">
              <span style={{ color: 'var(--mg-muted)' }}>Firewall</span>
              <span
                className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                  fwActive ? 'mg-pill-emerald' : 'mg-pill-amber'
                }`}
              >
                {fwActive ? 'ACTIVE' : 'DISABLED'}
              </span>
            </div>
            <div className="px-3.5 py-2 flex items-center justify-between">
              <span style={{ color: 'var(--mg-muted)' }}>Crypto</span>
              <span className="px-1.5 py-0.5 rounded text-[10px] font-bold mg-pill-emerald">
                CNSA 2.0 PQC
              </span>
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}

export default function App() {
  const initialCache = readLocalCache();
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [tab, setTab] = useState<ActiveTab>('audit');
  const [boot, setBoot] = useState<BootstrapPayload | null>(initialCache);
  const [selectedScan, setSelectedScan] = useState<ScanDetail | null>(initialCache?.latestScan ?? null);
  const [activeIncident, setActiveIncident] = useState<IncidentReport | null>(
    initialCache?.incidents[0] ?? null
  );
  const [inspection, setInspection] = useState<PathInspection | null>(null);
  const [pendingPrompt, setPendingPrompt] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [scanning, setScanning] = useState<boolean>(false);
  const [reanalyzing, setReanalyzing] = useState<boolean>(false);
  const [syncingIntel, setSyncingIntel] = useState<boolean>(false);
  const [scanningOsv, setScanningOsv] = useState<boolean>(false);
  const [runningPanic, setRunningPanic] = useState<boolean>(false);
  const [reversingInc, setReversingInc] = useState<boolean>(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3400);
  }, []);

  const applyBootstrap = useCallback((data: BootstrapPayload) => {
    setBoot(data);
    writeLocalCache(data);
    setSelectedScan((prev) => prev || data.latestScan);
    setActiveIncident((prev) => prev || data.incidents[0] || null);
  }, []);

  const loadBootstrap = useCallback(async () => {
    setLoading(true);
    try {
      const diskCached = await guardianApi.cachedBootstrap();
      if (diskCached) applyBootstrap(diskCached);
      const fresh = await guardianApi.bootstrap();
      applyBootstrap(fresh);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [applyBootstrap, notify]);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  async function handleRunScan(rebaseline: boolean) {
    setScanning(true);
    try {
      const detail = await guardianApi.runScan(rebaseline);
      setSelectedScan(detail);
      applyBootstrap(await guardianApi.bootstrap());
      notify(rebaseline ? 'Clean baseline updated.' : `Audit ${detail.date} completed.`);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  }

  async function handleSyncDatasets() {
    setSyncingIntel(true);
    try {
      const nextIntel = await guardianApi.syncDatasets();
      setBoot((prev) => {
        if (!prev) return prev;
        const next = { ...prev, intel: nextIntel };
        writeLocalCache(next);
        return next;
      });
      notify('Synced CISA KEV + Abuse.ch Feodo C2 + OSV feeds over X25519MLKEM768 TLS.');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    } finally {
      setSyncingIntel(false);
    }
  }

  async function handleRunOsv() {
    setScanningOsv(true);
    try {
      const osv = await guardianApi.runOsvAudit();
      setBoot((prev) => (prev ? { ...prev, intel: { ...prev.intel, osv } } : prev));
      notify(`OSV lockfile scan complete (${osv.vulnCount} advisory findings).`);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    } finally {
      setScanningOsv(false);
    }
  }

  async function handleTriggerPanic(containNetwork: boolean) {
    setRunningPanic(true);
    setTab('panic');
    try {
      const rep = await guardianApi.triggerPanic(containNetwork);
      setActiveIncident(rep);
      applyBootstrap(await guardianApi.bootstrap());
      notify(
        containNetwork
          ? `LOCKDOWN ENGAGED (${rep.incidentId}): Wi-Fi severed & ML-DSA-87 vault sealed.`
          : `Forensic sweep ${rep.incidentId} captured & ML-DSA-87 signed.`
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningPanic(false);
    }
  }

  async function handleReverseEngineer(incidentId: string) {
    setReversingInc(true);
    try {
      const updated = await guardianApi.reverseEngineerIncident(incidentId);
      setActiveIncident(updated);
      applyBootstrap(await guardianApi.bootstrap());
      notify('Offline reverse-engineering & immunization report updated.');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    } finally {
      setReversingInc(false);
    }
  }

  function handleAskAi(prompt: string) {
    setInspection(null);
    setPendingPrompt(prompt);
    setTab('copilot');
  }

  function renderActiveView() {
    if (!boot) return null;
    if (tab === 'intel') {
      return (
        <DefenseIntelView
          intel={boot.intel}
          syncing={syncingIntel}
          scanningOsv={scanningOsv}
          onSyncDatasets={() => void handleSyncDatasets()}
          onRunOsv={() => void handleRunOsv()}
          onSealSnapshot={async () => {
            await guardianApi.sealSnapshot();
            applyBootstrap(await guardianApi.bootstrap());
            notify('Immutable baseline snapshot sealed & signed with ML-DSA-87.');
          }}
        />
      );
    }
    if (tab === 'panic') {
      return (
        <PanicConsoleView
          incidents={boot.incidents}
          activeIncident={activeIncident}
          wifiPowered={boot.intel.network.wifiPowered}
          runningPanic={runningPanic}
          reversing={reversingInc}
          onSelectIncident={setActiveIncident}
          onTriggerPanic={(contain) => void handleTriggerPanic(contain)}
          onRestoreWifi={async () => {
            await guardianApi.restoreNetwork();
            applyBootstrap(await guardianApi.bootstrap());
            notify('Wi-Fi interface restored.');
          }}
          onSeverProcess={async (pid, bin) => {
            await guardianApi.severProcess(pid, bin);
            notify(`Severed PID ${pid} and quarantined binary.`);
            applyBootstrap(await guardianApi.bootstrap());
          }}
          onReverseEngineer={(id) => void handleReverseEngineer(id)}
          onInspectPath={async (p) => setInspection(await guardianApi.inspectPath(p))}
        />
      );
    }
    if (tab === 'controls') {
      return (
        <ControlsView
          controls={boot.controls}
          launchItems={boot.launchItems}
          busyId={busyId}
          onToggleControl={async (id, en) => {
            setBusyId(id);
            await guardianApi.toggleControl(id, en);
            applyBootstrap(await guardianApi.bootstrap());
            setBusyId(null);
            notify('Protection state updated.');
          }}
          onToggleAgent={async (plist, en) => {
            setBusyId(plist);
            const launchItems = await guardianApi.toggleLaunchAgent(plist, en);
            setBoot((prev) => (prev ? { ...prev, launchItems } : prev));
            setBusyId(null);
            notify(en ? 'LaunchAgent loaded.' : 'LaunchAgent unloaded.');
          }}
          onInspectPath={async (p) => setInspection(await guardianApi.inspectPath(p))}
          onRevealPath={(p) => void guardianApi.revealPath(p)}
        />
      );
    }
    if (tab === 'copilot') {
      return (
        <CopilotView
          activeModel={boot.activeModel}
          modelRoles={boot.modelRoles}
          installedModels={boot.models}
          ollamaOnline={boot.ollamaOnline}
          latestScanDate={selectedScan?.date || null}
          pendingPrompt={pendingPrompt}
          onConsumePrompt={() => setPendingPrompt(null)}
          onSendChat={(msgs, attach, mdl) => guardianApi.chat(msgs, attach, mdl)}
        />
      );
    }
    if (tab === 'models') {
      return (
        <ModelsView
          activeModel={boot.activeModel}
          modelRoles={boot.modelRoles}
          ollamaOnline={boot.ollamaOnline}
          installedModels={boot.models}
          offlineGuide={boot.offlineModelGuide}
          researchChecklist={boot.onlineResearchChecklist}
          busyModel={busyId}
          onSelectActive={async (m) => {
            setBusyId(m);
            await guardianApi.selectModel(m, boot.modelRoles);
            applyBootstrap(await guardianApi.bootstrap());
            setBusyId(null);
            notify(`Active offline model set to ${m}.`);
          }}
          onAssignRole={async (r: keyof ModelRoles, m: string) => {
            setBusyId(m);
            await guardianApi.selectModel(boot.activeModel, { ...boot.modelRoles, [r]: m });
            applyBootstrap(await guardianApi.bootstrap());
            setBusyId(null);
            notify(`Assigned ${m} to ${r} slot.`);
          }}
          onUnloadModel={async (m) => {
            setBusyId(m);
            await guardianApi.unloadModel(m);
            applyBootstrap(await guardianApi.bootstrap());
            setBusyId(null);
            notify(`Unloaded ${m} from unified RAM.`);
          }}
        />
      );
    }
    return (
      <AuditView
        scans={boot.scans}
        selectedScan={selectedScan}
        controls={boot.controls}
        activeModel={boot.activeModel}
        scanning={scanning}
        reanalyzing={reanalyzing}
        onSelectDate={async (d) => setSelectedScan(await guardianApi.getScan(d))}
        onRunScan={(rb) => void handleRunScan(rb)}
        onReanalyze={async () => {
          if (!selectedScan) return;
          setReanalyzing(true);
          setSelectedScan(await guardianApi.reanalyzeScan(selectedScan.date, boot.activeModel));
          setReanalyzing(false);
          notify('Local Ollama advisory refreshed.');
        }}
        onApproveFinding={async (line) => {
          if (!selectedScan) return;
          setSelectedScan(await guardianApi.approveFinding(line, selectedScan.date));
          applyBootstrap(await guardianApi.bootstrap());
          notify('Approved item into baseline.txt.');
        }}
        onInspectPath={async (p) => setInspection(await guardianApi.inspectPath(p))}
        onRevealPath={(p) => void guardianApi.revealPath(p)}
        onAskAi={handleAskAi}
        onJumpControls={() => setTab('controls')}
        onUpgradeBrew={async (pkg) => {
          notify('Running brew upgrade…');
          await guardianApi.upgradeBrew(pkg);
          notify('Homebrew upgrade complete.');
        }}
      />
    );
  }

  const headerScore = boot?.intel.postureScore ?? 92;

  return (
    <div className="flex h-screen w-screen overflow-hidden">
      <Sidebar tab={tab} boot={boot} onSelectTab={setTab} />

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header
          className="h-14 px-7 border-b flex items-center justify-between gap-3 shrink-0"
          style={{ backgroundColor: 'var(--mg-surface)', borderColor: 'var(--mg-border)' }}
        >
          <div className="flex items-center gap-3 min-w-0">
            <h1 className="font-semibold text-[15px] truncate">{TAB_TITLES[tab]}</h1>
            <button
              type="button"
              onClick={() => setTab('intel')}
              className={`px-2.5 py-1 rounded-md text-xs font-mono-tab font-bold cursor-pointer inline-flex items-center gap-1.5 ${
                headerScore >= 85 ? 'mg-pill-emerald' : 'mg-pill-amber'
              }`}
            >
              <Shield className="w-3.5 h-3.5" />
              <span>Score {headerScore}/100</span>
            </button>
            {boot && (
              <button
                type="button"
                onClick={() => setTab('models')}
                className="px-2.5 py-1 rounded-md text-xs font-mono-tab border cursor-pointer hidden xl:inline-flex items-center gap-1.5"
                style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
              >
                <Cpu className="w-3.5 h-3.5" />
                <span>{boot.activeModel}</span>
              </button>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              data-testid="btn-panic-header"
              onClick={() => setTab('panic')}
              className="mg-btn-danger !h-8 !px-3 !text-xs"
            >
              <AlertOctagon className="w-3.5 h-3.5" />
              Panic Button
            </button>
            <button
              type="button"
              data-testid="btn-scan-header"
              disabled={scanning}
              onClick={() => void handleRunScan(false)}
              className="mg-btn-primary !h-8 !text-xs"
            >
              <Play className="w-3.5 h-3.5" />
              {scanning ? 'Scanning…' : 'Run Audit'}
            </button>
            <button
              type="button"
              onClick={() => void loadBootstrap()}
              className="mg-btn-secondary !h-8 !px-2.5"
              aria-label="Refresh telemetry"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <button
              type="button"
              data-testid="btn-theme-toggle"
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              className="mg-btn-secondary !h-8 !px-2.5"
              aria-label="Toggle color theme"
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </button>
          </div>
        </header>

        <TelemetryTicker boot={boot} />

        <main className="flex-1 overflow-y-auto p-7 space-y-7">
          {toast && (
            <div className="mg-card px-5 py-3 text-xs font-medium flex items-center justify-between">
              <span>{toast}</span>
              <button
                type="button"
                onClick={() => setToast(null)}
                className="text-xs underline cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          )}

          <KpiStrip boot={boot} selectedScan={selectedScan} onOpenTab={setTab} />
          {renderActiveView()}
        </main>
      </div>

      <InspectorDrawer
        inspection={inspection}
        onClose={() => setInspection(null)}
        onReveal={(p) => void guardianApi.revealPath(p)}
        onAskAi={handleAskAi}
      />
    </div>
  );
}
