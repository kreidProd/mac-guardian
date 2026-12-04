import React from 'react';
import {
  AlertOctagon,
  Cpu,
  Eye,
  GitBranch,
  Lock,
  Radio,
  Scissors,
  ShieldAlert,
  Wifi,
  WifiOff,
} from 'lucide-react';
import type { IncidentReport } from '@/lib/types';

interface PanicConsoleViewProps {
  incidents: IncidentReport[];
  activeIncident: IncidentReport | null;
  wifiPowered: boolean;
  runningPanic: boolean;
  reversing: boolean;
  onSelectIncident: (inc: IncidentReport) => void;
  onTriggerPanic: (containNetwork: boolean) => void;
  onRestoreWifi: () => void;
  onSeverProcess: (pid: number, binaryPath?: string) => void;
  onReverseEngineer: (incidentId: string) => void;
  onInspectPath: (path: string) => void;
}

function SectionLabel({ index, title, meta }: { index: string; title: string; meta: string }) {
  return (
    <div className="mg-section-divider">
      <span className="font-mono-tab text-[11px] font-bold tracking-wider uppercase" style={{ color: 'var(--mg-muted)' }}>
        {index} · {title}
      </span>
      <div className="mg-section-divider-line" />
      <span className="font-mono-tab text-[11px]" style={{ color: 'var(--mg-muted)' }}>
        {meta}
      </span>
    </div>
  );
}

export function PanicConsoleView({
  incidents,
  activeIncident,
  wifiPowered,
  runningPanic,
  reversing,
  onSelectIncident,
  onTriggerPanic,
  onRestoreWifi,
  onSeverProcess,
  onReverseEngineer,
  onInspectPath,
}: PanicConsoleViewProps) {
  const current = activeIncident || incidents[0] || null;

  return (
    <div data-testid="panic-view" className="space-y-6">
      <SectionLabel
        index="01"
        title="Emergency Containment & ML-DSA-87 Evidence Vault"
        meta={wifiPowered ? 'RADIO ARMED' : 'CONTAINED'}
      />

      <div className="mg-card p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5 max-w-2xl">
            <div className="flex items-center gap-2">
              <AlertOctagon className="w-5 h-5" style={{ color: 'var(--mg-rose-fg)' }} />
              <h2 className="font-semibold text-base">
                Emergency Incident Lockdown — “Cut the Head of the Snake”
              </h2>
            </div>
            <p className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
              Captures volatile kernel sockets, gateway ARP MAC, and parent-child PID lineage into a read-only <strong>ML-DSA-87 post-quantum signed vault</strong> before cutting Wi-Fi, then passively traces the router hop offline with zero active packets sent to remote peers.
            </p>
          </div>

          <div className="flex items-center gap-2.5 flex-wrap">
            <button
              type="button"
              data-testid="btn-panic-drill"
              disabled={runningPanic}
              onClick={() => onTriggerPanic(false)}
              className="mg-btn-secondary"
            >
              <Radio className="w-4 h-4" />
              {runningPanic ? 'Capturing…' : 'Forensic Sweep (Keep Wi-Fi ON)'}
            </button>
            <button
              type="button"
              data-testid="btn-panic-lockdown"
              disabled={runningPanic}
              onClick={() => onTriggerPanic(true)}
              className="mg-btn-danger"
            >
              <WifiOff className="w-4 h-4" />
              {runningPanic ? 'Locking Down…' : 'PANIC LOCKDOWN (Cut All Connections)'}
            </button>
            {!wifiPowered && (
              <button type="button" onClick={onRestoreWifi} className="mg-btn-primary">
                <Wifi className="w-4 h-4" />
                Restore Wi-Fi
              </button>
            )}
          </div>
        </div>

        {incidents.length > 0 && (
          <div className="flex items-center gap-2 flex-wrap pt-2 border-t" style={{ borderColor: 'var(--mg-divider)' }}>
            <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
              Sealed Incident Bundles:
            </span>
            {incidents.map((inc) => (
              <button
                key={inc.incidentId}
                type="button"
                onClick={() => onSelectIncident(inc)}
                className="h-7 px-3 rounded-md border text-xs font-mono-tab cursor-pointer"
                style={{
                  backgroundColor: current?.incidentId === inc.incidentId ? 'var(--mg-subtle)' : 'transparent',
                  borderColor: 'var(--mg-border)',
                }}
              >
                {inc.incidentId}
              </button>
            ))}
          </div>
        )}
      </div>

      {!current ? (
        <div className="mg-card p-6 text-xs" style={{ color: 'var(--mg-muted)' }}>
          No incident captures recorded yet. Run <strong>Forensic Sweep (Keep Wi-Fi ON)</strong> anytime to test passive router attribution, socket lineage, and ML-DSA-87 vault signing without dropping your connection.
        </div>
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="mg-card p-5 space-y-3">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <span className="font-semibold text-sm font-mono-tab">{current.incidentId}</span>
                <div className="flex items-center gap-1.5">
                  {current.pqcVerified && (
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold mg-pill-emerald inline-flex items-center gap-1">
                      <Lock className="w-3 h-3" />
                      ML-DSA-87 VERIFIED
                    </span>
                  )}
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold ${
                      current.networkContained ? 'mg-pill-rose' : 'mg-pill-cyan'
                    }`}
                  >
                    {current.networkContained ? 'NETWORK SEVERED' : 'PASSIVE FORENSIC SWEEP'}
                  </span>
                </div>
              </div>
              <div className="space-y-2 text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                {current.killChainSummary.map((line, i) => (
                  <div key={i}>{line}</div>
                ))}
              </div>
              <div className="text-[11px] font-mono-tab truncate pt-1" style={{ color: 'var(--mg-muted)' }}>
                Immutable Vault: {current.vaultDir}
              </div>
            </div>

            <div className="mg-card p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-sm">Permanent Immunization Rules</span>
                <button
                  type="button"
                  disabled={reversing}
                  onClick={() => onReverseEngineer(current.incidentId)}
                  className="mg-btn-primary !h-8 !text-xs"
                >
                  <Cpu className="w-3.5 h-3.5" />
                  {reversing ? 'Reverse-Engineering…' : 'Offline AI Reverse-Engineer'}
                </button>
              </div>
              <ul className="space-y-2 text-xs list-disc pl-4 leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                {current.immunizationRules.map((r, idx) => (
                  <li key={idx}>{r}</li>
                ))}
              </ul>
            </div>
          </div>

          {current.aiReverseEngineering && (
            <div className="mg-card p-5 space-y-2">
              <div className="text-xs font-semibold font-mono-tab">
                Offline AI Attack Recreation & Root-Cause Analysis (Zero Active Network Exposure)
              </div>
              <div className="text-xs whitespace-pre-wrap leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                {current.aiReverseEngineering}
              </div>
            </div>
          )}

          <SectionLabel
            index="02"
            title="Flagged Snake-Head Candidates"
            meta={`${current.snakeHeads.length} SUSPECTS`}
          />

          <div className="mg-card overflow-hidden">
            <div className="mg-card-header flex items-center justify-between">
              <div className="flex items-center gap-2 font-semibold text-xs">
                <ShieldAlert className="w-4 h-4" />
                <span>Process Candidates ({current.snakeHeads.length})</span>
              </div>
              <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                Kill PID + Strip `chmod 000` Quarantine
              </span>
            </div>

            {current.snakeHeads.length === 0 ? (
              <div className="p-5 text-xs mg-pill-emerald font-medium">
                Zero active reverse-shell IOAs, Feodo C2 matches, or unsigned WAN binaries detected in this capture.
              </div>
            ) : (
              <div className="mg-list">
                {current.snakeHeads.map((s) => (
                  <div key={s.pid} className="mg-list-row flex flex-wrap items-center justify-between gap-4">
                    <div className="space-y-1 flex-1 min-w-[240px]">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold mg-pill-rose">
                          {s.severity}
                        </span>
                        <span className="font-mono-tab text-xs font-semibold">
                          {s.process} (PID {s.pid} · PPID {s.ppid})
                        </span>
                        <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                          {s.signer}
                        </span>
                      </div>
                      <div className="text-xs font-mono-tab break-all" style={{ color: 'var(--mg-secondary)' }}>
                        {s.commandLine}
                      </div>
                      <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
                        {s.reason}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {s.binaryPath.startsWith('/') && (
                        <button
                          type="button"
                          onClick={() => onInspectPath(s.binaryPath)}
                          className="mg-btn-secondary !h-8 !text-xs"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          Inspect
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => onSeverProcess(s.pid, s.binaryPath)}
                        className="mg-btn-danger !h-8 !text-xs"
                      >
                        <Scissors className="w-3.5 h-3.5" />
                        Sever & Quarantine
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <SectionLabel
            index="03"
            title="Passive Router & Socket Hop Reconstruction"
            meta={`GATEWAY ${current.gatewayIp}`}
          />

          <div className="mg-card overflow-hidden">
            <div className="mg-card-header flex items-center justify-between">
              <div className="flex items-center gap-2 font-semibold text-xs">
                <GitBranch className="w-4 h-4" />
                <span>
                  Kernel Socket Route Table ({current.routeTraces.length}) — Zero Active Packets Sent
                </span>
              </div>
              <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                Gateway {current.gatewayIp} ({current.gatewayMac})
              </span>
            </div>

            <div className="mg-list max-h-80 overflow-y-auto">
              {current.routeTraces.map((rt, idx) => (
                <div
                  key={`${rt.pid}-${rt.localEndpoint}-${idx}`}
                  className="mg-list-row !py-3 flex flex-wrap items-center justify-between gap-3 text-xs font-mono-tab"
                >
                  <div className="flex items-center gap-2 min-w-[210px]">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        rt.riskLevel === 'CRITICAL'
                          ? 'mg-pill-rose'
                          : rt.riskLevel === 'HIGH' || rt.riskLevel === 'REVIEW'
                          ? 'mg-pill-amber'
                          : 'mg-pill-emerald'
                      }`}
                    >
                      {rt.riskLevel}
                    </span>
                    <span className="font-semibold">{rt.process}</span>
                    <span style={{ color: 'var(--mg-muted)' }}>PID {rt.pid}</span>
                  </div>
                  <div className="truncate max-w-[440px]" style={{ color: 'var(--mg-secondary)' }}>
                    {rt.localEndpoint} ──▶ Router {rt.gatewayIp} ──▶ {rt.remoteEndpoint}
                  </div>
                  <span className="text-[11px]" style={{ color: 'var(--mg-muted)' }}>
                    {rt.routeScope}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
