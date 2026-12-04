import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  FileCode2,
  FolderOpen,
  MessageSquare,
  Network,
  PackageCheck,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ScanDetail, ScanFinding, ScanSummary, SystemControl } from '@/lib/types';

interface AuditViewProps {
  scans: ScanSummary[];
  selectedScan: ScanDetail | null;
  controls: SystemControl[];
  activeModel: string;
  scanning: boolean;
  reanalyzing: boolean;
  onSelectDate: (date: string) => void;
  onRunScan: (rebaseline: boolean) => void;
  onReanalyze: () => void;
  onApproveFinding: (rawLine: string) => void;
  onInspectPath: (path: string) => void;
  onRevealPath: (path: string) => void;
  onAskAi: (prompt: string) => void;
  onJumpControls: () => void;
  onUpgradeBrew: (pkg?: string) => void;
}

function StatusBadge({ status }: { status: string }) {
  const cls =
    status === 'CLEAN'
      ? 'mg-pill-emerald'
      : status === 'CRITICAL'
      ? 'mg-pill-rose'
      : 'mg-pill-amber';
  return (
    <span className={`px-2 py-0.5 rounded-md text-[11px] font-mono-tab font-semibold ${cls}`}>
      {status}
    </span>
  );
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

function FindingRow({
  finding,
  onApprove,
  onInspect,
  onReveal,
  onAskAi,
}: {
  finding: ScanFinding;
  onApprove: () => void;
  onInspect: (p: string) => void;
  onReveal: (p: string) => void;
  onAskAi: (q: string) => void;
}) {
  const isCrit = finding.severity === 'FOUND';
  return (
    <div
      className="p-4 rounded-xl border space-y-3"
      style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
    >
      <div className="flex items-start gap-2.5">
        <span
          className={`px-2 py-0.5 rounded text-[11px] font-mono-tab font-bold shrink-0 ${
            isCrit ? 'mg-pill-rose' : 'mg-pill-amber'
          }`}
        >
          {finding.severity}
        </span>
        <span className="font-mono-tab text-xs break-all leading-relaxed">{finding.detail}</span>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {finding.extractedPath && (
          <>
            <button
              type="button"
              onClick={() => onInspect(finding.extractedPath!)}
              className="mg-btn-secondary !h-8 !text-xs"
            >
              <Eye className="w-3.5 h-3.5" />
              Inspect SHA-256
            </button>
            <button
              type="button"
              onClick={() => onReveal(finding.extractedPath!)}
              className="mg-btn-secondary !h-8 !text-xs"
            >
              <FolderOpen className="w-3.5 h-3.5" />
              Reveal
            </button>
          </>
        )}
        <button
          type="button"
          onClick={onApprove}
          className="mg-btn-secondary !h-8 !text-xs"
        >
          <CheckCircle2 className="w-3.5 h-3.5" />
          Approve to Baseline
        </button>
        <button
          type="button"
          onClick={() =>
            onAskAi(`Investigate this macOS scan delta and tell me if I should keep or remove it:\n${finding.rawLine}`)
          }
          className="mg-btn-secondary !h-8 !text-xs"
        >
          <MessageSquare className="w-3.5 h-3.5" />
          Ask AI
        </button>
      </div>
    </div>
  );
}

export function AuditView({
  scans,
  selectedScan,
  controls,
  activeModel,
  scanning,
  reanalyzing,
  onSelectDate,
  onRunScan,
  onReanalyze,
  onApproveFinding,
  onInspectPath,
  onRevealPath,
  onAskAi,
  onJumpControls,
  onUpgradeBrew,
}: AuditViewProps) {
  const [socketFilter, setSocketFilter] = useState<'ALL' | 'PUBLIC' | 'LOCAL'>('ALL');
  const [showRaw, setShowRaw] = useState(false);

  const disabledControls = controls.filter((c) => !c.enabled);
  const listeners = (selectedScan?.listeners || []).filter(
    (l) => socketFilter === 'ALL' || l.exposure === socketFilter
  );

  return (
    <div data-testid="audit-view" className="space-y-6">
      {disabledControls.length > 0 && (
        <div className="mg-card p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <AlertTriangle className="w-5 h-5 shrink-0" style={{ color: 'var(--mg-amber-fg)' }} />
            <div className="space-y-0.5">
              <div className="font-semibold text-sm">
                Action Recommended: {disabledControls.map((c) => c.label).join(', ')} currently OFF
              </div>
              <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
                Review and enable host protections in Controls & Agents.
              </div>
            </div>
          </div>
          <button type="button" onClick={onJumpControls} className="mg-btn-primary">
            Open Protection Switches
          </button>
        </div>
      )}

      <SectionLabel
        index="01"
        title="Audit Log Timeline & Baseline Deltas"
        meta={`${scans.length} DAILY RUNS`}
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div
          data-testid="audit-timeline"
          className="lg:col-span-4 mg-card overflow-hidden flex flex-col max-h-[720px]"
        >
          <div className="mg-card-header flex items-center justify-between gap-2">
            <span className="font-semibold text-sm">Audit Log Timeline</span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={scanning}
                onClick={() => onRunScan(false)}
                className="mg-btn-primary !h-8 !px-2.5 !text-xs"
              >
                <Play className="w-3.5 h-3.5" />
                {scanning ? 'Scanning…' : 'Scan Now'}
              </button>
              <button
                type="button"
                disabled={scanning}
                onClick={() => onRunScan(true)}
                className="mg-btn-secondary !h-8 !px-2.5 !text-xs"
                title="Save current state as clean baseline"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Baseline
              </button>
            </div>
          </div>

          <div className="mg-list overflow-y-auto flex-1">
            {scans.map((s) => {
              const isSelected = selectedScan?.date === s.date;
              return (
                <button
                  key={s.date}
                  type="button"
                  data-testid={`scan-row-${s.date}`}
                  onClick={() => onSelectDate(s.date)}
                  className="w-full px-5 py-3 flex items-center justify-between text-left transition cursor-pointer"
                  style={{
                    backgroundColor: isSelected ? 'var(--mg-hover)' : undefined,
                    borderLeft: isSelected ? '3px solid var(--mg-emerald-fg)' : '3px solid transparent',
                  }}
                >
                  <div className="flex items-center gap-2.5">
                    {s.status === 'CLEAN' ? (
                      <ShieldCheck className="w-4 h-4" style={{ color: 'var(--mg-emerald-fg)' }} />
                    ) : s.status === 'CRITICAL' ? (
                      <ShieldAlert className="w-4 h-4" style={{ color: 'var(--mg-rose-fg)' }} />
                    ) : (
                      <AlertTriangle className="w-4 h-4" style={{ color: 'var(--mg-amber-fg)' }} />
                    )}
                    <span className="font-mono-tab text-[13px] font-semibold">{s.date}</span>
                  </div>

                  <div className="flex items-center gap-2">
                    {s.checkCount > 0 && (
                      <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                        {s.checkCount}Δ
                      </span>
                    )}
                    <StatusBadge status={s.status} />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-8 space-y-6">
          {!selectedScan ? (
            <div className="mg-card p-6 text-sm" style={{ color: 'var(--mg-muted)' }}>
              Click any date in the Audit Log Timeline to inspect its deltas, network listeners, and AI triage.
            </div>
          ) : (
            <>
              <div className="mg-card overflow-hidden">
                <div className="mg-card-header flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <h2 className="font-semibold text-base font-mono-tab">Audit {selectedScan.date}</h2>
                    <StatusBadge status={selectedScan.status} />
                    <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                      {selectedScan.macosVersion}
                    </span>
                  </div>

                  <div className="flex items-center gap-2 flex-wrap">
                    <button
                      type="button"
                      disabled={reanalyzing || selectedScan.findings.length === 0}
                      onClick={onReanalyze}
                      className="mg-btn-secondary !h-8 !text-xs"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${reanalyzing ? 'animate-spin' : ''}`} />
                      {reanalyzing ? 'Running Ollama…' : `AI Triage (${activeModel})`}
                    </button>
                    <button
                      type="button"
                      onClick={() => setShowRaw(!showRaw)}
                      className="mg-btn-secondary !h-8 !text-xs"
                    >
                      <FileCode2 className="w-3.5 h-3.5" />
                      {showRaw ? 'Hide Raw Log' : 'Raw Telemetry'}
                    </button>
                  </div>
                </div>

                <div className="p-5 space-y-4">
                  {selectedScan.findings.length === 0 ? (
                    <div className="p-4 rounded-xl mg-pill-emerald flex items-center gap-2.5 text-xs font-medium">
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                      <span>Clean audit — zero unapproved baseline changes on {selectedScan.date}.</span>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <div className="text-xs font-semibold uppercase tracking-wide font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                        Items to Review or Approve ({selectedScan.findings.length})
                      </div>
                      {selectedScan.findings.map((f, i) => (
                        <FindingRow
                          key={`${f.rawLine}-${i}`}
                          finding={f}
                          onApprove={() => onApproveFinding(f.rawLine)}
                          onInspect={onInspectPath}
                          onReveal={onRevealPath}
                          onAskAi={onAskAi}
                        />
                      ))}
                    </div>
                  )}

                  {selectedScan.aiNotes && (
                    <div
                      className="p-4 rounded-xl border space-y-2"
                      style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
                    >
                      <div className="text-xs font-semibold font-mono-tab">
                        Local Ollama Plain-English Advisory
                      </div>
                      <div className="text-xs whitespace-pre-wrap leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                        {selectedScan.aiNotes}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {selectedScan.brewOutdated.length > 0 && (
                <div className="mg-card p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <PackageCheck className="w-4 h-4" style={{ color: 'var(--mg-amber-fg)' }} />
                    <div className="text-xs">
                      <strong>Outdated Homebrew Packages ({selectedScan.brewOutdated.length}):</strong>{' '}
                      <span className="font-mono-tab">{selectedScan.brewOutdated.join(', ')}</span>
                    </div>
                  </div>
                  <button type="button" onClick={() => onUpgradeBrew()} className="mg-btn-primary !h-8 !text-xs">
                    Upgrade All
                  </button>
                </div>
              )}

              <SectionLabel
                index="02"
                title="Listening TCP Socket Exposure"
                meta={`${listeners.length} SOCKETS`}
              />

              <div className="mg-card overflow-hidden">
                <div className="mg-card-header flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold">
                    <Network className="w-4 h-4" />
                    <span>Listening TCP Ports ({listeners.length})</span>
                  </div>
                  <div
                    className="flex items-center gap-1 p-1 rounded-lg border"
                    style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
                  >
                    {(['ALL', 'PUBLIC', 'LOCAL'] as const).map((f) => (
                      <button
                        key={f}
                        type="button"
                        onClick={() => setSocketFilter(f)}
                        className="h-6 px-2.5 rounded text-xs font-mono-tab font-semibold cursor-pointer"
                        style={{
                          backgroundColor: socketFilter === f ? 'var(--mg-surface)' : 'transparent',
                          color: socketFilter === f ? 'var(--mg-text)' : 'var(--mg-muted)',
                        }}
                      >
                        {f}
                      </button>
                    ))}
                  </div>
                </div>

                {listeners.length === 0 ? (
                  <div className="p-5 text-xs" style={{ color: 'var(--mg-muted)' }}>
                    No matching TCP listeners recorded in this snapshot.
                  </div>
                ) : (
                  <div className="mg-list max-h-64 overflow-y-auto">
                    {listeners.map((l, idx) => (
                      <button
                        key={`${l.pid}-${l.address}-${idx}`}
                        type="button"
                        onClick={() =>
                          onAskAi(
                            `Process '${l.process}' (PID ${l.pid}) is listening on TCP ${l.address} (${l.exposure}). Is this expected on macOS or should I restrict it?`
                          )
                        }
                        className="mg-list-row w-full !py-3 flex items-center justify-between text-xs font-mono-tab cursor-pointer text-left"
                      >
                        <span className="font-semibold min-w-[120px]">{l.process}</span>
                        <span style={{ color: 'var(--mg-muted)' }}>PID {l.pid}</span>
                        <span>{l.address}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            l.exposure === 'PUBLIC' ? 'mg-pill-amber' : 'mg-pill-emerald'
                          }`}
                        >
                          {l.exposure}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {showRaw && (
                <pre
                  className="mg-card p-5 text-xs font-mono-tab overflow-x-auto max-h-96 overflow-y-auto"
                  style={{ color: 'var(--mg-secondary)' }}
                >
                  {selectedScan.rawScan || 'No raw .txt telemetry saved for this date.'}
                </pre>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
