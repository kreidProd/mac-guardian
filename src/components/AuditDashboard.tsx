'use client';

import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileText,
  Lock,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ScanDetail, ScanSummary } from '@/lib/types';

interface AuditDashboardProps {
  scans: ScanSummary[];
  selectedScan: ScanDetail | null;
  activeModel: string;
  reanalyzing: boolean;
  onSelectDate: (date: string) => void;
  onReanalyze: () => void;
}

function StatusPill({ status }: { status: 'CLEAN' | 'REVIEW' | 'CRITICAL' }) {
  const map = {
    CLEAN: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    REVIEW: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/30',
  };
  return (
    <span className={`text-[11px] px-2 py-0.5 rounded-full border font-mono-tabular font-medium ${map[status]}`}>
      {status}
    </span>
  );
}

function PostureBadge({ label, value }: { label: string; value: string }) {
  const isGood = value === 'ENABLED' || value === 'TIGHT';
  const isBad = value === 'DISABLED';
  const badgeStyle = isGood
    ? 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25'
    : isBad
    ? 'text-red-400 bg-red-500/10 border-red-500/25'
    : 'text-amber-400 bg-amber-500/10 border-amber-500/25';

  return (
    <div
      className="rounded-xl p-3.5 border flex items-center justify-between gap-2"
      style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
    >
      <div className="flex items-center gap-2 text-xs font-medium">
        <Lock className="w-3.5 h-3.5" style={{ color: 'var(--text-muted)' }} />
        <span>{label}</span>
      </div>
      <span className={`text-[11px] px-2 py-0.5 rounded border font-mono-tabular font-semibold ${badgeStyle}`}>
        {value}
      </span>
    </div>
  );
}

export function AuditDashboard({
  scans,
  selectedScan,
  activeModel,
  reanalyzing,
  onSelectDate,
  onReanalyze,
}: AuditDashboardProps) {
  const [showRaw, setShowRaw] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  function copyCmd(cmd: string) {
    navigator.clipboard.writeText(cmd);
    setCopied(cmd);
    setTimeout(() => setCopied(null), 1600);
  }

  const posture = selectedScan?.posture;
  const runCmdStr = 'zsh ~/dev/mac-guardian/daily_scan.sh';
  const baseCmdStr = 'zsh ~/dev/mac-guardian/daily_scan.sh --rebaseline';

  return (
    <div className="space-y-5">
      {posture && (
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          <PostureBadge label="SIP" value={posture.sip} />
          <PostureBadge label="Gatekeeper" value={posture.gatekeeper} />
          <PostureBadge label="Firewall" value={posture.firewall} />
          <PostureBadge label="FileVault" value={posture.filevault} />
          <PostureBadge label="SSH Keys" value={posture.sshHygiene} />
        </div>
      )}

      <div
        className="rounded-xl p-3.5 border flex flex-wrap items-center justify-between gap-3"
        style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
      >
        <div className="text-xs" style={{ color: 'var(--text-secondary)' }}>
          Air-gapped safety: scanner executes locally via <code className="font-mono-tabular">launchd</code> or CLI (never exposed to browser RCE).
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => copyCmd(runCmdStr)}
            className="h-8 px-3 rounded-lg border text-xs font-mono-tabular flex items-center gap-1.5 cursor-pointer"
            style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
          >
            {copied === runCmdStr ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            Run Audit Now
          </button>
          <button
            type="button"
            onClick={() => copyCmd(baseCmdStr)}
            className="h-8 px-3 rounded-lg border text-xs font-mono-tabular flex items-center gap-1.5 cursor-pointer"
            style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
          >
            {copied === baseCmdStr ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            Copy Re-Baseline Cmd
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div
          className="lg:col-span-4 rounded-xl border overflow-hidden flex flex-col max-h-[680px]"
          style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
        >
          <div className="px-4 py-3 border-b flex items-center justify-between" style={{ borderColor: 'var(--border-hairline)' }}>
            <span className="font-semibold text-sm">Audit Log Timeline</span>
            <span className="text-xs font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
              {scans.length} runs
            </span>
          </div>
          <div className="divide-y overflow-y-auto" style={{ borderColor: 'var(--border-hairline)' }}>
            {scans.map((s) => {
              const active = selectedScan?.date === s.date;
              return (
                <button
                  key={s.date}
                  type="button"
                  onClick={() => onSelectDate(s.date)}
                  className="w-full px-4 h-11 flex items-center justify-between text-left transition cursor-pointer"
                  style={{ backgroundColor: active ? 'var(--bg-elevated)' : 'transparent' }}
                >
                  <div className="flex items-center gap-2.5">
                    {s.status === 'CLEAN' ? (
                      <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    ) : s.status === 'CRITICAL' ? (
                      <ShieldAlert className="w-4 h-4 text-red-400" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-400" />
                    )}
                    <span className="font-mono-tabular text-xs font-medium">{s.date}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    {s.checkCount > 0 && (
                      <span className="text-[11px] font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                        {s.checkCount}Δ
                      </span>
                    )}
                    <StatusPill status={s.status} />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-8 space-y-4">
          {!selectedScan ? (
            <div
              className="rounded-xl p-6 border text-xs"
              style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)', color: 'var(--text-secondary)' }}
            >
              Select a scan date from the timeline to inspect findings, network sockets, and local AI advisories.
            </div>
          ) : (
            <>
              <div
                className="rounded-xl p-5 border space-y-4"
                style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <h2 className="font-semibold text-base font-mono-tabular">Audit {selectedScan.date}</h2>
                    <StatusPill status={selectedScan.status} />
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={reanalyzing || selectedScan.findings.length === 0}
                      onClick={onReanalyze}
                      className="h-8 px-3 rounded-lg border text-xs font-medium flex items-center gap-1.5 cursor-pointer disabled:opacity-45"
                      style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${reanalyzing ? 'animate-spin' : ''}`} />
                      {reanalyzing ? 'Analyzing…' : `Re-Analyze with ${activeModel}`}
                    </button>
                    <button
                      type="button"
                      onClick={() => setShowRaw(!showRaw)}
                      className="h-8 px-3 rounded-lg border text-xs flex items-center gap-1.5 cursor-pointer"
                      style={{ borderColor: 'var(--border-hairline)', color: 'var(--text-secondary)' }}
                    >
                      <FileText className="w-3.5 h-3.5" />
                      {showRaw ? 'Hide Raw Log' : 'Raw Telemetry'}
                    </button>
                  </div>
                </div>

                {selectedScan.findings.length === 0 ? (
                  <div className="p-3.5 rounded-lg border border-emerald-500/25 bg-emerald-500/10 flex items-center gap-2 text-xs text-emerald-300">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>Zero baseline drift detected on this date — no new executables, LaunchAgents, or infection markers.</span>
                  </div>
                ) : (
                  <div className="space-y-2">
                    <div className="text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                      Deterministic Baseline Deltas ({selectedScan.findings.length})
                    </div>
                    {selectedScan.findings.map((f, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-lg border font-mono-tabular text-xs break-all flex items-start gap-2.5"
                        style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
                      >
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 ${
                            f.severity === 'FOUND' ? 'bg-red-500/20 text-red-400' : 'bg-amber-500/20 text-amber-400'
                          }`}
                        >
                          {f.severity}
                        </span>
                        <span>{f.detail}</span>
                      </div>
                    ))}
                  </div>
                )}

                {selectedScan.aiNotes && (
                  <div
                    className="p-4 rounded-xl border space-y-1.5"
                    style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
                  >
                    <div className="text-[11px] uppercase tracking-wider font-mono-tabular text-cyan-400">
                      Local Ollama Advisory (Read-Only Triage)
                    </div>
                    <div className="text-xs whitespace-pre-wrap leading-relaxed" style={{ color: 'var(--text-primary)' }}>
                      {selectedScan.aiNotes}
                    </div>
                  </div>
                )}
              </div>

              {posture && posture.listeners.length > 0 && (
                <div
                  className="rounded-xl border overflow-hidden"
                  style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
                >
                  <div className="px-4 py-3 border-b flex items-center gap-2" style={{ borderColor: 'var(--border-hairline)' }}>
                    <Network className="w-4 h-4 text-cyan-400" />
                    <span className="font-semibold text-xs">Active Listening TCP Sockets ({posture.listeners.length})</span>
                  </div>
                  <div className="max-h-52 overflow-y-auto divide-y" style={{ borderColor: 'var(--border-hairline)' }}>
                    {posture.listeners.map((l, idx) => (
                      <div key={idx} className="px-4 h-9 flex items-center justify-between text-xs font-mono-tabular">
                        <span className="font-medium">{l.process}</span>
                        <span style={{ color: 'var(--text-muted)' }}>PID {l.pid}</span>
                        <span className="text-cyan-400">{l.address}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {showRaw && (
                <pre
                  className="rounded-xl p-4 border text-[11px] font-mono-tabular overflow-x-auto max-h-96 overflow-y-auto"
                  style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)', color: 'var(--text-secondary)' }}
                >
                  {selectedScan.rawScan || 'No raw .txt scan log stored for this date.'}
                </pre>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
