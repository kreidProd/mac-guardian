'use client';

import React from 'react';
import { Cpu, CheckCircle2, HardDrive, Layers, Sparkles, Terminal } from 'lucide-react';
import type { InstalledOllamaModel, ModelIntel, ModelRoles } from '@/lib/types';

interface ModelCenterProps {
  activeModel: string;
  modelRoles: ModelRoles;
  models: InstalledOllamaModel[];
  guide: ModelIntel[];
  ollamaLive: boolean;
  saving: boolean;
  onSelectActive: (modelName: string) => void;
  onAssignRole: (role: keyof ModelRoles, modelName: string) => void;
}

function RoleSlotCard({
  title,
  subtitle,
  current,
  onUseActive,
  activeModel,
}: {
  title: string;
  subtitle: string;
  current: string;
  activeModel: string;
  onUseActive: () => void;
}) {
  const isSame = current === activeModel;
  return (
    <div
      className="rounded-xl p-4 border flex flex-col justify-between gap-3"
      style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
    >
      <div>
        <div className="text-xs uppercase tracking-wider font-medium" style={{ color: 'var(--text-muted)' }}>
          {title}
        </div>
        <div className="mt-1 font-mono-tabular text-sm font-semibold flex items-center gap-2">
          <Cpu className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{current}</span>
        </div>
        <p className="mt-1.5 text-xs" style={{ color: 'var(--text-secondary)' }}>
          {subtitle}
        </p>
      </div>
      <button
        type="button"
        onClick={onUseActive}
        disabled={isSame}
        className="h-9 px-3 rounded-lg text-xs font-medium border transition cursor-pointer disabled:opacity-45 disabled:cursor-default"
        style={{
          backgroundColor: isSame ? 'transparent' : 'var(--bg-elevated)',
          borderColor: 'var(--border-hairline)',
          color: 'var(--text-primary)',
        }}
      >
        {isSame ? 'Assigned to Active Model' : `Assign ${activeModel}`}
      </button>
    </div>
  );
}

export function ModelCenter({
  activeModel,
  modelRoles,
  models,
  guide,
  ollamaLive,
  saving,
  onSelectActive,
  onAssignRole,
}: ModelCenterProps) {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <RoleSlotCard
          title="Security & Log Forensics"
          subtitle="Runs daily_scan.sh diff triage and LaunchAgent / port risk explanations."
          current={modelRoles.security}
          activeModel={activeModel}
          onUseActive={() => onAssignRole('security', activeModel)}
        />
        <RoleSlotCard
          title="Offline Code & Hardening"
          subtitle="Writes zsh/Python remediation scripts and audits local repo diffs."
          current={modelRoles.code}
          activeModel={activeModel}
          onUseActive={() => onAssignRole('code', activeModel)}
        />
        <RoleSlotCard
          title="Fast Idle / Triage Briefs"
          subtitle="Low-RAM background summaries and instant plain-English Q&A."
          current={modelRoles.fast}
          activeModel={activeModel}
          onUseActive={() => onAssignRole('fast', activeModel)}
        />
      </div>

      <div
        className="rounded-xl border overflow-hidden"
        style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
      >
        <div
          className="px-5 py-3.5 border-b flex flex-wrap items-center justify-between gap-3"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <div className="flex items-center gap-2.5">
            <HardDrive className="w-4 h-4 text-cyan-400" />
            <h2 className="font-semibold text-sm">Local Ollama Models Cached on Disk</h2>
            <span
              className="text-[11px] px-2 py-0.5 rounded-full font-mono-tabular border"
              style={{ borderColor: 'var(--border-hairline)', color: ollamaLive ? '#10b981' : '#f59e0b' }}
            >
              {ollamaLive ? 'OLLAMA DAEMON LIVE' : 'OFFLINE DISK MANIFEST VIEW'}
            </span>
          </div>
          <span className="text-xs font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
            Active scanner model: <strong style={{ color: 'var(--text-primary)' }}>{activeModel}</strong>
          </span>
        </div>

        {models.length === 0 ? (
          <div className="p-6 text-sm space-y-2" style={{ color: 'var(--text-secondary)' }}>
            <p>No local Ollama manifests detected in default path yet, or custom OLLAMA_MODELS path is in use.</p>
            <p className="font-mono-tabular text-xs" style={{ color: 'var(--text-muted)' }}>
              Pull or verify models anytime in Terminal: <code>ollama list</code> · <code>ollama pull qwen3:32b</code> · <code>ollama pull gemma3:12b</code>
            </p>
          </div>
        ) : (
          <div className="divide-y" style={{ borderColor: 'var(--border-hairline)' }}>
            {models.map((m) => {
              const isSelected = m.name === activeModel;
              return (
                <div key={m.name} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1 min-w-[240px] flex-1">
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <span className="font-mono-tabular font-semibold text-sm">{m.name}</span>
                      {m.sizeGb > 0 && (
                        <span className="text-[11px] px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 font-mono-tabular">
                          {m.sizeGb} GB
                        </span>
                      )}
                      {m.loaded && (
                        <span className="text-[11px] px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 font-mono-tabular">
                          WARM IN RAM
                        </span>
                      )}
                      <span className="text-[11px] px-2 py-0.5 rounded border" style={{ borderColor: 'var(--border-hairline)', color: 'var(--text-secondary)' }}>
                        {m.intel.role}
                      </span>
                    </div>
                    <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>
                      {m.intel.bestFor}
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={saving || isSelected}
                      onClick={() => onSelectActive(m.name)}
                      className="h-9 px-3.5 rounded-lg text-xs font-medium transition cursor-pointer flex items-center gap-1.5 disabled:opacity-60 disabled:cursor-default"
                      style={{
                        backgroundColor: isSelected ? 'rgba(16, 185, 129, 0.16)' : 'var(--text-primary)',
                        color: isSelected ? '#10b981' : 'var(--bg-canvas)',
                      }}
                    >
                      {isSelected && <CheckCircle2 className="w-3.5 h-3.5" />}
                      {isSelected ? 'Active Auditor' : 'Set Active'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div
        className="rounded-xl border overflow-hidden"
        style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
      >
        <div className="px-5 py-3.5 border-b flex items-center gap-2.5" style={{ borderColor: 'var(--border-hairline)' }}>
          <Layers className="w-4 h-4 text-emerald-400" />
          <h2 className="font-semibold text-sm">Offline Model Capability Matrix (Zero-Internet Reference)</h2>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 p-5">
          {guide.map((g) => (
            <div
              key={g.id}
              className="rounded-xl p-4 border space-y-2.5 flex flex-col justify-between"
              style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="font-semibold text-sm">{g.label}</span>
                  <span className="text-[11px] px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 font-medium">
                    {g.role}
                  </span>
                </div>
                <p className="text-xs" style={{ color: 'var(--text-primary)' }}>
                  <strong>Best at:</strong> {g.bestFor}
                </p>
                <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>
                  <strong>Why use it:</strong> {g.strengths}
                </p>
                <p className="text-xs font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  RAM (48 GB Mac): {g.ramFootprint}
                </p>
              </div>

              <div className="pt-2 border-t flex items-center justify-between gap-2" style={{ borderColor: 'var(--border-hairline)' }}>
                <span className="text-[11px] flex items-center gap-1.5 font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  <Terminal className="w-3.5 h-3.5" />
                  ollama pull {g.recommendedTag || g.id}
                </span>
                {g.recommendedTag && (
                  <button
                    type="button"
                    onClick={() => onSelectActive(g.recommendedTag!)}
                    className="text-xs px-2.5 py-1 rounded border cursor-pointer hover:opacity-80"
                    style={{ borderColor: 'var(--border-hairline)', color: 'var(--text-primary)' }}
                  >
                    Target {g.recommendedTag}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
