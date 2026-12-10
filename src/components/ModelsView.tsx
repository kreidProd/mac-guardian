import React, { useState } from 'react';
import { Check, Compass, Copy, Cpu, HardDrive, Layers, PowerOff, Sparkles } from 'lucide-react';
import type { InstalledModel, ModelIntel, ModelRoles } from '@/lib/types';

interface ModelsViewProps {
  activeModel: string;
  modelRoles: ModelRoles;
  ollamaOnline: boolean;
  installedModels: InstalledModel[];
  offlineGuide: ModelIntel[];
  researchChecklist: string[];
  busyModel: string | null;
  onSelectActive: (model: string) => void;
  onAssignRole: (role: keyof ModelRoles, model: string) => void;
  onUnloadModel: (model: string) => void;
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

export function ModelsView({
  activeModel,
  modelRoles,
  ollamaOnline,
  installedModels,
  offlineGuide,
  researchChecklist,
  busyModel,
  onSelectActive,
  onAssignRole,
  onUnloadModel,
}: ModelsViewProps) {
  const [copiedTag, setCopiedTag] = useState<string | null>(null);

  function copyPull(tag: string) {
    const cmd = `ollama pull ${tag}`;
    navigator.clipboard.writeText(cmd);
    setCopiedTag(tag);
    setTimeout(() => setCopiedTag(null), 1600);
  }

  return (
    <div data-testid="models-view" className="space-y-7">
      <SectionLabel index="01" title="Active Role Routing Slots" meta="3 SPECIALIST SLOTS" />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {(
          [
            ['security', 'Security Analyst Slot', modelRoles.security, 'Deep log & persistence diffing'],
            ['code', 'Code & Script Auditor Slot', modelRoles.code, 'Shell, plist, Rust & Python review'],
            ['fast', 'Instant Triage Slot', modelRoles.fast, 'Low-RAM background heartbeat checks'],
          ] as const
        ).map(([roleKey, title, modelName, subtitle]) => (
          <div key={roleKey} className="mg-card p-5 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold" style={{ color: 'var(--mg-muted)' }}>
                {title}
              </span>
              {activeModel === modelName && (
                <span className="px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold mg-pill-emerald">
                  PRIMARY
                </span>
              )}
            </div>
            <div className="font-mono-tab text-sm font-semibold truncate">{modelName}</div>
            <div className="text-xs" style={{ color: 'var(--mg-secondary)' }}>
              {subtitle}
            </div>
            <button
              type="button"
              onClick={() => onSelectActive(modelName)}
              className="mg-btn-secondary !h-8 !text-xs w-full justify-center"
            >
              Set as Active Scanner Model
            </button>
          </div>
        ))}
      </div>

      <SectionLabel
        index="02"
        title="Installed Local Ollama Weights"
        meta={`${installedModels.length} MODELS ON DISK`}
      />

      <div className="mg-card overflow-hidden">
        <div className="mg-card-header flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <HardDrive className="w-4 h-4" />
            <span>Installed Local Ollama Models ({installedModels.length})</span>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold ${
                ollamaOnline ? 'mg-pill-emerald' : 'mg-pill-cyan'
              }`}
            >
              {ollamaOnline ? 'DAEMON ONLINE' : 'OFFLINE MANIFEST SCAN'}
            </span>
          </div>
          <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
            48 GB Unified Memory Host · Zero-Cost Local Weights
          </span>
        </div>

        {installedModels.length === 0 ? (
          <div className="p-5 text-xs" style={{ color: 'var(--mg-muted)' }}>
            No local Ollama manifests detected yet. Copy any pull command from the Offline Capability Matrix below when online.
          </div>
        ) : (
          <div className="mg-list">
            {installedModels.map((m) => {
              const isPrimary = activeModel === m.name;
              const isBusy = busyModel === m.name;
              return (
                <div key={m.name} className="mg-list-row flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1 min-w-[260px] flex-1">
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <span className="font-mono-tab text-sm font-semibold">{m.name}</span>
                      {isPrimary && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold mg-pill-emerald">
                          ACTIVE
                        </span>
                      )}
                      {m.loaded && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold mg-pill-amber">
                          WARM IN RAM
                        </span>
                      )}
                      <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                        {m.sizeGb.toFixed(1)} GB · {m.parameterSize} · {m.quantization}
                      </span>
                    </div>
                    <div className="text-xs" style={{ color: 'var(--mg-secondary)' }}>
                      <strong>{m.intel.role}:</strong> {m.intel.bestFor}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 flex-wrap">
                    <button
                      type="button"
                      disabled={isPrimary || isBusy}
                      onClick={() => onSelectActive(m.name)}
                      className={isPrimary ? 'mg-btn-secondary !h-8 !text-xs' : 'mg-btn-primary !h-8 !text-xs'}
                    >
                      {isPrimary ? 'Active' : 'Use Primary'}
                    </button>
                    <button
                      type="button"
                      onClick={() => onAssignRole('security', m.name)}
                      className="mg-btn-secondary !h-8 !px-2.5 !text-xs"
                    >
                      Security Slot
                    </button>
                    <button
                      type="button"
                      onClick={() => onAssignRole('code', m.name)}
                      className="mg-btn-secondary !h-8 !px-2.5 !text-xs"
                    >
                      Code Slot
                    </button>
                    <button
                      type="button"
                      onClick={() => onAssignRole('fast', m.name)}
                      className="mg-btn-secondary !h-8 !px-2.5 !text-xs"
                    >
                      Fast Slot
                    </button>
                    {m.loaded && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => onUnloadModel(m.name)}
                        className="mg-btn-secondary !h-8 !px-2.5 !text-xs"
                      >
                        <PowerOff className="w-3.5 h-3.5" />
                        Free RAM
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <SectionLabel index="03" title="Offline Model Capability Matrix" meta="ROLE GUIDE" />

      <div className="mg-card overflow-hidden">
        <div className="mg-card-header flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Layers className="w-4 h-4" />
            <span>What Each Local Model Family Does Best</span>
          </div>
          <Cpu className="w-4 h-4" style={{ color: 'var(--mg-muted)' }} />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 p-5">
          {offlineGuide.map((item) => {
            const tag = item.recommendedTag || item.id;
            return (
              <div
                key={item.id}
                className="p-4 rounded-xl border space-y-2"
                style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-sm">{item.label}</div>
                    <div className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                      {item.role} · {item.ramFootprint}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyPull(tag)}
                    className="mg-btn-secondary !h-8 !px-2.5 !text-xs"
                  >
                    {copiedTag === tag ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedTag === tag ? 'Copied' : `ollama pull ${tag}`}
                  </button>
                </div>

                <div className="text-xs leading-relaxed">
                  <strong>Best at:</strong> {item.bestFor}
                </div>
                <div className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                  <strong>Strengths:</strong> {item.strengths}
                </div>
                <div className="text-xs leading-relaxed" style={{ color: 'var(--mg-muted)' }}>
                  <strong>When back online check:</strong> {item.researchFocus}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <SectionLabel index="04" title="Monthly Online Recon Playbook" meta="AUTO 1ST OF MONTH" />

      <div className="mg-card p-5 space-y-3">
        <div className="flex items-center gap-2 font-semibold text-sm">
          <Compass className="w-4 h-4" />
          <span>“Never Behind” Online Recon Playbook</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {researchChecklist.map((step, idx) => (
            <div
              key={idx}
              className="p-3.5 rounded-lg border flex items-start gap-2.5 text-xs leading-relaxed"
              style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
            >
              <Sparkles className="w-3.5 h-3.5 shrink-0 mt-0.5" style={{ color: 'var(--mg-emerald-fg)' }} />
              <span>{step}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
