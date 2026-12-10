import React, { useState } from 'react';
import { Check, Copy, Eye, ExternalLink, FolderOpen, Lock, Shield } from 'lucide-react';
import type { LaunchAgentItem, SystemControl } from '@/lib/types';

interface ControlsViewProps {
  controls: SystemControl[];
  launchItems: LaunchAgentItem[];
  busyId: string | null;
  onToggleControl: (id: string, enable: boolean) => void;
  onToggleAgent: (plistPath: string, enable: boolean) => void;
  onInspectPath: (path: string) => void;
  onRevealPath: (path: string) => void;
}

type AgentFilter = 'ALL' | 'LOADED' | 'UNSIGNED' | 'USER';

function SectionHeader({ index, title, meta }: { index: string; title: string; meta: string }) {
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

export function ControlsView({
  controls,
  launchItems,
  busyId,
  onToggleControl,
  onToggleAgent,
  onInspectPath,
  onRevealPath,
}: ControlsViewProps) {
  const [filter, setFilter] = useState<AgentFilter>('ALL');
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  function copyFix(cmd: string) {
    navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 1600);
  }

  const filteredAgents = launchItems.filter((item) => {
    if (filter === 'LOADED') return item.loaded;
    if (filter === 'UNSIGNED') return item.unsigned;
    if (filter === 'USER') return item.canToggle;
    return true;
  });

  const activeCount = controls.filter((c) => c.enabled).length;

  return (
    <div data-testid="controls-view" className="space-y-7">
      <SectionHeader
        index="01"
        title="Host Defense & Kernel Switches"
        meta={`${activeCount}/${controls.length} ACTIVE`}
      />

      <div className="mg-card overflow-hidden">
        <div className="mg-card-header flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 font-semibold text-sm">
            <Shield className="w-4 h-4" />
            <span>Interactive Defense & Platform Controls</span>
          </div>
          <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
            Toggle live protections or jump straight to macOS Network & Privacy panes
          </span>
        </div>

        <div className="mg-list">
          {controls.map((ctrl) => {
            const isBusy = busyId === ctrl.id;
            return (
              <div key={ctrl.id} className="mg-list-row flex flex-wrap items-center justify-between gap-5">
                <div className="space-y-1.5 flex-1 min-w-[260px]">
                  <div className="flex items-center gap-2.5 flex-wrap">
                    <span className="font-semibold text-[14px]">{ctrl.label}</span>
                    <span
                      className={`px-2.5 py-0.5 rounded-md text-[11px] font-mono-tab font-bold ${
                        ctrl.enabled ? 'mg-pill-emerald' : 'mg-pill-amber'
                      }`}
                    >
                      {ctrl.statusText}
                    </span>
                    <span
                      className="px-2 py-0.5 rounded text-[11px] font-mono-tab border"
                      style={{
                        backgroundColor: 'var(--mg-subtle)',
                        borderColor: 'var(--mg-border)',
                        color: 'var(--mg-muted)',
                      }}
                    >
                      {ctrl.category}
                    </span>
                  </div>
                  <p className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                    {ctrl.description}
                  </p>
                  {!ctrl.enabled && ctrl.fixCommand && (
                    <div className="pt-1.5 flex items-center gap-2 flex-wrap">
                      <code
                        className="px-2.5 py-1 rounded-md text-xs font-mono-tab border"
                        style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
                      >
                        {ctrl.fixCommand}
                      </code>
                      <button
                        type="button"
                        onClick={() => copyFix(ctrl.fixCommand!)}
                        className="mg-btn-secondary !h-7 !px-2.5 !text-xs"
                      >
                        {copiedCmd === ctrl.fixCommand ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedCmd === ctrl.fixCommand ? 'Copied' : 'Copy Cmd'}
                      </button>
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-2.5">
                  {ctrl.actionKind === 'open_settings' ? (
                    <button
                      type="button"
                      onClick={() => onToggleControl(ctrl.id, !ctrl.enabled)}
                      className="mg-btn-secondary"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      Open macOS Settings
                    </button>
                  ) : ctrl.canToggle ? (
                    <button
                      type="button"
                      role="switch"
                      aria-checked={ctrl.enabled}
                      disabled={isBusy}
                      onClick={() => onToggleControl(ctrl.id, !ctrl.enabled)}
                      className={ctrl.enabled ? 'mg-btn-secondary' : 'mg-btn-primary'}
                    >
                      {isBusy ? 'Updating…' : ctrl.enabled ? 'Turn OFF' : 'Turn ON'}
                    </button>
                  ) : (
                    <span className="text-xs font-mono-tab flex items-center gap-1.5" style={{ color: 'var(--mg-muted)' }}>
                      <Lock className="w-3.5 h-3.5" />
                      Hardware Locked
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <SectionHeader
        index="02"
        title="Startup Persistence & LaunchAgents"
        meta={`${filteredAgents.length} ITEMS AUDITED`}
      />

      <div className="mg-card overflow-hidden">
        <div className="mg-card-header flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="font-semibold text-sm">
              LaunchAgents & Daemons ({filteredAgents.length})
            </div>
            <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
              Inspect Mach-O SHA-256 & Apple Developer ID certificates or toggle user agents ON / OFF
            </div>
          </div>

          <div
            className="flex items-center gap-1 p-1 rounded-lg border"
            style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
          >
            {(
              [
                ['ALL', 'All'],
                ['LOADED', 'Running'],
                ['UNSIGNED', 'Unsigned / Review'],
                ['USER', 'User Toggleable'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className="h-7 px-3 rounded-md text-xs font-semibold cursor-pointer transition"
                style={{
                  backgroundColor: filter === key ? 'var(--mg-surface)' : 'transparent',
                  color: filter === key ? 'var(--mg-text)' : 'var(--mg-muted)',
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="mg-list max-h-[540px] overflow-y-auto">
          {filteredAgents.map((item) => {
            const busy = busyId === item.plistPath;
            return (
              <div
                key={item.plistPath}
                className="mg-list-row flex flex-wrap items-center justify-between gap-4"
              >
                <div className="min-w-[260px] flex-1 space-y-1">
                  <div className="flex items-center gap-2.5 flex-wrap">
                    <span className="font-mono-tab text-[13px] font-semibold">{item.label}</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold ${
                        item.loaded ? 'mg-pill-emerald' : 'mg-pill-cyan'
                      }`}
                    >
                      {item.loaded ? 'LOADED' : 'IDLE'}
                    </span>
                    <span
                      className="text-[11px] font-mono-tab"
                      style={{ color: 'var(--mg-muted)' }}
                    >
                      {item.scope}
                    </span>
                    {item.unsigned && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold mg-pill-amber">
                        {item.signer}
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono-tab truncate" style={{ color: 'var(--mg-secondary)' }}>
                    {item.programPath || item.plistPath}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onInspectPath(item.programPath || item.plistPath)}
                    className="mg-btn-secondary !h-8 !px-3 !text-xs"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    Inspect
                  </button>
                  <button
                    type="button"
                    onClick={() => onRevealPath(item.plistPath)}
                    className="mg-btn-secondary !h-8 !px-3 !text-xs"
                  >
                    <FolderOpen className="w-3.5 h-3.5" />
                    Plist
                  </button>
                  {item.canToggle && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onToggleAgent(item.plistPath, !item.loaded)}
                      className={item.loaded ? 'mg-btn-secondary !h-8 !px-3 !text-xs' : 'mg-btn-primary !h-8 !px-3 !text-xs'}
                    >
                      {busy ? '…' : item.loaded ? 'Disable' : 'Enable'}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
