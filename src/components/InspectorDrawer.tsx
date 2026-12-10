import React from 'react';
import { FolderOpen, MessageSquare, ShieldCheck, ShieldAlert, X } from 'lucide-react';
import type { PathInspection } from '@/lib/types';

interface InspectorDrawerProps {
  inspection: PathInspection | null;
  onClose: () => void;
  onReveal: (path: string) => void;
  onAskAi: (prompt: string) => void;
}

export function InspectorDrawer({
  inspection,
  onClose,
  onReveal,
  onAskAi,
}: InspectorDrawerProps) {
  if (!inspection) return null;

  const isSigned = !inspection.signer.toLowerCase().includes('unsigned') && inspection.exists;

  return (
    <div
      data-testid="inspector-drawer"
      className="fixed inset-y-0 right-0 w-full max-w-md z-40 border-l flex flex-col shadow-2xl"
      style={{ backgroundColor: 'var(--mg-surface)', borderColor: 'var(--mg-border)' }}
    >
      <div
        className="h-12 px-5 border-b flex items-center justify-between"
        style={{ borderColor: 'var(--mg-border)' }}
      >
        <div className="flex items-center gap-2 font-semibold text-sm">
          {isSigned ? (
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-amber-500" />
          )}
          <span>Forensic Binary Inspector</span>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="mg-btn-secondary !h-8 !px-2"
          aria-label="Close inspector"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-5 space-y-4">
        <div className="space-y-1">
          <div className="text-xs font-medium" style={{ color: 'var(--mg-muted)' }}>
            Target Path
          </div>
          <div
            className="p-3 rounded-lg border font-mono-tab text-xs break-all"
            style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
          >
            {inspection.path}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div className="mg-card p-3">
            <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
              Disk Presence
            </div>
            <div className="mt-1 font-semibold text-sm">
              {inspection.exists ? 'Present on Disk' : 'Removed / Ephemeral'}
            </div>
          </div>
          <div className="mg-card p-3">
            <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
              Binary Format
            </div>
            <div className="mt-1 font-semibold text-sm font-mono-tab">
              {inspection.isMachO ? 'Mach-O Executable' : 'Plist / Script / Data'}
            </div>
          </div>
        </div>

        <div className="mg-card p-3.5 space-y-1">
          <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
            Code-Signing Authority
          </div>
          <div className="font-mono-tab text-xs font-semibold break-words">
            {inspection.signer}
          </div>
        </div>

        <div className="mg-card p-3.5 space-y-1">
          <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
            SHA-256 Digest (Rust Computed)
          </div>
          <div className="font-mono-tab text-xs break-all">
            {inspection.sha256 || 'Unavailable (ephemeral or directory)'}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div className="mg-card p-3">
            <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
              Size
            </div>
            <div className="mt-1 font-mono-tab text-xs font-semibold">
              {inspection.sizeBytes.toLocaleString()} bytes
            </div>
          </div>
          <div className="mg-card p-3">
            <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
              Modified
            </div>
            <div className="mt-1 font-mono-tab text-xs truncate">
              {inspection.modifiedAt ? inspection.modifiedAt.slice(0, 19).replace('T', ' ') : '—'}
            </div>
          </div>
        </div>
      </div>

      <div
        className="p-4 border-t flex items-center gap-2.5"
        style={{ borderColor: 'var(--mg-border)' }}
      >
        <button
          type="button"
          disabled={!inspection.exists}
          onClick={() => onReveal(inspection.path)}
          className="mg-btn-secondary flex-1 justify-center"
        >
          <FolderOpen className="w-4 h-4" />
          Reveal in Finder
        </button>
        <button
          type="button"
          onClick={() =>
            onAskAi(
              `Assess this macOS file from my security scan:\nPath: ${inspection.path}\nSigner: ${inspection.signer}\nMach-O: ${inspection.isMachO}\nSHA-256: ${inspection.sha256 || 'none'}\nIs it normal software or a risk?`
            )
          }
          className="mg-btn-primary flex-1 justify-center"
        >
          <MessageSquare className="w-4 h-4" />
          Ask Local AI
        </button>
      </div>
    </div>
  );
}
