'use client';

import React, { useState } from 'react';
import { Compass, Copy, Check, Radio, ShieldAlert } from 'lucide-react';
import type { ModelIntel } from '@/lib/types';

interface ResearchRadarProps {
  guide: ModelIntel[];
  checklist: string[];
}

export function ResearchRadar({ guide, checklist }: ResearchRadarProps) {
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  function copyText(cmd: string) {
    navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 1800);
  }

  const quickCommands = [
    { label: 'Pull Qwen 3 Coder (Offline Coding)', cmd: 'ollama pull qwen2.5-coder:32b' },
    { label: 'Pull Gemma 3 12B (Fast Daily Triage)', cmd: 'ollama pull gemma3:12b' },
    { label: 'Pull DeepSeek-R1 32B (Deep Incident Reasoning)', cmd: 'ollama pull deepseek-r1:32b' },
    { label: 'Refresh macOS Security Updates (When Online)', cmd: 'softwareupdate -l && brew update && brew outdated' },
  ];

  return (
    <div className="space-y-6">
      <div
        className="rounded-xl p-5 border space-y-3"
        style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
      >
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2.5">
            <Radio className="w-4 h-4 text-emerald-400" />
            <h2 className="font-semibold text-sm">Monthly Automated Model Recon (Scheduled)</h2>
          </div>
          <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 font-mono-tabular">
            1ST OF MONTH · 10:00 AM CST
          </span>
        </div>
        <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>
          While offline, Mac Guardian uses your cached Ollama weights at zero cost. Whenever you reconnect, your monthly
          recon job checks Hugging Face, Ollama Library, LiveBench, and SWE-bench Verified for any 14B–32B or MoE open-weights
          model that outperforms your current Security, Coding, or Fast Triage slots inside 48 GB unified RAM.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div
          className="rounded-xl p-5 border space-y-3"
          style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
        >
          <div className="flex items-center gap-2">
            <Compass className="w-4 h-4 text-cyan-400" />
            <h3 className="font-semibold text-sm">What to Evaluate Next When Back Online</h3>
          </div>
          <ul className="space-y-2.5">
            {guide.map((g) => (
              <li
                key={g.id}
                className="p-3 rounded-lg border text-xs space-y-1"
                style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
              >
                <div className="font-semibold flex items-center justify-between">
                  <span>{g.label}</span>
                  <span style={{ color: 'var(--text-muted)' }}>{g.role}</span>
                </div>
                <p style={{ color: 'var(--text-secondary)' }}>{g.researchFocus}</p>
              </li>
            ))}
          </ul>
        </div>

        <div className="space-y-4">
          <div
            className="rounded-xl p-5 border space-y-3"
            style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
          >
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400" />
              <h3 className="font-semibold text-sm">Reconnect Recon Checklist</h3>
            </div>
            <ul className="space-y-2 text-xs" style={{ color: 'var(--text-secondary)' }}>
              {checklist.map((item, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="font-mono-tabular text-emerald-400">0{idx + 1}.</span>
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div
            className="rounded-xl p-5 border space-y-3"
            style={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-hairline)' }}
          >
            <h3 className="font-semibold text-sm">One-Click Sync Commands (Run When Online)</h3>
            <div className="space-y-2">
              {quickCommands.map((item) => (
                <div
                  key={item.cmd}
                  className="p-2.5 rounded-lg border flex items-center justify-between gap-2"
                  style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-hairline)' }}
                >
                  <div className="min-w-0">
                    <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      {item.label}
                    </div>
                    <div className="font-mono-tabular text-xs truncate">{item.cmd}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText(item.cmd)}
                    className="h-8 px-2.5 rounded border text-xs flex items-center gap-1 shrink-0 cursor-pointer"
                    style={{ borderColor: 'var(--border-hairline)' }}
                  >
                    {copiedCmd === item.cmd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedCmd === item.cmd ? 'Copied' : 'Copy'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
