import React, { useState } from 'react';
import {
  Check,
  Copy,
  Database,
  ExternalLink,
  HardDrive,
  KeyRound,
  Lock,
  Network,
  RefreshCw,
  Server,
  ShieldCheck,
} from 'lucide-react';
import type { IntelOverview } from '@/lib/types';

interface DefenseIntelViewProps {
  intel: IntelOverview;
  syncing: boolean;
  scanningOsv: boolean;
  onSyncDatasets: () => void;
  onRunOsv: () => void;
  onSealSnapshot: () => void;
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

function statusPillClass(status: string): string {
  if (status === 'QUANTUM_SAFE' || status === 'HYBRID_ARMED') return 'mg-pill-emerald';
  if (status === 'INTERIM_OK') return 'mg-pill-cyan';
  return 'mg-pill-amber';
}

export function DefenseIntelView({
  intel,
  syncing,
  scanningOsv,
  onSyncDatasets,
  onRunOsv,
  onSealSnapshot,
}: DefenseIntelViewProps) {
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  function copyCmd(cmd: string) {
    navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 1600);
  }

  const pqc = intel.pqc;

  return (
    <div data-testid="intel-view" className="space-y-7">
      <SectionLabel
        index="01"
        title="Posture Breakdown by Security Pillar"
        meta={`SCORE ${intel.postureScore}/100`}
      />

      <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-4">
        {intel.pillars.map((p) => {
          const healthy = p.score >= Math.round(p.maxScore * 0.8);
          return (
            <div key={p.id} className="mg-card p-5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold">{p.title}</span>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold ${
                    healthy ? 'mg-pill-emerald' : 'mg-pill-amber'
                  }`}
                >
                  {p.score}/{p.maxScore}
                </span>
              </div>
              <div className="text-[11px] font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                {p.vendorModel}
              </div>
              <div className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                {p.summary}
              </div>
            </div>
          );
        })}
      </div>

      {pqc && (
        <>
          <SectionLabel
            index="02"
            title="Post-Quantum Cryptography Readiness (Plain-English NSA CNSA 2.0 Check)"
            meta={pqc.overallStatus}
          />

          <div className="mg-card overflow-hidden">
            <div className="mg-card-header flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-0.5">
                <div className="flex items-center gap-2 font-semibold text-sm">
                  <KeyRound className="w-4 h-4" />
                  <span>Host Encryption & Key Audit — Translated into Plain English</span>
                </div>
                <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
                  {pqc.summaryPlainEnglish}
                </div>
              </div>
              <span className="px-2.5 py-1 rounded text-[11px] font-mono-tab font-bold mg-pill-emerald">
                ML-DSA-87 KEY: {pqc.mldsaPublicKeyFingerprint}
              </span>
            </div>

            <div className="mg-list">
              {pqc.assets.map((asset) => (
                <div key={asset.id} className="mg-list-row flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1.5 flex-1 min-w-[260px]">
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <span className="font-semibold text-[13.5px]">{asset.component}</span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold ${statusPillClass(
                          asset.status
                        )}`}
                      >
                        {asset.status.replace(/_/g, ' ')}
                      </span>
                      <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                        {asset.detectedAlgorithm}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                      {asset.plainEnglish}
                    </p>
                  </div>

                  {asset.remediation && (
                    <div className="flex items-center gap-2">
                      <code
                        className="px-2.5 py-1 rounded text-[11px] font-mono-tab border max-w-[300px] truncate"
                        style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
                      >
                        {asset.remediation}
                      </code>
                      <button
                        type="button"
                        onClick={() => copyCmd(asset.remediation!)}
                        className="mg-btn-secondary !h-7 !px-2.5 !text-xs"
                      >
                        {copiedCmd === asset.remediation ? (
                          <Check className="w-3.5 h-3.5" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                        {copiedCmd === asset.remediation ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </>
      )}

      <SectionLabel
        index="03"
        title="Ground-Truth Threat Feeds & Lockfile Hygiene"
        meta={intel.online ? 'ONLINE SYNC READY (X25519MLKEM768)' : 'OFFLINE CACHE'}
      />

      <div className="mg-card overflow-hidden">
        <div className="mg-card-header flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <Database className="w-4 h-4" />
              <span>Offline-Cached Threat Intelligence Datasets</span>
            </div>
            <div className="text-xs" style={{ color: 'var(--mg-muted)' }}>
              Deterministic NSA CNSA 2.0 PQC rules, CISA KEV, Abuse.ch Feodo C2 IPs, OSV lockfiles, and MITRE IOAs
            </div>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              disabled={scanningOsv}
              onClick={onRunOsv}
              className="mg-btn-secondary !h-8 !text-xs"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              {scanningOsv ? 'Scanning Lockfiles…' : `OSV Lockfile Check (${intel.osv.vulnCount})`}
            </button>
            <button
              type="button"
              disabled={syncing || !intel.online}
              onClick={onSyncDatasets}
              className="mg-btn-primary !h-8 !text-xs"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
              {syncing ? 'Syncing Feeds…' : intel.online ? 'Sync Live Threat Feeds' : 'Offline Airgap Active'}
            </button>
          </div>
        </div>

        <div className="mg-list">
          {intel.datasets.map((ds) => (
            <div key={ds.id} className="mg-list-row flex flex-wrap items-center justify-between gap-4">
              <div className="space-y-1 min-w-[260px] flex-1">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <span className="font-semibold text-[13.5px]">{ds.label}</span>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold ${
                      ds.presentOffline ? 'mg-pill-emerald' : 'mg-pill-amber'
                    }`}
                  >
                    {ds.presentOffline ? `CACHED (${ds.recordCount.toLocaleString()} ROWS)` : 'NOT SYNCED YET'}
                  </span>
                </div>
                <div className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
                  SHA-256: {ds.sha256Short} · Updated: {ds.updatedAt ? ds.updatedAt.slice(0, 19).replace('T', ' ') : 'pending sync'}
                </div>
              </div>
              <a
                href={ds.sourceUrl}
                target="_blank"
                rel="noreferrer"
                className="mg-btn-secondary !h-8 !px-3 !text-xs no-underline"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                Source Feed
              </a>
            </div>
          ))}
        </div>
      </div>

      <SectionLabel
        index="04"
        title="Network Topology, Linux VMs & ML-DSA-87 Immutable Storage"
        meta="HOST TELEMETRY"
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="mg-card p-5 space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Network className="w-4 h-4" />
            <span>Zero-Trust Gateway & LAN Check</span>
          </div>
          <div className="text-xs font-mono-tab space-y-1.5">
            <div>Interface: {intel.network.primaryInterface} ({intel.network.localIp})</div>
            <div>Router Gateway: {intel.network.gatewayIp}</div>
            <div>Router ARP MAC: {intel.network.gatewayMac}</div>
            <div>LAN ARP Peers: {intel.network.arpPeerCount} · DNS: {intel.network.dnsServers.join(', ') || 'local'}</div>
          </div>
          <div className="text-xs pt-1" style={{ color: 'var(--mg-secondary)' }}>
            Wildcard LAN Listeners ({intel.network.wildcardListeners.length}):{' '}
            <span className="font-mono-tab">
              {intel.network.wildcardListeners.slice(0, 4).join(', ') || 'None (Zero Attack Surface)'}
            </span>
          </div>
        </div>

        <div className="mg-card p-5 space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Server className="w-4 h-4" />
            <span>Linux, Container & Red Hat MAC</span>
          </div>
          <div className="text-xs font-mono-tab">
            Installed VM/Container Runtimes:{' '}
            {intel.linuxSurface.toolsInstalled.join(', ') || 'None detected'}
          </div>
          <div className="text-xs">
            Docker Socket State:{' '}
            <span className="font-mono-tab font-semibold">
              {intel.linuxSurface.dockerSockExposed ? 'ACTIVE SOCKET (VERIFY ROOTLESS)' : 'QUIET / UNMOUNTED'}
            </span>
          </div>
          <p className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
            {intel.linuxSurface.selinuxMacGuidance}
          </p>
        </div>

        <div className="mg-card p-5 space-y-3 flex flex-col justify-between">
          <div className="space-y-2.5">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <HardDrive className="w-4 h-4" />
              <span>Storage & ML-DSA-87 Immutable Vault</span>
            </div>
            <div className="text-xs font-mono-tab">
              APFS Volume: {intel.storage.availableGib} free of {intel.storage.totalGib} ({intel.storage.usedPercent} used)
            </div>
            <div className="text-xs" style={{ color: 'var(--mg-secondary)' }}>
              Read-only `0444` snapshots: <strong>{intel.storage.immutableSnapshots}</strong> · ML-DSA-87 signed:{' '}
              <strong>{intel.storage.signedSnapshots ?? 0}</strong>
            </div>
          </div>
          <button type="button" onClick={onSealSnapshot} className="mg-btn-secondary !h-8 !text-xs w-full justify-center">
            <Lock className="w-3.5 h-3.5" />
            Seal & ML-DSA-87 Sign Snapshot
          </button>
        </div>
      </div>

      <SectionLabel
        index="05"
        title="Enterprise & NSA Security Reference Architecture"
        meta={`${intel.vendorFrameworks.length} FRAMEWORKS`}
      />

      <div className="mg-card overflow-hidden">
        <div className="mg-card-header flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-sm">
            Enterprise Cybersecurity & Post-Quantum Models Applied to Your Mac
          </span>
          <span className="text-xs font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
            CrowdStrike · Palo Alto · Cloudflare · Zscaler · Rubrik · Red Hat · NSA CNSA 2.0
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 p-5">
          {intel.vendorFrameworks.map((vf) => (
            <div
              key={vf.vendor}
              className="p-4 rounded-xl border space-y-2"
              style={{ backgroundColor: 'var(--mg-subtle)', borderColor: 'var(--mg-border)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[13px]">{vf.vendor}</span>
                <a
                  href={vf.url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-xs font-mono-tab underline flex items-center gap-1"
                  style={{ color: 'var(--mg-text)' }}
                >
                  <span>Architecture</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>
              <div className="text-xs font-medium" style={{ color: 'var(--mg-muted)' }}>
                {vf.pillar}
              </div>
              <div className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
                {vf.macGuardianCheck}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
