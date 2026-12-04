import { invoke } from '@tauri-apps/api/core';
import type {
  BootstrapPayload,
  ChatMessage,
  ChatResponse,
  IncidentReport,
  IntelOverview,
  LaunchAgentItem,
  ModelRoles,
  OsvScanSummary,
  PathInspection,
  ScanDetail,
  StorageHealth,
  SystemControl,
} from './types';

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

async function httpCall<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

async function callRust<T>(
  cmd: string,
  args: Record<string, unknown>,
  httpPath: string,
  httpInit?: RequestInit
): Promise<T> {
  if (isTauriRuntime()) {
    return invoke<T>(cmd, args);
  }
  return httpCall<T>(httpPath, httpInit);
}

export const guardianApi = {
  cachedBootstrap(): Promise<BootstrapPayload | null> {
    if (!isTauriRuntime()) return Promise.resolve(null);
    return invoke<BootstrapPayload | null>('get_cached_bootstrap', {}).catch(() => null);
  },

  bootstrap(): Promise<BootstrapPayload> {
    return callRust('get_bootstrap', {}, '/api/bootstrap');
  },

  getScan(date: string): Promise<ScanDetail> {
    return callRust('get_scan', { date }, `/api/scans/${encodeURIComponent(date)}`);
  },

  runScan(rebaseline = false): Promise<ScanDetail> {
    return callRust('run_audit_scan', { rebaseline }, '/api/scan/run', {
      method: 'POST',
      body: JSON.stringify({ rebaseline }),
    });
  },

  approveFinding(rawLine: string, date: string): Promise<ScanDetail> {
    return callRust('approve_finding', { rawLine, date }, '/api/scan/approve', {
      method: 'POST',
      body: JSON.stringify({ rawLine, date }),
    });
  },

  inspectPath(path: string): Promise<PathInspection> {
    return callRust('inspect_path', { path }, '/api/path/inspect', {
      method: 'POST',
      body: JSON.stringify({ path }),
    });
  },

  revealPath(path: string): Promise<void> {
    return callRust('reveal_path', { path }, '/api/path/reveal', {
      method: 'POST',
      body: JSON.stringify({ path }),
    });
  },

  toggleControl(controlId: string, enable: boolean): Promise<SystemControl[]> {
    return callRust('set_system_control', { controlId, enable }, '/api/controls/toggle', {
      method: 'POST',
      body: JSON.stringify({ controlId, enable }),
    });
  },

  toggleLaunchAgent(plistPath: string, enable: boolean): Promise<LaunchAgentItem[]> {
    return callRust('set_launch_agent', { plistPath, enable }, '/api/agents/toggle', {
      method: 'POST',
      body: JSON.stringify({ plistPath, enable }),
    });
  },

  selectModel(activeModel?: string, modelRoles?: ModelRoles) {
    return callRust('update_model_selection', { activeModel, modelRoles }, '/api/models/select', {
      method: 'POST',
      body: JSON.stringify({ activeModel, modelRoles }),
    });
  },

  unloadModel(model: string): Promise<void> {
    return callRust('unload_ollama_model', { model }, '/api/models/unload', {
      method: 'POST',
      body: JSON.stringify({ model }),
    });
  },

  reanalyzeScan(date: string, model?: string): Promise<ScanDetail> {
    return callRust('reanalyze_scan', { date, model }, '/api/scan/reanalyze', {
      method: 'POST',
      body: JSON.stringify({ date, model }),
    });
  },

  chat(messages: ChatMessage[], attachLatestScan: boolean, model?: string): Promise<ChatResponse> {
    const request = { messages, attachLatestScan, model };
    return callRust('chat_local', { request }, '/api/chat', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  },

  upgradeBrew(pkg?: string): Promise<{ output?: string } | string> {
    return callRust('upgrade_brew', { package: pkg }, '/api/brew/upgrade', {
      method: 'POST',
      body: JSON.stringify({ package: pkg }),
    });
  },

  syncDatasets(): Promise<IntelOverview> {
    return callRust('sync_datasets', {}, '/api/intel/sync', { method: 'POST' });
  },

  runOsvAudit(target?: string): Promise<OsvScanSummary> {
    return callRust('run_osv_audit', { target }, '/api/intel/osv', {
      method: 'POST',
      body: JSON.stringify({ target }),
    });
  },

  sealSnapshot(): Promise<StorageHealth> {
    return callRust('seal_immutable_snapshot', {}, '/api/intel/snapshot', { method: 'POST' });
  },

  triggerPanic(containNetwork: boolean): Promise<IncidentReport> {
    return callRust('trigger_panic', { containNetwork }, '/api/incident/panic', {
      method: 'POST',
      body: JSON.stringify({ containNetwork }),
    });
  },

  severProcess(pid: number, binaryPath?: string): Promise<{ message?: string } | string> {
    return callRust('sever_process', { pid, binaryPath }, '/api/incident/sever', {
      method: 'POST',
      body: JSON.stringify({ pid, binaryPath }),
    });
  },

  restoreNetwork(): Promise<{ message?: string } | string> {
    return callRust('restore_network', {}, '/api/incident/restore-network', { method: 'POST' });
  },

  reverseEngineerIncident(incidentId: string): Promise<IncidentReport> {
    return callRust('reverse_engineer_incident', { incidentId }, '/api/incident/reverse-engineer', {
      method: 'POST',
      body: JSON.stringify({ incidentId }),
    });
  },
};
