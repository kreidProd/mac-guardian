export interface ModelIntel {
  id: string;
  label: string;
  recommendedTag?: string;
  role: string;
  bestFor: string;
  strengths: string;
  ramFootprint: string;
  researchFocus: string;
}

export interface ModelRoles {
  security: string;
  code: string;
  fast: string;
}

export interface GuardianModelsConfig {
  appName: string;
  activeModel: string;
  modelRoles: ModelRoles;
  offlineModelGuide: ModelIntel[];
  onlineResearchChecklist: string[];
}

export interface InstalledOllamaModel {
  name: string;
  sizeGb: number;
  family: string;
  parameterSize: string;
  quantization: string;
  modifiedAt: string;
  loaded: boolean;
  intel: ModelIntel;
}

export interface ScanSummary {
  date: string;
  status: 'CLEAN' | 'REVIEW' | 'CRITICAL';
  foundCount: number;
  checkCount: number;
  hasReport: boolean;
  hasRaw: boolean;
  updatedAt: string;
}

export interface ScanFinding {
  severity: 'FOUND' | 'CHECK';
  detail: string;
}

export interface ListenerEntry {
  process: string;
  pid: string;
  address: string;
}

export interface OutboundEntry {
  count: number;
  process: string;
}

export interface ParsedPosture {
  sip: string;
  gatekeeper: string;
  firewall: string;
  filevault: string;
  sshHygiene: string;
  macOSVersion: string;
  listeners: ListenerEntry[];
  outbound: OutboundEntry[];
  brewOutdated: string[];
}

export interface ScanDetail extends ScanSummary {
  findings: ScanFinding[];
  aiNotes: string;
  reportMarkdown: string;
  rawScan: string;
  posture: ParsedPosture;
}
