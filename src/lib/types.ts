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

export interface InstalledModel {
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
  status: 'CLEAN' | 'REVIEW' | 'CRITICAL' | string;
  foundCount: number;
  checkCount: number;
  hasReport: boolean;
  hasRaw: boolean;
  updatedAt: string;
}

export interface ScanFinding {
  severity: 'FOUND' | 'CHECK' | string;
  detail: string;
  rawLine: string;
  extractedPath?: string | null;
}

export interface ListenerItem {
  process: string;
  pid: string;
  address: string;
  exposure: 'LOCAL' | 'PUBLIC' | string;
}

export interface OutboundItem {
  count: number;
  process: string;
}

export interface LaunchAgentItem {
  label: string;
  plistPath: string;
  programPath: string;
  signer: string;
  scope: string;
  loaded: boolean;
  unsigned: boolean;
  canToggle: boolean;
}

export interface SystemControl {
  id: string;
  label: string;
  category: string;
  enabled: boolean;
  statusText: string;
  canToggle: boolean;
  actionKind: 'toggle' | 'open_settings' | 'readonly' | string;
  description: string;
  fixCommand?: string | null;
}

export interface ScanDetail {
  date: string;
  status: string;
  foundCount: number;
  checkCount: number;
  updatedAt: string;
  findings: ScanFinding[];
  aiNotes: string;
  reportMarkdown: string;
  rawScan: string;
  listeners: ListenerItem[];
  outbound: OutboundItem[];
  brewOutdated: string[];
  macosVersion: string;
}

export interface MachineMetadata {
  hostname: string;
  arch: string;
  osVersion: string;
  repoRoot: string;
  baselineUpdatedAt: string | null;
}

export interface VendorFramework {
  vendor: string;
  pillar: string;
  url: string;
  macGuardianCheck: string;
}

export interface MitreIoaRule {
  id: string;
  platform: string;
  name: string;
  severity: string;
  url: string;
  patterns: string[];
}

export interface DatasetStatus {
  id: string;
  label: string;
  sourceUrl: string;
  presentOffline: boolean;
  recordCount: number;
  updatedAt: string;
  sha256Short: string;
}

export interface PosturePillar {
  id: string;
  title: string;
  vendorModel: string;
  score: number;
  maxScore: number;
  status: string;
  summary: string;
}

export interface NetworkTopology {
  online: boolean;
  wifiPowered: boolean;
  primaryInterface: string;
  localIp: string;
  gatewayIp: string;
  gatewayMac: string;
  arpPeerCount: number;
  dnsServers: string[];
  wildcardListeners: string[];
  loopbackListeners: string[];
}

export interface LinuxContainerSurface {
  toolsInstalled: string[];
  dockerSockExposed: boolean;
  selinuxMacGuidance: string;
}

export interface StorageHealth {
  totalGib: string;
  availableGib: string;
  usedPercent: string;
  immutableSnapshots: number;
  signedSnapshots?: number;
}

export interface OsvVulnItem {
  id: string;
  packageName: string;
  installedVersion: string;
  fixedVersion: string;
  summary: string;
}

export interface OsvScanSummary {
  scannedTarget: string;
  scannedAt: string;
  vulnCount: number;
  items: OsvVulnItem[];
}

export interface CbomAsset {
  id: string;
  component: string;
  detectedAlgorithm: string;
  status: string;
  plainEnglish: string;
  remediation?: string | null;
}

export interface PqcPosture {
  overallStatus: string;
  quantumSafeCount: number;
  totalChecked: number;
  mldsaVaultActive: boolean;
  mldsaPublicKeyFingerprint: string;
  hybridTlsActive: boolean;
  sshHybridKexActive: boolean;
  summaryPlainEnglish: string;
  assets: CbomAsset[];
}

export interface IntelOverview {
  postureScore: number;
  online: boolean;
  pillars: PosturePillar[];
  datasets: DatasetStatus[];
  vendorFrameworks: VendorFramework[];
  ioaRules: MitreIoaRule[];
  network: NetworkTopology;
  linuxSurface: LinuxContainerSurface;
  storage: StorageHealth;
  osv: OsvScanSummary;
  pqc?: PqcPosture;
}

export interface RouteHopTrace {
  process: string;
  pid: number;
  ppid: number;
  binaryPath: string;
  signer: string;
  localEndpoint: string;
  gatewayIp: string;
  gatewayMac: string;
  remoteEndpoint: string;
  routeScope: string;
  riskLevel: string;
  reason: string;
}

export interface SnakeHeadCandidate {
  pid: number;
  ppid: number;
  process: string;
  commandLine: string;
  binaryPath: string;
  signer: string;
  reason: string;
  severity: string;
}

export interface IncidentReport {
  incidentId: string;
  createdAt: string;
  networkContained: boolean;
  vaultDir: string;
  gatewayIp: string;
  gatewayMac: string;
  snakeHeads: SnakeHeadCandidate[];
  routeTraces: RouteHopTrace[];
  recentDrops: string[];
  killChainSummary: string[];
  immunizationRules: string[];
  aiReverseEngineering: string;
  pqcSignature?: string | null;
  pqcVerified?: boolean;
}

export interface BootstrapPayload {
  appName: string;
  machine: MachineMetadata;
  activeModel: string;
  modelRoles: ModelRoles;
  ollamaOnline: boolean;
  models: InstalledModel[];
  offlineModelGuide: ModelIntel[];
  onlineResearchChecklist: string[];
  controls: SystemControl[];
  launchItems: LaunchAgentItem[];
  scans: ScanSummary[];
  latestScan: ScanDetail | null;
  intel: IntelOverview;
  incidents: IncidentReport[];
}

export interface PathInspection {
  path: string;
  exists: boolean;
  sizeBytes: number;
  sha256: string | null;
  isMachO: boolean;
  signer: string;
  modifiedAt: string;
}

export interface ChatMessage {
  role: 'user' | 'assistant' | 'system';
  content: string;
}

export interface ChatResponse {
  model: string;
  reply: string;
  durationMs: number;
}
