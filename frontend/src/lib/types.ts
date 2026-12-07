export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type DecoyId =
  | 'cowrie'
  | 'conpot'
  | 'mosquitto'
  | 'opencanary'
  | 'camera'
  | 'switch'
  | 'router'

export interface DecoyMeta {
  id: DecoyId
  name: string
  persona: string
  device: string
  accent: string
}

export const DECOYS: DecoyMeta[] = [
  {
    id: 'cowrie',
    name: 'Cowrie',
    persona: 'ipcam-gw-04',
    device: 'ARM IP-camera gateway · SSH/Telnet',
    accent: '#34d399',
  },
  {
    id: 'conpot',
    name: 'Conpot',
    persona: 'conpot-hmi-01',
    device: 'Siemens-flavoured PLC/HMI · Modbus/S7',
    accent: '#60a5fa',
  },
  {
    id: 'mosquitto',
    name: 'Mosquitto',
    persona: 'mqtt-gw-01',
    device: 'MQTT gateway · 12 sensor fleet',
    accent: '#a78bfa',
  },
  {
    id: 'opencanary',
    name: 'OpenCanary',
    persona: 'camera-gw-01',
    device: 'Camera/router admin · HTTP/FTP',
    accent: '#fbbf24',
  },
  {
    id: 'camera',
    name: 'Camera',
    persona: 'ipcam-07',
    device: 'Axis M3045-V · HTTP/RTSP',
    accent: '#f472b6',
  },
  {
    id: 'switch',
    name: 'Switch',
    persona: 'sw-core-01',
    device: 'NETGEAR GS724Tv4 · HTTP/Telnet',
    accent: '#38bdf8',
  },
  {
    id: 'router',
    name: 'Router',
    persona: 'rtr-edge-01',
    device: 'Cisco RV340 · HTTP/Telnet',
    accent: '#c084fc',
  },
]

export const decoyById = (id: DecoyId): DecoyMeta =>
  DECOYS.find((d) => d.id === id) ?? DECOYS[0]

export interface AttackEvent {
  id: string
  ts: string
  decoy: DecoyId
  service: string
  proto: 'tcp' | 'udp'
  srcIp: string
  srcPort: number
  dstPort: number
  type: string
  severity: Severity
  score: number
  message: string
  country: string
  username?: string
  password?: string
  command?: string
}

export interface Attacker {
  ip: string
  country: string
  asn: string
  score: number
  events: number
  sessions: number
  decoys: DecoyId[]
  firstSeen: string
  lastSeen: string
  tags: string[]
  series: number[]
}

export type IocType = 'ip' | 'domain' | 'url' | 'sha256'

export interface Ioc {
  id: string
  type: IocType
  value: string
  confidence: number
  source: DecoyId | 'correlation'
  firstSeen: string
  lastSeen: string
  tags: string[]
  exported: boolean
}

export interface ReplayStep {
  ts: string
  input: string
  output: string
}

export interface ReplaySession {
  id: string
  decoy: DecoyId
  srcIp: string
  start: string
  durationS: number
  commands: ReplayStep[]
}

export interface DecoyHealth {
  id: DecoyId
  status: 'healthy' | 'degraded' | 'down'
  uptimePct: number
  eventsPerMin: number
  logLagS: number
  cpuPct: number
  memMb: number
  version: string
  hostname?: string
  vendor?: string
  model?: string
  mac?: string
  ip?: string
}

export interface DeviceInfo {
  decoy: DecoyId
  hostname: string
  deviceClass: string
  vendor: string
  model: string
  firmware: string
  mac: string
  macVendor: string
  ip: string
  services: string[]
  note: string
}

export interface DeviceInventory {
  subnet: string
  count: number
  devices: DeviceInfo[]
}

export interface Analysis {
  srcIp: string
  createdAt: string
  verdict: 'malicious' | 'suspicious' | 'benign' | 'unknown'
  confidence: number
  summary: string
  activity: string
  tags: string[]
  mitre: string[]
  action: string
  model: string
  eventCount: number
}

export interface Detection {
  id: string
  ruleId: string
  ruleName: string
  description: string
  severity: Severity
  score: number
  ts: string
  srcIp: string
  decoy: DecoyId
  service: string
  eventType: string
  message: string
  tags: string[]
  mitre: string[]
  occurrences: number
}

export interface RuleInfo {
  id: string
  name: string
  description: string
  severity: Severity
  score: number
  decoys: string[]
  tags: string[]
  mitre: string[]
  threshold: { count: number; windowS: number; groupBy: string } | null
  enabled: boolean
  hits: number
}

export interface RuleCatalog {
  status: { source: string; rules: number; enabled: number; evaluated: number; hits: number; error: string | null }
  rules: RuleInfo[]
}

export interface PipelineStage {
  name: string
  state: 'ok' | 'idle' | 'warn'
  detail: string
}

export interface HourBucket {
  t: string
  low: number
  medium: number
  high: number
  critical: number
}
