export interface SystemStats {
  cpuUsage: number;
  memoryUsage: number;
  totalMemory: string;
  freeMemory: string;
  uptime: number;
  platform: string;
  arch: string;
}

export interface ProcessInfo {
  id: number;
  name: string;
  cpu: number;
  mem: number;
  user: string;
  status: string;
  suspicious?: boolean;
}

export interface JunkFile {
  path: string;
  size: string;
  type: string;
}

export interface ThreatAlert {
  id: string;
  timestamp: string;
  severity: "low" | "medium" | "high" | "critical";
  type: string;
  description: string;
  source: string;
}
