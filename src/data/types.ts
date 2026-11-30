export type AssetStatus = 'Healthy' | 'Needs Review' | 'Critical';
export type Environment = 'Production' | 'Staging' | 'Development';
export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
export type ScanKind = 'sast' | 'dast';

export interface Asset {
  id: number;
  name: string;
  ip: string;
  department: string;
  type: string;
  environment: Environment;
  status: AssetStatus;
  risk: number;
  owner: string;
}

export interface Finding {
  id: number;
  title: string;
  severity: Severity;
  kind: 'SAST' | 'DAST';
  asset: string;
  detail: string;
  fix: string;
}

export interface Agent {
  icon: string;
  name: string;
  description: string;
}
