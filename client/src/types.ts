export type RegistryType = 'npm' | 'pypi';
export type PackageSource = 'cache' | 'private' | 'upstream';

export interface PackageVersion {
  version: string;
  size: number;
  filePath: string;
  sha1?: string;
  publishedAt: number;
  downloadCount: number;
}

export interface PackageInfo {
  name: string;
  registry: RegistryType;
  source: PackageSource;
  versions: PackageVersion[];
  latestVersion: string;
  description?: string;
  author?: string;
  license?: string;
  scope?: string;
  createdAt: number;
  updatedAt: number;
  totalSize: number;
  downloadCount: number;
}

export interface PackageListResponse {
  packages: PackageInfo[];
  total: number;
}

export interface CacheStats {
  totalPackages: number;
  totalVersions: number;
  totalSize: number;
  npmPackages: number;
  pypiPackages: number;
  privatePackages: number;
  cachePackages: number;
  maxSize: number;
  usagePercent: number;
}

export interface StorageTrend {
  date: string;
  size: number;
  packages: number;
}

export interface CachePolicy {
  maxSizeGB: number;
  maxAgeDays: number;
  autoClean: boolean;
}

export interface HealthInfo {
  status: string;
  timestamp: number;
  version: string;
  config: {
    storageDir: string;
    port: number;
    npmUpstream: string;
    pypiUpstream: string;
    privateScopes: string[];
  };
}

export type SecurityScanStatus = 'passed' | 'warning' | 'blocked';

export type SecurityFindingType = 'malware' | 'license' | 'dependency' | 'scan-error';

export type SecurityFindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface SecurityFinding {
  type: SecurityFindingType;
  severity: SecurityFindingSeverity;
  message: string;
  file: string;
  line: number;
  fix: string;
}

export interface SecurityScanResult {
  packageName: string;
  registry: RegistryType;
  version: string;
  status: SecurityScanStatus;
  findings: SecurityFinding[];
  scannedAt: number;
  durationMs: number;
}

export interface SecurityScanRecord {
  id: string;
  packageName: string;
  registry: RegistryType;
  version: string;
  status: SecurityScanStatus;
  findingsCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  durationMs: number;
  scannedAt: number;
}

export interface SecurityPolicy {
  enabled: boolean;
  blockOnSeverity: SecurityFindingSeverity[];
  blockCopyleft: boolean;
  scanTimeoutMs: number;
  approvedLicenses: string[];
}

export interface SecurityStats {
  totalScans: number;
  blockedCount: number;
  warningCount: number;
  passedCount: number;
  avgDurationMs: number;
  findingsByType: Record<string, number>;
  findingsBySeverity: Record<string, number>;
}
