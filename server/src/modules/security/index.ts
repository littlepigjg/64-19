import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { ensureDir } from '../../utils';
import { config } from '../../config';
import { getMetadataIndex } from '../metadata';
import type { RegistryType, SecurityScanResult, SecurityFinding, SecurityPolicy, SecurityScanRecord } from '../../types';

const MALWARE_PATTERNS: { pattern: RegExp; severity: 'critical' | 'high' | 'medium' | 'low'; description: string; fix: string }[] = [
  {
    pattern: /eval\s*\(/,
    severity: 'high',
    description: '使用了 eval()，可能执行任意代码',
    fix: '避免使用 eval()，改用更安全的替代方案如 JSON.parse() 或 Function 构造器',
  },
  {
    pattern: /new\s+Function\s*\(/,
    severity: 'high',
    description: '使用了 new Function()，可动态执行代码',
    fix: '避免使用 new Function()，使用静态函数定义',
  },
  {
    pattern: /child_process/,
    severity: 'medium',
    description: '引用了 child_process 模块，可能执行系统命令',
    fix: '确认是否确实需要子进程功能，考虑使用更安全的替代方案',
  },
  {
    pattern: /process\.env/,
    severity: 'medium',
    description: '访问了环境变量，可能泄露敏感信息',
    fix: '确保不会将环境变量值写入输出或发送到外部',
  },
  {
    pattern: /fs\.\s*(readFile|writeFile|appendFile|unlink|rmdir|mkdir)/,
    severity: 'medium',
    description: '使用了文件系统操作，可能读写敏感文件',
    fix: '确保文件操作仅限于必要路径，添加路径验证',
  },
  {
    pattern: /require\s*\(\s*['"]net['"]\s*\)/,
    severity: 'high',
    description: '加载了 net 模块，可能建立网络连接',
    fix: '确认网络功能是否必要，检查连接目标是否可信',
  },
  {
    pattern: /require\s*\(\s*['"]http['"]\s*\)/,
    severity: 'medium',
    description: '加载了 http 模块，可能发起网络请求',
    fix: '检查 HTTP 请求目标，确保不会发送敏感数据',
  },
  {
    pattern: /require\s*\(\s*['"]https['"]\s*\)/,
    severity: 'medium',
    description: '加载了 https 模块，可能发起网络请求',
    fix: '检查 HTTPS 请求目标，确保数据传输安全',
  },
  {
    pattern: /\.exec\s*\(|\.spawn\s*\(|\.execFile\s*\(|\.execSync\s*\(|\.spawnSync\s*\(/,
    severity: 'critical',
    description: '检测到命令执行调用，存在命令注入风险',
    fix: '避免直接执行外部命令，使用参数化调用并验证输入',
  },
  {
    pattern: /atob\s*\(|btoa\s*\(/,
    severity: 'low',
    description: '使用了 Base64 编解码，可能用于混淆',
    fix: '确认 Base64 使用目的，避免用于隐藏恶意逻辑',
  },
  {
    pattern: /\.send\s*\(|\.post\s*\(|\.fetch\s*\(/,
    severity: 'medium',
    description: '检测到数据发送操作，可能泄露信息',
    fix: '检查数据发送目标，确保不会泄露敏感信息',
  },
  {
    pattern: /os\.hostname\s*\(|os\.userInfo\s*\(|os\.networkInterfaces\s*\(/,
    severity: 'medium',
    description: '收集了系统信息（主机名/用户/网络）',
    fix: '确认收集系统信息的必要性，避免隐私泄露',
  },
  {
    pattern: /crypto\.createDecipher\s*\(/,
    severity: 'high',
    description: '使用了不安全的 Decipher（无 IV），建议使用 createDecipheriv',
    fix: '使用 crypto.createDecipheriv() 替代不安全的 createDecipher()',
  },
  {
    pattern: /Buffer\s*\(\s*(?!alloc|from|allocUnsafe)/,
    severity: 'medium',
    description: '使用了不安全的 Buffer 构造函数',
    fix: '使用 Buffer.alloc()、Buffer.from() 替代不安全的 Buffer() 构造',
  },
  {
    pattern: /prototype\s*\[|__proto__|constructor\s*\[\s*['"]prototype['"]\s*\]/,
    severity: 'high',
    description: '检测到原型链污染风险',
    fix: '避免直接修改对象原型，使用 Object.create() 或 Object.assign()',
  },
];

const KNOWN_VULNERABLE_PACKAGES: Record<string, { versions: string; severity: 'critical' | 'high' | 'medium'; description: string; fix: string }> = {
  'lodash': {
    versions: '<4.17.21',
    severity: 'high',
    description: 'lodash <4.17.21 存在原型污染漏洞 (CVE-2021-23337)',
    fix: '升级到 lodash@4.17.21 或更高版本',
  },
  'express': {
    versions: '<4.17.3',
    severity: 'medium',
    description: 'express <4.17.3 存在开放重定向漏洞',
    fix: '升级到 express@4.17.3 或更高版本',
  },
  'node-forge': {
    versions: '<1.3.0',
    severity: 'critical',
    description: 'node-forge <1.3.0 存在原型污染和 CSRF 漏洞 (CVE-2022-0122)',
    fix: '升级到 node-forge@1.3.0 或更高版本',
  },
  'ua-parser-js': {
    versions: '<0.7.29',
    severity: 'critical',
    description: 'ua-parser-js <0.7.29 被注入恶意代码 (CVE-2021-41818)',
    fix: '升级到 ua-parser-js@0.7.29 或更高版本',
  },
  'event-stream': {
    versions: '*',
    severity: 'critical',
    description: 'event-stream 被注入恶意代码，窃取比特币钱包',
    fix: '立即移除 event-stream 依赖，使用替代方案',
  },
  'crossenv': {
    versions: '*',
    severity: 'critical',
    description: 'crossenv 是恶意包，会修改环境变量并窃取数据',
    fix: '立即移除 crossenv 依赖，使用 cross-env 替代',
  },
  'npmconf': {
    versions: '*',
    severity: 'critical',
    description: 'npmconf 是恶意包，会窃取 npm 凭证',
    fix: '立即移除 npmconf 依赖',
  },
  'minimist': {
    versions: '<0.2.1',
    severity: 'medium',
    description: 'minimist <0.2.1 存在原型污染漏洞 (CVE-2020-7598)',
    fix: '升级到 minimist@0.2.1 或更高版本',
  },
  'socket.io': {
    versions: '<2.4.0',
    severity: 'medium',
    description: 'socket.io <2.4.0 存在 DOS 漏洞',
    fix: '升级到 socket.io@2.4.0 或更高版本',
  },
  'axios': {
    versions: '<0.21.1',
    severity: 'high',
    description: 'axios <0.21.1 存在 SSRF 漏洞',
    fix: '升级到 axios@0.21.1 或更高版本',
  },
};

const APPROVED_LICENSES: string[] = [
  'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause',
  'ISC', '0BSD', 'Unlicense', 'CC0-1.0',
  'WTFPL', 'Zlib', 'PSF-2.0', 'Python-2.0',
];

const COPyleft_LICENSES: string[] = [
  'GPL-2.0', 'GPL-3.0', 'AGPL-3.0', 'LGPL-2.1', 'LGPL-3.0',
  'MPL-2.0', 'EUPL-1.2', 'CPAL-1.0',
];

export class SecurityScanner {
  private reportsDir: string;
  private scanHistory: SecurityScanRecord[] = [];
  private maxHistorySize: number = 1000;

  constructor(dataDir: string) {
    this.reportsDir = path.join(dataDir, 'security-reports');
    ensureDir(this.reportsDir);
    this.loadHistory();
  }

  private getHistoryPath(): string {
    return path.join(this.reportsDir, 'scan-history.json');
  }

  private loadHistory(): void {
    const hp = this.getHistoryPath();
    if (fs.existsSync(hp)) {
      try {
        const raw = fs.readFileSync(hp, 'utf-8');
        this.scanHistory = JSON.parse(raw);
      } catch {
        this.scanHistory = [];
      }
    }
  }

  private saveHistory(): void {
    const hp = this.getHistoryPath();
    fs.writeFileSync(hp, JSON.stringify(this.scanHistory.slice(-this.maxHistorySize), null, 2), 'utf-8');
  }

  async scanPackage(
    packageName: string,
    registry: RegistryType,
    version: string,
    tarballBuffer: Buffer,
    metadata: Record<string, any>,
    policy?: SecurityPolicy
  ): Promise<SecurityScanResult> {
    const effectivePolicy = policy || config.security;
    const startTime = Date.now();
    const findings: SecurityFinding[] = [];

    const scanTimeout = effectivePolicy.scanTimeoutMs || 30000;
    const scanPromise = this.runAllScans(packageName, registry, version, tarballBuffer, metadata, effectivePolicy);

    let result: SecurityScanResult;
    try {
      result = await Promise.race([
        scanPromise,
        new Promise<SecurityScanResult>((_, reject) =>
          setTimeout(() => reject(new Error('Scan timeout')), scanTimeout)
        ),
      ]);
    } catch (err) {
      const allFindings = [...findings, {
        type: 'scan-error' as const,
        severity: 'medium' as const,
        message: `安全扫描超时或出错: ${(err as Error).message}`,
        file: '',
        line: 0,
        fix: '请检查包内容是否过于复杂，或增加扫描超时时间',
      }];
      result = {
        packageName,
        registry,
        version,
        status: 'warning',
        findings: allFindings,
        scannedAt: Date.now(),
        durationMs: Date.now() - startTime,
      };
    }

    result.durationMs = Date.now() - startTime;

    const blockedSeverities = effectivePolicy.blockOnSeverity || ['critical', 'high'];
    const hasBlocking = result.findings.some(f => blockedSeverities.includes(f.severity));

    if (hasBlocking && effectivePolicy.enabled) {
      result.status = 'blocked';
    } else if (result.findings.some(f => f.severity === 'medium' || f.severity === 'low')) {
      result.status = 'warning';
    }

    const record: SecurityScanRecord = {
      id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      packageName,
      registry,
      version,
      status: result.status,
      findingsCount: result.findings.length,
      criticalCount: result.findings.filter(f => f.severity === 'critical').length,
      highCount: result.findings.filter(f => f.severity === 'high').length,
      mediumCount: result.findings.filter(f => f.severity === 'medium').length,
      lowCount: result.findings.filter(f => f.severity === 'low').length,
      durationMs: result.durationMs,
      scannedAt: result.scannedAt,
    };

    this.scanHistory.push(record);
    if (this.scanHistory.length > this.maxHistorySize) {
      this.scanHistory = this.scanHistory.slice(-this.maxHistorySize);
    }
    this.saveHistory();

    const reportPath = path.join(this.reportsDir, `${sanitizeFilename(packageName)}-${version}-${Date.now()}.json`);
    fs.writeFileSync(reportPath, JSON.stringify(result, null, 2), 'utf-8');

    return result;
  }

  private async runAllScans(
    packageName: string,
    registry: RegistryType,
    version: string,
    tarballBuffer: Buffer,
    metadata: Record<string, any>,
    policy: SecurityPolicy
  ): Promise<SecurityScanResult> {
    const findings: SecurityFinding[] = [];

    const [malwareFindings, licenseFindings, depFindings] = await Promise.all([
      this.scanForMalware(tarballBuffer, registry),
      this.validateLicense(metadata, policy),
      this.checkDependencies(metadata, registry),
    ]);

    findings.push(...malwareFindings, ...licenseFindings, ...depFindings);

    const status = findings.some(f => f.severity === 'critical' || f.severity === 'high') ? 'blocked' :
      findings.some(f => f.severity === 'medium' || f.severity === 'low') ? 'warning' : 'passed';

    return {
      packageName,
      registry,
      version,
      status,
      findings,
      scannedAt: Date.now(),
      durationMs: 0,
    };
  }

  private async scanForMalware(tarballBuffer: Buffer, registry: RegistryType): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];

    if (registry === 'npm') {
      const extractedFiles = this.extractNpmTarball(tarballBuffer);
      for (const [filePath, content] of extractedFiles) {
        if (!isScannableFile(filePath)) continue;

        const truncatedContent = content.slice(0, 500000);
        const lines = truncatedContent.split('\n');

        for (const { pattern, severity, description, fix } of MALWARE_PATTERNS) {
          for (let i = 0; i < lines.length; i++) {
            if (pattern.test(lines[i])) {
              findings.push({
                type: 'malware',
                severity,
                message: description,
                file: filePath,
                line: i + 1,
                fix,
              });
              break;
            }
          }
        }

        if (content.length > 500000) {
          const remainingContent = content.slice(500000);
          for (const { pattern, severity, description, fix } of MALWARE_PATTERNS) {
            if (pattern.test(remainingContent)) {
              const alreadyFound = findings.some(
                f => f.type === 'malware' && f.message === description && f.file === filePath
              );
              if (!alreadyFound) {
                findings.push({
                  type: 'malware',
                  severity,
                  message: description,
                  file: filePath,
                  line: -1,
                  fix,
                });
              }
            }
          }
        }
      }
    } else {
      const content = tarballBuffer.toString('utf-8').slice(0, 1000000);
      for (const { pattern, severity, description, fix } of MALWARE_PATTERNS) {
        if (pattern.test(content)) {
          findings.push({
            type: 'malware',
            severity,
            message: description,
            file: 'package archive',
            line: -1,
            fix,
          });
        }
      }
    }

    const bundledFiles = registry === 'npm'
      ? this.extractNpmTarball(tarballBuffer)
      : [];

    const suspiciousExtensions = ['.exe', '.dll', '.so', '.dylib', '.sh', '.bat', '.cmd', '.ps1', '.vbs'];
    for (const [filePath] of bundledFiles) {
      const ext = path.extname(filePath).toLowerCase();
      if (suspiciousExtensions.includes(ext)) {
        findings.push({
          type: 'malware',
          severity: 'high',
          message: `检测到可疑二进制/脚本文件: ${ext}`,
          file: filePath,
          line: 0,
          fix: '确认该文件是否为包正常运行所必需，如非必需请移除',
        });
      }
    }

    if (tarballBuffer.length > 50 * 1024 * 1024) {
      findings.push({
        type: 'malware',
        severity: 'medium',
        message: `包体积过大 (${(tarballBuffer.length / 1024 / 1024).toFixed(1)}MB)，可能包含不必要的文件`,
        file: '',
        line: 0,
        fix: '检查是否包含不必要的文件，使用 .npmignore 排除测试文件、文档等',
      });
    }

    return findings;
  }

  private async validateLicense(metadata: Record<string, any>, policy: SecurityPolicy): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];
    const licenseValue = typeof metadata.license === 'string'
      ? metadata.license
      : metadata.license?.type || metadata.license?.name;

    if (!licenseValue) {
      findings.push({
        type: 'license',
        severity: 'high',
        message: '未声明许可证，无法验证合规性',
        file: 'package.json',
        line: 0,
        fix: '在 package.json 中添加 license 字段，如 "MIT"',
      });
      return findings;
    }

    const normalizedLicense = licenseValue.trim().toUpperCase();

    const isApproved = APPROVED_LICENSES.some(l => normalizedLicense.includes(l.toUpperCase()));
    const isCopyleft = COPyleft_LICENSES.some((l: string) => normalizedLicense.includes(l.toUpperCase().replace(/-/g, '') || l.toUpperCase()));

    if (policy.blockCopyleft && isCopyleft) {
      findings.push({
        type: 'license',
        severity: 'high',
        message: `许可证 ${licenseValue} 是 Copyleft 许可证，不符合公司政策`,
        file: 'package.json',
        line: 0,
        fix: `将许可证更改为公司批准的许可证之一: ${APPROVED_LICENSES.join(', ')}`,
      });
    }

    if (!isApproved && !isCopyleft) {
      findings.push({
        type: 'license',
        severity: 'medium',
        message: `许可证 ${licenseValue} 不在公司批准列表中`,
        file: 'package.json',
        line: 0,
        fix: `将许可证更改为公司批准的许可证之一: ${APPROVED_LICENSES.join(', ')}`,
      });
    }

    if (normalizedLicense === 'UNLICENSED') {
      findings.push({
        type: 'license',
        severity: 'medium',
        message: '包标记为 UNLICENSED，表示未授权使用',
        file: 'package.json',
        line: 0,
        fix: '如果这是私有包，考虑添加合适的内部许可证标识',
      });
    }

    return findings;
  }

  private async checkDependencies(metadata: Record<string, any>, registry: RegistryType): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];

    if (registry !== 'npm') return findings;

    const deps: Record<string, string> = {
      ...(metadata.dependencies || {}),
      ...(metadata.devDependencies || {}),
      ...(metadata.peerDependencies || {}),
    };

    for (const [depName, versionRange] of Object.entries(deps)) {
      const vulnPkg = KNOWN_VULNERABLE_PACKAGES[depName];
      if (!vulnPkg) continue;

      findings.push({
        type: 'dependency',
        severity: vulnPkg.severity,
        message: `依赖 ${depName}@${versionRange} ${vulnPkg.description}`,
        file: 'package.json',
        line: 0,
        fix: vulnPkg.fix,
      });
    }

    const depCount = Object.keys(metadata.dependencies || {}).length;
    const devDepCount = Object.keys(metadata.devDependencies || {}).length;
    const totalDeps = depCount + devDepCount;

    if (totalDeps > 200) {
      findings.push({
        type: 'dependency',
        severity: 'medium',
        message: `依赖数量过多 (${totalDeps} 个)，增加供应链攻击面`,
        file: 'package.json',
        line: 0,
        fix: '审查并移除不必要的依赖，考虑合并功能相似的包',
      });
    } else if (totalDeps > 100) {
      findings.push({
        type: 'dependency',
        severity: 'low',
        message: `依赖数量较多 (${totalDeps} 个)，建议审查`,
        file: 'package.json',
        line: 0,
        fix: '定期审查依赖列表，移除未使用的包',
      });
    }

    const allDeps = { ...(metadata.dependencies || {}), ...(metadata.devDependencies || {}) };
    for (const [name, range] of Object.entries(allDeps)) {
      if (typeof range === 'string' && (range === '*' || range === 'latest' || range === 'x')) {
        findings.push({
          type: 'dependency',
          severity: 'high',
          message: `依赖 ${name} 使用了不受版本锁定的范围: ${range}`,
          file: 'package.json',
          line: 0,
          fix: `将 ${name} 的版本锁定到具体版本号，如 "^1.2.3"`,
        });
      }
    }

    return findings;
  }

  private extractNpmTarball(tarballBuffer: Buffer): Map<string, string> {
    const files = new Map<string, string>();

    try {
      const gunzipped = zlib.gunzipSync(tarballBuffer);
      let offset = 0;

      while (offset < gunzipped.length - 512) {
        const header = gunzipped.slice(offset, offset + 512);
        const nameBytes = header.slice(0, 100);
        const name = nameBytes.toString('utf-8').replace(/\0/g, '');

        const sizeOctal = header.slice(124, 136).toString('utf-8').replace(/\0/g, '').trim();
        const size = parseInt(sizeOctal, 8) || 0;

        const typeFlag = header.slice(156, 157).toString('utf-8');

        offset += 512;

        if (size > 0 && size < 10 * 1024 * 1024 && (typeFlag === '0' || typeFlag === '\0')) {
          const content = gunzipped.slice(offset, offset + size).toString('utf-8');
          const cleanName = name.replace(/^\.\//, '');
          if (cleanName) {
            files.set(cleanName, content);
          }
        }

        offset += Math.ceil(size / 512) * 512;

        if (size === 0 && typeFlag === '') break;
      }
    } catch {
      try {
        const content = tarballBuffer.toString('utf-8').slice(0, 500000);
        files.set('package-content.txt', content);
      } catch {}
    }

    return files;
  }

  getScanHistory(options: {
    packageName?: string;
    registry?: RegistryType;
    status?: string;
    limit?: number;
    offset?: number;
  } = {}): { records: SecurityScanRecord[]; total: number } {
    let list = [...this.scanHistory];

    if (options.packageName) {
      const s = options.packageName.toLowerCase();
      list = list.filter(r => r.packageName.toLowerCase().includes(s));
    }
    if (options.registry) list = list.filter(r => r.registry === options.registry);
    if (options.status) list = list.filter(r => r.status === options.status);

    const total = list.length;
    list.sort((a, b) => b.scannedAt - a.scannedAt);

    const limit = options.limit || 50;
    const offset = options.offset || 0;
    list = list.slice(offset, offset + limit);

    return { records: list, total };
  }

  getScanDetail(scanId: string): SecurityScanResult | null {
    const files = fs.readdirSync(this.reportsDir)
      .filter(f => f.endsWith('.json') && !f.includes('scan-history'));

    for (const file of files) {
      try {
        const raw = fs.readFileSync(path.join(this.reportsDir, file), 'utf-8');
        const result: SecurityScanResult = JSON.parse(raw);
        if (result.findings.some(f => f.file.includes(scanId)) || file.includes(scanId)) {
          return result;
        }
      } catch {}
    }
    return null;
  }

  getLatestScan(packageName: string, registry: RegistryType, version: string): SecurityScanResult | null {
    const prefix = `${sanitizeFilename(packageName)}-${version}-`;
    const files = fs.readdirSync(this.reportsDir)
      .filter(f => f.startsWith(prefix) && f.endsWith('.json'))
      .sort()
      .reverse();

    if (files.length === 0) return null;

    try {
      const raw = fs.readFileSync(path.join(this.reportsDir, files[0]), 'utf-8');
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  getSecurityStats(): {
    totalScans: number;
    blockedCount: number;
    warningCount: number;
    passedCount: number;
    avgDurationMs: number;
    findingsByType: Record<string, number>;
    findingsBySeverity: Record<string, number>;
  } {
    const history = this.scanHistory;
    const blocked = history.filter(r => r.status === 'blocked').length;
    const warning = history.filter(r => r.status === 'warning').length;
    const passed = history.filter(r => r.status === 'passed').length;
    const avgDuration = history.length > 0
      ? Math.round(history.reduce((s, r) => s + r.durationMs, 0) / history.length)
      : 0;

    return {
      totalScans: history.length,
      blockedCount: blocked,
      warningCount: warning,
      passedCount: passed,
      avgDurationMs: avgDuration,
      findingsByType: {},
      findingsBySeverity: {
        critical: history.reduce((s, r) => s + r.criticalCount, 0),
        high: history.reduce((s, r) => s + r.highCount, 0),
        medium: history.reduce((s, r) => s + r.mediumCount, 0),
        low: history.reduce((s, r) => s + r.lowCount, 0),
      },
    };
  }
}

function isScannableFile(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  const scannableExts = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.py'];
  return scannableExts.includes(ext);
}

function sanitizeFilename(input: string): string {
  return input.replace(/[^a-zA-Z0-9@._\-]/g, '_').replace(/\.\./g, '_');
}

let scannerInstance: SecurityScanner | null = null;

export function getSecurityScanner(): SecurityScanner {
  if (!scannerInstance) {
    scannerInstance = new SecurityScanner(config.dataDir);
  }
  return scannerInstance;
}
