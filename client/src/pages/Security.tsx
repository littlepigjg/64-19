import { useEffect, useState } from 'react';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Loader2,
  Bug,
  Scale,
  Link2,
  AlertTriangle,
  Search,
  Clock,
} from 'lucide-react';
import { api } from '../api';
import type { SecurityScanRecord, SecurityScanResult, SecurityFinding, RegistryType } from '../types';
import { formatRelativeTime } from '../utils';

export default function Security() {
  const [records, setRecords] = useState<SecurityScanRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [registry, setRegistry] = useState<RegistryType | ''>('');
  const [status, setStatus] = useState<string>('');
  const [page, setPage] = useState(1);
  const [expandedScan, setExpandedScan] = useState<string | null>(null);
  const [scanDetails, setScanDetails] = useState<Record<string, SecurityScanResult>>({});
  const [stats, setStats] = useState<{
    totalScans: number;
    blockedCount: number;
    warningCount: number;
    passedCount: number;
    avgDurationMs: number;
    findingsBySeverity: Record<string, number>;
  } | null>(null);
  const pageSize = 20;

  const loadData = async () => {
    setLoading(true);
    try {
      const [scanResult, statsResult] = await Promise.all([
        api.getSecurityScans({
          packageName: search || undefined,
          registry: registry || undefined,
          status: status || undefined,
          limit: pageSize,
          offset: (page - 1) * pageSize,
        }),
        api.getSecurityStats(),
      ]);
      setRecords(scanResult.records);
      setTotal(scanResult.total);
      setStats(statsResult);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [search, registry, status, page]);

  const handleExpandScan = async (record: SecurityScanRecord) => {
    const key = `${record.packageName}@${record.version}`;
    if (expandedScan === key) {
      setExpandedScan(null);
      return;
    }
    setExpandedScan(key);

    if (!scanDetails[key]) {
      try {
        const detail = await api.getSecurityScanDetail(record.registry, record.packageName, record.version);
        setScanDetails(prev => ({ ...prev, [key]: detail }));
      } catch {}
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-800">安全扫描</h1>
        <p className="text-sm text-slate-500 mt-1">
          查看私有包上传安全扫描记录和发现的问题
        </p>
      </div>

      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <StatsCard
            icon={Shield}
            label="总扫描数"
            value={`${stats.totalScans}`}
            bgClass="bg-indigo-50"
            textClass="text-indigo-700"
            iconClass="text-indigo-500"
          />
          <StatsCard
            icon={ShieldCheck}
            label="通过"
            value={`${stats.passedCount}`}
            bgClass="bg-emerald-50"
            textClass="text-emerald-700"
            iconClass="text-emerald-500"
          />
          <StatsCard
            icon={ShieldAlert}
            label="警告"
            value={`${stats.warningCount}`}
            bgClass="bg-amber-50"
            textClass="text-amber-700"
            iconClass="text-amber-500"
          />
          <StatsCard
            icon={ShieldX}
            label="已阻止"
            value={`${stats.blockedCount}`}
            bgClass="bg-red-50"
            textClass="text-red-700"
            iconClass="text-red-500"
          />
          <StatsCard
            icon={Clock}
            label="平均耗时"
            value={`${stats.avgDurationMs}ms`}
            bgClass="bg-slate-50"
            textClass="text-slate-700"
            iconClass="text-slate-500"
          />
        </div>
      )}

      {stats && stats.findingsBySeverity && (
        <div className="card p-6">
          <h2 className="text-lg font-semibold text-slate-800 mb-4">漏洞严重等级分布</h2>
          <div className="grid grid-cols-4 gap-4">
            <div className="p-4 rounded-lg bg-red-50 border border-red-100 text-center">
              <div className="text-3xl font-bold text-red-700">{stats.findingsBySeverity.critical || 0}</div>
              <div className="text-xs text-red-600 mt-1">严重</div>
            </div>
            <div className="p-4 rounded-lg bg-orange-50 border border-orange-100 text-center">
              <div className="text-3xl font-bold text-orange-700">{stats.findingsBySeverity.high || 0}</div>
              <div className="text-xs text-orange-600 mt-1">高危</div>
            </div>
            <div className="p-4 rounded-lg bg-amber-50 border border-amber-100 text-center">
              <div className="text-3xl font-bold text-amber-700">{stats.findingsBySeverity.medium || 0}</div>
              <div className="text-xs text-amber-600 mt-1">中危</div>
            </div>
            <div className="p-4 rounded-lg bg-slate-50 border border-slate-100 text-center">
              <div className="text-3xl font-bold text-slate-700">{stats.findingsBySeverity.low || 0}</div>
              <div className="text-xs text-slate-600 mt-1">低危</div>
            </div>
          </div>
        </div>
      )}

      <div className="card p-4 space-y-4">
        <div className="flex flex-wrap gap-3 items-center">
          <div className="relative flex-1 min-w-[240px]">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              className="input pl-9"
              placeholder="搜索包名..."
              value={search}
              onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            />
          </div>
          <select className="select" value={registry} onChange={(e) => { setRegistry(e.target.value as RegistryType | ''); setPage(1); }}>
            <option value="">全部仓库</option>
            <option value="npm">NPM</option>
            <option value="pypi">PyPI</option>
          </select>
          <select className="select" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
            <option value="">全部状态</option>
            <option value="passed">通过</option>
            <option value="warning">警告</option>
            <option value="blocked">已阻止</option>
          </select>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table>
            <thead>
              <tr>
                <th>状态</th>
                <th>包名</th>
                <th>仓库</th>
                <th>版本</th>
                <th>严重</th>
                <th>高危</th>
                <th>中危</th>
                <th>低危</th>
                <th>耗时</th>
                <th>扫描时间</th>
              </tr>
            </thead>
            <tbody>
              {loading && (
                <tr>
                  <td colSpan={10} className="py-12 text-center">
                    <Loader2 className="animate-spin text-indigo-600 mx-auto" size={24} />
                  </td>
                </tr>
              )}
              {!loading && records.length === 0 && (
                <tr>
                  <td colSpan={10} className="py-16 text-center">
                    <Shield size={48} className="mx-auto text-slate-300 mb-3" />
                    <p className="text-slate-500">暂无扫描记录</p>
                    <p className="text-sm text-slate-400 mt-1">
                      上传私有包时将自动执行安全扫描
                    </p>
                  </td>
                </tr>
              )}
              {!loading && records.map((record) => {
                const key = `${record.packageName}@${record.version}`;
                const isExpanded = expandedScan === key;
                const detail = scanDetails[key];

                return (
                  <>
                    <tr
                      key={record.id}
                      className="cursor-pointer hover:bg-slate-50"
                      onClick={() => handleExpandScan(record)}
                    >
                      <td>
                        <StatusBadge status={record.status} />
                      </td>
                      <td className="font-medium text-slate-800">{record.packageName}</td>
                      <td>
                        <span className={`badge ${record.registry === 'npm' ? 'bg-orange-100 text-orange-700' : 'bg-sky-100 text-sky-700'}`}>
                          {record.registry.toUpperCase()}
                        </span>
                      </td>
                      <td className="font-mono text-sm text-slate-700">{record.version}</td>
                      <td className="text-center">
                        {record.criticalCount > 0 ? (
                          <span className="badge bg-red-100 text-red-700">{record.criticalCount}</span>
                        ) : <span className="text-slate-300">-</span>}
                      </td>
                      <td className="text-center">
                        {record.highCount > 0 ? (
                          <span className="badge bg-orange-100 text-orange-700">{record.highCount}</span>
                        ) : <span className="text-slate-300">-</span>}
                      </td>
                      <td className="text-center">
                        {record.mediumCount > 0 ? (
                          <span className="badge bg-amber-100 text-amber-700">{record.mediumCount}</span>
                        ) : <span className="text-slate-300">-</span>}
                      </td>
                      <td className="text-center">
                        {record.lowCount > 0 ? (
                          <span className="badge bg-slate-100 text-slate-700">{record.lowCount}</span>
                        ) : <span className="text-slate-300">-</span>}
                      </td>
                      <td className="text-sm text-slate-600">{record.durationMs}ms</td>
                      <td className="text-sm text-slate-500">{formatRelativeTime(record.scannedAt)}</td>
                    </tr>
                    {isExpanded && (
                      <tr key={`${record.id}-detail`}>
                        <td colSpan={10} className="p-0">
                          <div className="bg-slate-50 p-4 border-t border-b border-slate-200">
                            {detail ? (
                              detail.findings.length > 0 ? (
                                <div className="space-y-2">
                                  {detail.findings.map((f, idx) => (
                                    <FindingRow key={idx} finding={f} />
                                  ))}
                                </div>
                              ) : (
                                <div className="text-center py-4 text-slate-500">
                                  <ShieldCheck size={24} className="mx-auto text-emerald-500 mb-2" />
                                  未发现安全问题
                                </div>
                              )
                            ) : (
                              <div className="flex items-center justify-center py-4">
                                <Loader2 className="animate-spin text-indigo-600" size={20} />
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </>
                );
              })}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="flex items-center justify-between p-4 border-t border-slate-100">
            <div className="text-sm text-slate-500">
              第 {page} / {totalPages} 页，共 {total} 条
            </div>
            <div className="flex items-center gap-1">
              <button
                className="btn btn-ghost p-2"
                disabled={page === 1}
                onClick={() => setPage(p => Math.max(1, p - 1))}
              >
                上一页
              </button>
              <button
                className="btn btn-ghost p-2"
                disabled={page === totalPages}
                onClick={() => setPage(p => Math.min(totalPages, p + 1))}
              >
                下一页
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  if (status === 'passed') {
    return (
      <span className="badge bg-emerald-100 text-emerald-700 inline-flex items-center gap-1">
        <ShieldCheck size={10} /> 通过
      </span>
    );
  }
  if (status === 'warning') {
    return (
      <span className="badge bg-amber-100 text-amber-700 inline-flex items-center gap-1">
        <ShieldAlert size={10} /> 警告
      </span>
    );
  }
  return (
    <span className="badge bg-red-100 text-red-700 inline-flex items-center gap-1">
      <ShieldX size={10} /> 阻止
    </span>
  );
}

function FindingRow({ finding }: { finding: SecurityFinding }) {
  const severityConfig: Record<string, { bg: string; text: string; label: string }> = {
    critical: { bg: 'bg-red-50', text: 'text-red-800', label: '严重' },
    high: { bg: 'bg-orange-50', text: 'text-orange-800', label: '高危' },
    medium: { bg: 'bg-amber-50', text: 'text-amber-800', label: '中危' },
    low: { bg: 'bg-slate-50', text: 'text-slate-700', label: '低危' },
  };

  const typeConfig: Record<string, { icon: any; label: string }> = {
    malware: { icon: Bug, label: '恶意代码' },
    license: { icon: Scale, label: '许可证' },
    dependency: { icon: Link2, label: '依赖漏洞' },
    'scan-error': { icon: AlertTriangle, label: '扫描错误' },
  };

  const sev = severityConfig[finding.severity] || severityConfig.low;
  const typ = typeConfig[finding.type] || typeConfig['scan-error'];
  const TypeIcon = typ.icon;

  return (
    <div className={`p-3 rounded-lg border ${sev.bg} border-current/10`}>
      <div className="flex items-center gap-2 flex-wrap">
        <span className={`badge ${sev.bg} ${sev.text} text-xs`}>{sev.label}</span>
        <span className="badge bg-white text-slate-700 text-xs inline-flex items-center gap-1">
          <TypeIcon size={10} /> {typ.label}
        </span>
        {finding.file && (
          <span className="text-xs text-slate-500 font-mono">{finding.file}{finding.line > 0 ? `:${finding.line}` : ''}</span>
        )}
      </div>
      <p className={`text-sm mt-1 ${sev.text}`}>{finding.message}</p>
      {finding.fix && (
        <div className="mt-1 text-xs">
          <span className="text-slate-500">修复建议：</span>
          <span className={sev.text}>{finding.fix}</span>
        </div>
      )}
    </div>
  );
}

function StatsCard({ icon: Icon, label, value, bgClass, textClass, iconClass }: {
  icon: any; label: string; value: string; bgClass: string; textClass: string; iconClass: string;
}) {
  return (
    <div className={`p-4 rounded-lg ${bgClass}`}>
      <div className="flex items-center gap-2">
        <Icon size={16} className={iconClass} />
        <span className="text-xs text-slate-500">{label}</span>
      </div>
      <div className={`mt-1 text-xl font-bold ${textClass}`}>{value}</div>
    </div>
  );
}
