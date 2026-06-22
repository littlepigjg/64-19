import path from 'path';

export const config = {
  port: parseInt(process.env.PORT || '4873', 10),
  storageDir: process.env.STORAGE_DIR || path.resolve(process.cwd(), '..', 'storage'),
  dataDir: process.env.DATA_DIR || path.resolve(process.cwd(), '..', 'data'),
  npm: {
    upstream: process.env.NPM_UPSTREAM || 'https://registry.npmjs.org',
    privateScopes: (process.env.NPM_PRIVATE_SCOPES || '@local,@private').split(','),
  },
  pypi: {
    upstream: process.env.PYPI_UPSTREAM || 'https://pypi.org',
    simpleUpstream: process.env.PYPI_SIMPLE_UPSTREAM || 'https://pypi.org/simple',
  },
  cache: {
    maxSizeGB: parseFloat(process.env.CACHE_MAX_SIZE_GB || '50'),
    maxAgeDays: parseInt(process.env.CACHE_MAX_AGE_DAYS || '90', 10),
    autoClean: process.env.CACHE_AUTO_CLEAN !== 'false',
  },
  auth: {
    requireAuth: process.env.REQUIRE_AUTH === 'true',
    adminToken: process.env.ADMIN_TOKEN || 'admin-token-change-me',
  },
  security: {
    enabled: process.env.SECURITY_SCAN_ENABLED !== 'false',
    blockOnSeverity: (process.env.SECURITY_BLOCK_SEVERITY || 'critical,high').split(',') as Array<'critical' | 'high' | 'medium' | 'low'>,
    blockCopyleft: process.env.SECURITY_BLOCK_COPYLEFT !== 'false',
    scanTimeoutMs: parseInt(process.env.SECURITY_SCAN_TIMEOUT_MS || '30000', 10),
    approvedLicenses: (process.env.SECURITY_APPROVED_LICENSES || 'MIT,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,0BSD').split(','),
  },
};

export type AppConfig = typeof config;
