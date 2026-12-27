'use strict';

const fs = require('node:fs');
const path = require('node:path');

const HOSTED_GATEWAY_MCP_URL = 'https://slopsquat-api.tryouraitools.com/mcp';
const CREEM_STARTER_PASS_9_URL = 'https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx';
const CREEM_PRO_MONTHLY_URL = 'https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1';
const CREEM_PRO_ANNUAL_URL = 'https://www.creem.io/product/prod_4jslo9QjLAJehF1jED0zLv';
const KEY_CLAIM_URL = 'https://slopsquat-api.tryouraitools.com/claim';
const KEY_CLAIM_API_URL = 'https://slopsquat-api.tryouraitools.com/v1/keys/claim';
const MANAGER_EXPENSE_NOTE =
  'Quick security request: I am using AI SlopSquat & MCP Guard in our IDE to block hallucinated packages and unsafe MCP configs before merge. Can I expense the $9/30d Starter Pass (or $49/yr Annual Pro Bundle)? Instant PDF/VAT receipt via Creem included.';

function extractCheckoutId(rawInput) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) return null;
  if (/^ch_[a-zA-Z0-9_-]{6,120}$/.test(trimmed)) return trimmed;
  const queryMatch = trimmed.match(/[?&]checkout_?id=(ch_[a-zA-Z0-9_-]{6,120})/i);
  if (queryMatch) return queryMatch[1];
  const pathMatch = trimmed.match(/\/(ch_[a-zA-Z0-9_-]{6,120})(?:[/?#]|$)/);
  if (pathMatch) return pathMatch[1];
  return null;
}

async function claimKeyFromCheckoutId(rawInput, { fetchImpl = fetch } = {}) {
  const checkoutId = extractCheckoutId(rawInput);
  if (!checkoutId) {
    throw new Error('Invalid Creem checkout ID. Paste a ch_... checkout ID or your Pro Bearer key.');
  }
  const res = await fetchImpl(KEY_CLAIM_API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ checkout_id: checkoutId }),
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok || !data?.ok || !data?.apiKey) {
    const errCode = data?.error || `HTTP_${res.status}`;
    const errMsg = data?.message ? `: ${data.message}` : '';
    throw new Error(`Activation failed (${errCode}${errMsg})`);
  }
  return {
    ok: true,
    apiKey: String(data.apiKey),
    tier: String(data.tier || 'pro'),
    monthlyQuota: Number(data.monthlyQuota || 0),
    checkoutId,
  };
}

const POPULAR_NPM = [
  'lodash', 'axios', 'express', 'react', 'next', 'zod', 'openai', 'stripe', 'chalk', 'dotenv',
  'typescript', 'eslint', 'prettier', 'vitest', 'jest', 'playwright', 'puppeteer', 'tailwindcss',
];

const POPULAR_PYPI = [
  'requests', 'numpy', 'pandas', 'fastapi', 'uvicorn', 'pydantic', 'openai', 'anthropic',
  'langchain', 'pytest', 'sqlalchemy', 'httpx', 'beautifulsoup4', 'flask', 'django', 'boto3',
];

const SUSPICIOUS_AI_SUFFIX_RX = /-(gpt-helper|ai-utils-pro|auto-wrapper|llm-bridge-ext|fast-helper-ai)$/i;
const SECRET_VALUE_RX = /\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|creem_[A-Za-z0-9_-]{12,}|hmg_live_[A-Za-z0-9]{16,})\b/;
const BROAD_ROOT_RX = /^(\/|\\|[A-Za-z]:\\?|\~\/?)$/;

function damerauLevenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 2) return 99;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

function findTyposquatMatch(pkgName, popularList) {
  const clean = String(pkgName || '').toLowerCase().trim();
  if (!clean || clean.startsWith('@') || clean.length < 4) return null;
  if (popularList.includes(clean)) return null;
  for (const pop of popularList) {
    if (damerauLevenshtein(clean, pop) === 1) return pop;
  }
  return null;
}

function findLineNumber(text, needle) {
  if (!needle) return 1;
  const lines = String(text || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function isSupportedFile(filePath) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  return (
    base === 'package.json' ||
    base === 'requirements.txt' ||
    base === 'mcp.json' ||
    base === 'claude_desktop_config.json' ||
    base.endsWith('.mcp.json')
  );
}

function scanPackageJson(text, filePath) {
  const findings = [];
  const packages = [];
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {
      findings: [{ code: 'JSON_PARSE_ERROR', severity: 'HIGH', filePath, line: 1, target: path.basename(filePath), detail: 'Invalid JSON syntax in package.json.' }],
      packages: [],
    };
  }

  for (const sec of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const deps = parsed?.[sec];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, versionRaw] of Object.entries(deps)) {
      const ver = String(versionRaw || '').trim();
      const line = findLineNumber(text, `"${name}"`);
      packages.push({ ecosystem: 'npm', name, version: ver, filePath, line });

      const typo = findTyposquatMatch(name, POPULAR_NPM);
      if (typo) {
        findings.push({
          code: 'SLOPSQUAT_NPM_TYPOSQUAT',
          severity: 'CRITICAL',
          filePath,
          line,
          target: name,
          detail: `Package "${name}" is 1 edit away from popular package "${typo}". Verify against npm registry before installing.`,
        });
      }
      if (SUSPICIOUS_AI_SUFFIX_RX.test(name)) {
        findings.push({
          code: 'SLOPSQUAT_AI_HALLUCINATED_PATTERN',
          severity: 'HIGH',
          filePath,
          line,
          target: name,
          detail: `Package "${name}" matches common AI-hallucinated package naming patterns. Verify existence and publish age.`,
        });
      }
      if (ver === '*' || ver.toLowerCase() === 'latest' || ver === '') {
        findings.push({
          code: 'SUPPLY_CHAIN_UNPINNED_WILDCARD',
          severity: 'WARN',
          filePath,
          line,
          target: `${name}@${ver || 'empty'}`,
          detail: `Unpinned wildcard version "${ver}" allows silent malicious minor/major upgrades.`,
        });
      }
      if (/^http:\/\//i.test(ver)) {
        findings.push({
          code: 'SUPPLY_CHAIN_INSECURE_HTTP_DEP',
          severity: 'CRITICAL',
          filePath,
          line,
          target: name,
          detail: `Dependency "${name}" uses unencrypted http:// URL (${ver}).`,
        });
      }
    }
  }
  return { findings, packages };
}

function scanRequirementsTxt(text, filePath) {
  const findings = [];
  const packages = [];
  const lines = String(text || '').split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const lineNum = idx + 1;
    const stripped = rawLine.replace(/#.*$/, '').trim();
    if (!stripped || stripped.startsWith('-')) return;
    if (/^http:\/\//i.test(stripped)) {
      findings.push({
        code: 'SUPPLY_CHAIN_INSECURE_HTTP_DEP',
        severity: 'CRITICAL',
        filePath,
        line: lineNum,
        target: stripped.slice(0, 80),
        detail: 'Unencrypted http:// requirement URL detected.',
      });
      return;
    }

    const m = stripped.match(/^([A-Za-z0-9_.-]+)\s*(.*)$/);
    if (!m) return;
    const name = m[1];
    const spec = (m[2] || '').trim();
    packages.push({ ecosystem: 'pypi', name, version: spec, filePath, line: lineNum });

    const typo = findTyposquatMatch(name, POPULAR_PYPI);
    if (typo) {
      findings.push({
        code: 'SLOPSQUAT_PYPI_TYPOSQUAT',
        severity: 'CRITICAL',
        filePath,
        line: lineNum,
        target: name,
        detail: `PyPI package "${name}" is 1 edit away from "${typo}". High slopsquatting / typosquatting risk.`,
      });
    }
    if (SUSPICIOUS_AI_SUFFIX_RX.test(name)) {
      findings.push({
        code: 'SLOPSQUAT_AI_HALLUCINATED_PATTERN',
        severity: 'HIGH',
        filePath,
        line: lineNum,
        target: name,
        detail: `PyPI package "${name}" matches common AI-hallucinated helper naming patterns.`,
      });
    }
    if (!spec || spec.includes('*')) {
      findings.push({
        code: 'SUPPLY_CHAIN_UNPINNED_PYPI',
        severity: 'WARN',
        filePath,
        line: lineNum,
        target: name,
        detail: `PyPI requirement "${name}" is unpinned (missing ==x.y.z version lock).`,
      });
    }
  });

  return { findings, packages };
}

function scanMcpConfig(text, filePath) {
  const findings = [];
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {
      findings: [{ code: 'MCP_JSON_PARSE_ERROR', severity: 'HIGH', filePath, line: 1, target: path.basename(filePath), detail: 'Invalid JSON syntax in MCP configuration.' }],
      packages: [],
    };
  }

  const servers = parsed?.mcpServers || parsed?.servers || {};
  if (!servers || typeof servers !== 'object') return { findings, packages: [] };

  for (const [serverName, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const line = findLineNumber(text, `"${serverName}"`);
    const cmd = String(cfg.command || '').trim();
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
    const url = String(cfg.url || '').trim();

    // 1. Unpinned npx -y / uvx package execution
    if (/^(npx|pnpx|bunx|uvx)$/i.test(cmd)) {
      const pkgArg = args.find((a) => !a.startsWith('-') && a.trim().length > 0) || '';
      const hasExplicitPin = /@(?:[0-9]+\.[0-9]+|[0-9]+\.[0-9]+\.[0-9]+)/.test(pkgArg);
      if (pkgArg && (!hasExplicitPin || /@latest$/i.test(pkgArg))) {
        findings.push({
          code: 'MCP_UNPINNED_NPX_EXECUTION',
          severity: 'HIGH',
          filePath,
          line,
          target: `${serverName} (${pkgArg})`,
          detail: `MCP server "${serverName}" executes unpinned "${cmd} ${pkgArg}". Pin an exact @x.y.z version to prevent rug-pull updates.`,
        });
      }
    }

    // 2. Overly broad filesystem root arguments
    for (const a of args) {
      if (BROAD_ROOT_RX.test(a.trim())) {
        findings.push({
          code: 'MCP_BROAD_FILESYSTEM_ROOT',
          severity: 'CRITICAL',
          filePath,
          line,
          target: `${serverName} (${a})`,
          detail: `MCP server "${serverName}" exposes broad filesystem root "${a}". Restrict to a dedicated project subdirectory.`,
        });
      }
    }

    // 3. Plaintext hardcoded secrets in env or headers
    const secretBags = [cfg.env, cfg.headers];
    for (const bag of secretBags) {
      if (!bag || typeof bag !== 'object') continue;
      for (const [k, v] of Object.entries(bag)) {
        const val = String(v || '');
        if (SECRET_VALUE_RX.test(val) && !val.includes('${')) {
          findings.push({
            code: 'MCP_HARDCODED_SECRET',
            severity: 'CRITICAL',
            filePath,
            line: findLineNumber(text, k),
            target: `${serverName}.${k}`,
            detail: `Plaintext credential detected in MCP config key "${k}". Use environment variable interpolation instead of committing secrets.`,
          });
        }
      }
    }

    // 4. Unencrypted remote http:// MCP URL
    if (url && /^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(url)) {
      findings.push({
        code: 'MCP_INSECURE_HTTP_ENDPOINT',
        severity: 'HIGH',
        filePath,
        line: findLineNumber(text, url),
        target: serverName,
        detail: `Remote MCP server "${serverName}" uses unencrypted http:// transport (${url}). Switch to https://.`,
      });
    }
  }

  return { findings, packages: [] };
}

function scanFileContent(filePath, content) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  if (base === 'package.json') return scanPackageJson(content, filePath);
  if (base === 'requirements.txt') return scanRequirementsTxt(content, filePath);
  if (base === 'mcp.json' || base === 'claude_desktop_config.json' || base.endsWith('.mcp.json')) {
    return scanMcpConfig(content, filePath);
  }
  return { findings: [], packages: [] };
}

function walkWorkspaceFiles(rootDir, maxDepth = 3, currentDepth = 0, out = []) {
  if (!rootDir || currentDepth > maxDepth || !fs.existsSync(rootDir)) return out;
  let entries = [];
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === 'dist' || ent.name === 'venv' || ent.name === '.venv') continue;
    const full = path.join(rootDir, ent.name);
    if (ent.isDirectory()) {
      walkWorkspaceFiles(full, maxDepth, currentDepth + 1, out);
    } else if (ent.isFile() && isSupportedFile(full)) {
      out.push(full);
    }
  }
  return out;
}

function scanWorkspace(rootDir) {
  const files = walkWorkspaceFiles(rootDir);
  const findings = [];
  const packages = [];
  for (const fp of files) {
    try {
      const text = fs.readFileSync(fp, 'utf8');
      const res = scanFileContent(fp, text);
      findings.push(...res.findings);
      packages.push(...res.packages);
    } catch {}
  }
  return summarizeAudit(files, findings, packages);
}

function summarizeAudit(scannedFiles, findings, packages) {
  return {
    scannedFiles,
    packages,
    findings,
    metrics: {
      criticalCount: findings.filter((f) => f.severity === 'CRITICAL').length,
      highCount: findings.filter((f) => f.severity === 'HIGH').length,
      warnCount: findings.filter((f) => f.severity === 'WARN').length,
      packageCount: packages.length,
    },
  };
}

async function callGatewayTool(gatewayUrl, bearerKey, toolName, args, fetchImpl) {
  const headers = { 'Content-Type': 'application/json' };
  if (bearerKey && String(bearerKey).trim()) {
    headers.Authorization = `Bearer ${String(bearerKey).trim()}`;
  }
  const res = await fetchImpl(gatewayUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: `ext-${toolName}`,
      method: 'tools/call',
      params: { name: toolName, arguments: args },
    }),
  });
  let payload = null;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }
  if (res.status === 429) {
    const err = new Error(
      payload?.error?.message ||
        'Hosted request limit reached. Check the current allowance before retrying.',
    );
    err.quotaExceeded = true;
    err.httpStatus = 429;
    err.upgradeUrl = payload?.error?.data?.upgradeUrl || CREEM_STARTER_PASS_9_URL;
    throw err;
  }
  if (!res.ok) {
    throw new Error(`Hosted gateway HTTP ${res.status}`);
  }
  const remainingRaw = res.headers?.get?.('x-ratelimit-remaining');
  const tier = res.headers?.get?.('x-plan-tier') || (bearerKey ? 'pro' : 'free-daily');
  const remaining = remainingRaw !== null && remainingRaw !== undefined && remainingRaw !== '' ? Number(remainingRaw) : null;
  const txt = payload?.result?.content?.[0]?.text || '';
  let data = null;
  try {
    data = txt ? JSON.parse(txt) : payload?.result || null;
  } catch {
    data = null;
  }
  return { data, remaining, tier };
}

function dedupePackagesMinimal(packages, ecosystem) {
  const seen = new Set();
  const out = [];
  for (const p of packages || []) {
    if (!p || p.ecosystem !== ecosystem || !p.name) continue;
    const cleanName = String(p.name).trim();
    if (!cleanName || seen.has(cleanName)) continue;
    seen.add(cleanName);
    const ver = p.version ? String(p.version).replace(/^[\^~>=<=\s]+/, '').trim() : '';
    out.push(ver ? { name: cleanName, version: ver } : { name: cleanName });
    if (out.length >= 25) break;
  }
  return out;
}

async function verifyPackagesLiveDetailed(
  packages,
  bearerKey = '',
  { fetchImpl = fetch, gatewayUrl = HOSTED_GATEWAY_MCP_URL, includeOsv = true } = {},
) {
  const npmPkgs = dedupePackagesMinimal(packages, 'npm');
  const pypiPkgs = dedupePackagesMinimal(packages, 'pypi');
  const liveFindings = [];
  let remaining = null;
  let tier = bearerKey ? 'pro' : 'free-daily';

  for (const [ecosystem, minimalPkgs] of [
    ['npm', npmPkgs],
    ['pypi', pypiPkgs],
  ]) {
    if (minimalPkgs.length === 0) continue;
    const regRes = await callGatewayTool(
      gatewayUrl,
      bearerKey,
      'registry-existence-age-batch',
      { ecosystem, packages: minimalPkgs },
      fetchImpl,
    );
    if (regRes.remaining !== null) remaining = regRes.remaining;
    tier = regRes.tier || tier;

    const results = Array.isArray(regRes.data?.results) ? regRes.data.results : [];
    for (const item of results) {
      const pkgName = item.package || item.name;
      if (!pkgName) continue;
      if (item.exists === false) {
        const refPkg = packages.find((p) => p.ecosystem === ecosystem && p.name === pkgName);
        liveFindings.push({
          code: 'SLOPSQUAT_PHANTOM_404',
          severity: 'CRITICAL',
          filePath: refPkg?.filePath || '',
          line: refPkg?.line || 1,
          target: `${ecosystem}:${pkgName}`,
          detail: `LIVE REGISTRY CHECK: "${pkgName}" returned 404 Not Found on ${ecosystem}. Possible AI-hallucinated phantom package!`,
        });
      } else if (typeof item.ageDays === 'number' && item.ageDays < 30) {
        const refPkg = packages.find((p) => p.ecosystem === ecosystem && p.name === pkgName);
        liveFindings.push({
          code: 'SLOPSQUAT_NEWLY_PUBLISHED_RISK',
          severity: 'HIGH',
          filePath: refPkg?.filePath || '',
          line: refPkg?.line || 1,
          target: `${ecosystem}:${pkgName}`,
          detail: `LIVE REGISTRY CHECK: "${pkgName}" is only ${item.ageDays} days old on ${ecosystem}. Verify publisher authenticity.`,
        });
      }
    }

    if (includeOsv && (remaining === null || remaining > 0)) {
      try {
        const osvRes = await callGatewayTool(
          gatewayUrl,
          bearerKey,
          'osv-cve-query',
          { ecosystem, packages: minimalPkgs },
          fetchImpl,
        );
        if (osvRes.remaining !== null) remaining = osvRes.remaining;
        tier = osvRes.tier || tier;
        const osvResults = Array.isArray(osvRes.data?.results) ? osvRes.data.results : [];
        for (const item of osvResults) {
          const vulns = Array.isArray(item.vulns)
            ? item.vulns
            : Array.isArray(item.vulnerabilities)
              ? item.vulnerabilities
              : [];
          if (vulns.length === 0) continue;
          const pkgName = item.package || item.name;
          const refPkg = packages.find((p) => p.ecosystem === ecosystem && p.name === pkgName);
          const ids = vulns
            .slice(0, 3)
            .map((v) => (typeof v === 'string' ? v : v.id || 'OSV'))
            .join(', ');
          liveFindings.push({
            code: 'SLOPSQUAT_LIVE_OSV_CVE',
            severity: 'HIGH',
            filePath: refPkg?.filePath || '',
            line: refPkg?.line || 1,
            target: `${ecosystem}:${pkgName}`,
            detail: `LIVE OSV.dev CHECK: "${pkgName}" has ${vulns.length} known vulnerability advisory (${ids}). Upgrade version immediately.`,
          });
        }
      } catch (err) {
        if (err?.quotaExceeded) {
          remaining = 0;
        }
      }
    }
  }

  return {
    findings: liveFindings,
    remaining,
    tier,
    checkedCount: npmPkgs.length + pypiPkgs.length,
  };
}

async function verifyPackagesWithHostedGateway(packages, bearerKey = '', options = {}) {
  const res = await verifyPackagesLiveDetailed(packages, bearerKey, { includeOsv: false, ...options });
  return res.findings;
}

function buildSarifReport(audit, rootDir = '') {
  const results = (audit.findings || []).map((f) => ({
    ruleId: f.code,
    level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
    message: { text: `${f.target}: ${f.detail}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: rootDir && f.filePath ? path.relative(rootDir, f.filePath).replace(/\\/g, '/') : f.filePath || 'workspace' },
          region: { startLine: Math.max(1, Number(f.line || 1)) },
        },
      },
    ],
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AI SlopSquat & MCP Config Guard',
            version: '1.0.4',
            informationUri: 'https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat',
          },
        },
        results,
      },
    ],
  };
}

function buildMarkdownPrReport(audit) {
  const m = audit.metrics;
  const rows = (audit.findings || []).map(
    (f) => `| ${f.severity} | \`${f.code}\` | \`${f.target}\` | ${path.basename(f.filePath || 'workspace')}:${f.line || 1} | ${f.detail} |`,
  );
  return [
    '# AI SlopSquat & MCP Config Security Report',
    '',
    `- **Scanned Files**: ${audit.scannedFiles.length}`,
    `- **Packages Audited**: ${m.packageCount}`,
    `- **Findings**: ${m.criticalCount} CRITICAL | ${m.highCount} HIGH | ${m.warnCount} WARN`,
    '',
    rows.length === 0
      ? 'No phantom package or MCP configuration risks detected.'
      : ['| Severity | Rule | Target | Location | Detail |', '| :--- | :--- | :--- | :--- | :--- |', ...rows].join('\n'),
    '',
    '---',
    '- **Web Security Audit**: https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat',
    '- **Developer Toolkits**: https://tryouraitools.com/kit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat',
    '- **EU E-Invoice 2027 Sandbox**: https://einvoice-api.tryouraitools.com/de-erechnung-2027/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat',
    '',
  ].join('\n');
}

module.exports = {
  HOSTED_GATEWAY_MCP_URL,
  CREEM_STARTER_PASS_9_URL,
  CREEM_PRO_MONTHLY_URL,
  CREEM_PRO_ANNUAL_URL,
  KEY_CLAIM_URL,
  KEY_CLAIM_API_URL,
  MANAGER_EXPENSE_NOTE,
  extractCheckoutId,
  claimKeyFromCheckoutId,
  isSupportedFile,
  scanFileContent,
  scanWorkspace,
  summarizeAudit,
  verifyPackagesLiveDetailed,
  verifyPackagesWithHostedGateway,
  buildSarifReport,
  buildMarkdownPrReport,
};
