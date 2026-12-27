'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {
  CREEM_PRO_MONTHLY_URL,
  HOSTED_GATEWAY_MCP_URL,
  KEY_CLAIM_URL,
  buildMarkdownPrReport,
  buildSarifReport,
  scanWorkspace,
  summarizeAudit,
  verifyPackagesWithHostedGateway,
} = require('./scanner');

function parseCliArgs(argv) {
  const opts = {
    dir: '.',
    live: false,
    sarif: '',
    failOnCritical: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dir' && argv[i + 1]) {
      opts.dir = argv[i + 1];
      i += 1;
    } else if (arg === '--live') {
      opts.live = true;
    } else if (arg === '--sarif' && argv[i + 1]) {
      opts.sarif = argv[i + 1];
      i += 1;
    } else if (arg === '--fail-on-critical') {
      opts.failOnCritical = true;
    }
  }
  return opts;
}

function resolveSafeSarifPath(rootDir, rawSarifPath) {
  const clean = String(rawSarifPath || '').trim();
  if (!clean) return '';
  const resolvedRoot = path.resolve(rootDir);
  const candidate = path.resolve(resolvedRoot, clean);
  if (candidate !== resolvedRoot && !candidate.startsWith(resolvedRoot + path.sep)) {
    throw new Error('sarif-output path must stay inside the target workspace directory.');
  }
  return candidate;
}

function writeGithubOutputs(outputPath, values) {
  if (!outputPath) return;
  const lines = Object.entries(values).map(([k, v]) => `${k}=${String(v ?? '').replace(/\r?\n/g, ' ')}`);
  fs.appendFileSync(outputPath, lines.join('\n') + '\n', 'utf8');
}

function buildCiSummary(audit, { liveUsed = false, sarifPath = '' } = {}) {
  const baseMd = buildMarkdownPrReport(audit);
  const lines = [
    baseMd.trimEnd(),
    '',
    `- **Live Registry Mode**: ${liveUsed ? `Enabled (\`${HOSTED_GATEWAY_MCP_URL}\`)` : 'Local Static Scan (set `live-check: "true"` for live npm/PyPI 404 & 30-day age audit)'}`,
  ];
  if (sarifPath) {
    lines.push(`- **SARIF 2.1.0 Report**: \`${sarifPath}\``);
  }
  lines.push(
    '',
    '### Team CI Quotas & Instant Activation (Creem Direct, Zero Auto-Renewal Options)',
    `- **30-Day Solo Pass ($9 one-time, 1,000 live checks, zero auto-renew)**: [Get $9 Solo Pass](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx)`,
    `- **90-Day Team Project Pass ($49 one-time, up to 5 devs, 15,000 checks, single VAT receipt)**: [Get $49 Team Pass](https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce)`,
    `- **Starter Pro ($19/mo, 1,000 live checks/mo, cancel anytime)**: [Subscribe via Creem](${CREEM_PRO_MONTHLY_URL})`,
    `- **Instant Bearer Key Claim**: [Claim Key from Checkout ID](${KEY_CLAIM_URL})`,
    '',
  );
  return lines.join('\n');
}

async function runCli({
  dir = '.',
  live = false,
  sarif = '',
  failOnCritical = false,
  proKey = process.env.INPUT_PRO_KEY || process.env.SLOPSQUAT_API_KEY || '',
  stepSummaryPath = process.env.GITHUB_STEP_SUMMARY || '',
  githubOutputPath = process.env.GITHUB_OUTPUT || '',
  fetchImpl = fetch,
} = {}) {
  const rootDir = path.resolve(String(dir || '.'));
  let audit = scanWorkspace(rootDir);
  let liveUsed = false;

  if (live && audit.packages.length > 0) {
    try {
      const liveFindings = await verifyPackagesWithHostedGateway(audit.packages, proKey, { fetchImpl });
      audit = summarizeAudit(audit.scannedFiles, [...audit.findings, ...liveFindings], audit.packages);
      liveUsed = true;
    } catch (err) {
      console.warn(`[WARN] Hosted MCP live check skipped: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  let writtenSarif = '';
  if (sarif) {
    const targetSarif = resolveSafeSarifPath(rootDir, sarif);
    fs.mkdirSync(path.dirname(targetSarif), { recursive: true });
    fs.writeFileSync(targetSarif, JSON.stringify(buildSarifReport(audit, rootDir), null, 2), 'utf8');
    writtenSarif = targetSarif;
  }

  const summaryMd = buildCiSummary(audit, { liveUsed, sarifPath: writtenSarif });
  if (stepSummaryPath) {
    fs.appendFileSync(stepSummaryPath, summaryMd + '\n', 'utf8');
  }

  writeGithubOutputs(githubOutputPath, {
    files_scanned: audit.scannedFiles.length,
    packages_audited: audit.metrics.packageCount,
    critical_count: audit.metrics.criticalCount,
    high_count: audit.metrics.highCount,
    warn_count: audit.metrics.warnCount,
    sarif_path: writtenSarif,
  });

  console.log(
    `AI SlopSquat & MCP Guard: ${audit.scannedFiles.length} file(s), ${audit.metrics.packageCount} pkg(s) | ${audit.metrics.criticalCount} CRIT / ${audit.metrics.highCount} HIGH / ${audit.metrics.warnCount} WARN`,
  );
  console.log(`Hosted MCP Gateway: ${HOSTED_GATEWAY_MCP_URL} | Claim Pro Key: ${KEY_CLAIM_URL}`);

  const ok = !(Boolean(failOnCritical) && audit.metrics.criticalCount > 0);
  return { ok, audit, liveUsed, writtenSarif, summaryMd };
}

if (require.main === module) {
  const opts = parseCliArgs(process.argv.slice(2));
  runCli(opts)
    .then((res) => {
      if (!res.ok) process.exitCode = 1;
    })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    });
}

module.exports = {
  buildCiSummary,
  parseCliArgs,
  resolveSafeSarifPath,
  runCli,
  writeGithubOutputs,
};
