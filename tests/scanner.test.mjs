import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  CREEM_PRO_MONTHLY_URL,
  CREEM_STARTER_PASS_9_URL,
  MANAGER_EXPENSE_NOTE,
  buildMarkdownPrReport,
  buildSarifReport,
  claimKeyFromCheckoutId,
  extractCheckoutId,
  scanFileContent,
  summarizeAudit,
  verifyPackagesLiveDetailed,
  verifyPackagesWithHostedGateway,
} = require('../src/scanner.js');
const { runCli, resolveSafeSarifPath } = require('../src/cli.js');

test('scanFileContent catches npm/PyPI slopsquat typosquats, AI-hallucinated suffixes, wildcards, and http:// URLs', () => {
  const pkgJson = JSON.stringify(
    {
      dependencies: {
        lodsh: '^4.17.21',
        'stripe-gpt-helper': 'latest',
        'raw-lib': 'http://evil.example.com/pkg.tgz',
        axios: '^1.7.0',
      },
    },
    null,
    2,
  );
  const npmRes = scanFileContent('package.json', pkgJson);
  const npmCodes = npmRes.findings.map((f) => f.code);
  assert.ok(npmCodes.includes('SLOPSQUAT_NPM_TYPOSQUAT'));
  assert.ok(npmCodes.includes('SLOPSQUAT_AI_HALLUCINATED_PATTERN'));
  assert.ok(npmCodes.includes('SUPPLY_CHAIN_UNPINNED_WILDCARD'));
  assert.ok(npmCodes.includes('SUPPLY_CHAIN_INSECURE_HTTP_DEP'));

  const reqTxt = ['reqeusts==2.32.0', 'openai-auto-wrapper', 'pydantic'].join('\n');
  const pyRes = scanFileContent('requirements.txt', reqTxt);
  const pyCodes = pyRes.findings.map((f) => f.code);
  assert.ok(pyCodes.includes('SLOPSQUAT_PYPI_TYPOSQUAT'));
  assert.ok(pyCodes.includes('SLOPSQUAT_AI_HALLUCINATED_PATTERN'));
  assert.ok(pyCodes.includes('SUPPLY_CHAIN_UNPINNED_PYPI'));
});

test('scanFileContent catches MCP config risks: hardcoded secrets, unpinned npx -y, root fs, and http:// remote URL', () => {
  const mcpJson = JSON.stringify(
    {
      mcpServers: {
        fs: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
        remote: {
          url: 'http://mcp.insecure.example/mcp',
          headers: { Authorization: 'sk-proj-1234567890abcdef1234567890' },
        },
      },
    },
    null,
    2,
  );
  const res = scanFileContent('.cursor/mcp.json', mcpJson);
  const codes = res.findings.map((f) => f.code);
  assert.ok(codes.includes('MCP_UNPINNED_NPX_EXECUTION'));
  assert.ok(codes.includes('MCP_BROAD_FILESYSTEM_ROOT'));
  assert.ok(codes.includes('MCP_HARDCODED_SECRET'));
  assert.ok(codes.includes('MCP_INSECURE_HTTP_ENDPOINT'));
});

test('verifyPackagesWithHostedGateway flags live 404 phantom packages and builds valid SARIF 2.1.0 + PR Markdown', async () => {
  const mockFetch = async () =>
    new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 'ext-npm',
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                results: [
                  { package: 'phantom-ai-sdk', exists: false },
                  { package: 'fresh-helper', exists: true, ageDays: 4 },
                ],
              }),
            },
          ],
        },
      }),
      { status: 200 },
    );

  const liveFindings = await verifyPackagesWithHostedGateway(
    [
      { ecosystem: 'npm', name: 'phantom-ai-sdk', filePath: 'package.json', line: 4 },
      { ecosystem: 'npm', name: 'fresh-helper', filePath: 'package.json', line: 5 },
    ],
    'hmg_test_key',
    { fetchImpl: mockFetch },
  );
  assert.equal(liveFindings.length, 2);
  assert.equal(liveFindings[0].code, 'SLOPSQUAT_PHANTOM_404');
  assert.equal(liveFindings[1].code, 'SLOPSQUAT_NEWLY_PUBLISHED_RISK');

  const audit = summarizeAudit(['package.json'], liveFindings, [{ ecosystem: 'npm', name: 'phantom-ai-sdk' }]);
  const sarif = buildSarifReport(audit);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 2);
  const md = buildMarkdownPrReport(audit);
  assert.ok(md.includes('SLOPSQUAT_PHANTOM_404'));
  assert.ok(md.includes('utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat'));
  assert.ok(CREEM_PRO_MONTHLY_URL.includes('https://www.creem.io/product/'));
});

test('package.json manifest and README are valid for Open VSX & VS Code Marketplace (Track B only, zero secrets)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, '..', 'package.json'), 'utf8'));
  assert.equal(pkg.publisher, 'flyinghippo');
  assert.equal(pkg.name, 'ai-slopsquat-mcp-guard');
  assert.equal(pkg.version, '1.0.8');
  assert.ok(pkg.homepage.includes('utm_campaign=exp004_slopsquat'));
  assert.ok(Array.isArray(pkg.contributes.commands) && pkg.contributes.commands.length === 6);
  assert.ok(MANAGER_EXPENSE_NOTE.includes('PDF/VAT receipt via Creem'));

  const readme = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'README.md'), 'utf8');
  assert.ok(readme.includes('PDF/VAT receipt via Creem'));
  assert.ok(readme.includes('prod_34dKCEf27Tx4xWTisGufUx'));
  assert.ok(!readme.includes('prod_4jslo9QjLAJehF1jED0zLv'));
  assert.ok(readme.includes(CREEM_PRO_MONTHLY_URL));
  assert.ok(readme.includes('tryouraitools.com/kit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat'));
  assert.ok(readme.includes('einvoice-api.tryouraitools.com/de-erechnung-2027/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat'));
  assert.ok(CREEM_STARTER_PASS_9_URL.includes('prod_34dKCEf27Tx4xWTisGufUx'));
  const redlineRx = new RegExp(['perm' + 'anent', 'life' + 'time', 'for' + 'ever', ['useaitools', 'me'].join('\\.'), '\\u2014'].join('|'), 'i');
  assert.equal(redlineRx.test(readme), false);
});

test('verifyPackagesLiveDetailed sends only minimal {name,version} objects, catches OSV CVEs, and surfaces 429 quotaExceeded cleanly', async () => {
  const sentBodies = [];
  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    sentBodies.push(body);
    if (body.params.name === 'registry-existence-age-batch') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { content: [{ type: 'text', text: JSON.stringify({ results: [{ package: 'ghost-pkg', exists: false }] }) }] },
        }),
        { status: 200, headers: { 'x-ratelimit-remaining': '4', 'x-plan-tier': 'free-daily' } },
      );
    }
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id: body.id,
        result: { content: [{ type: 'text', text: JSON.stringify({ results: [{ package: 'lodash', vulns: [{ id: 'GHSA-1234' }] }] }) }] },
      }),
      { status: 200, headers: { 'x-ratelimit-remaining': '3', 'x-plan-tier': 'free-daily' } },
    );
  };

  const res = await verifyPackagesLiveDetailed(
    [
      { ecosystem: 'npm', name: 'ghost-pkg', version: '^1.0.0', filePath: '/secret/path/package.json', line: 3 },
      { ecosystem: 'npm', name: 'lodash', version: '4.17.15', filePath: '/secret/path/package.json', line: 4 },
    ],
    '',
    { fetchImpl: mockFetch, includeOsv: true },
  );
  assert.equal(res.remaining, 3);
  assert.equal(res.tier, 'free-daily');
  assert.equal(res.findings.length, 2);
  assert.equal(res.findings[0].code, 'SLOPSQUAT_PHANTOM_404');
  assert.equal(res.findings[1].code, 'SLOPSQUAT_LIVE_OSV_CVE');
  assert.equal(JSON.stringify(sentBodies).includes('/secret/path'), false);
  assert.deepEqual(sentBodies[0].params.arguments.packages[0], { name: 'ghost-pkg', version: '1.0.0' });

  await assert.rejects(
    () =>
      verifyPackagesLiveDetailed([{ ecosystem: 'npm', name: 'lodash', version: '4.17.21' }], '', {
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 'ext',
              error: { code: -32029, message: 'Daily free trial quota reached', data: { upgradeUrl: CREEM_STARTER_PASS_9_URL } },
            }),
            { status: 429 },
          ),
      }),
    (err) => Boolean(err.quotaExceeded && err.httpStatus === 429 && err.upgradeUrl.includes('prod_34dKCEf27Tx4xWTisGufUx')),
  );
});

test('extractCheckoutId and claimKeyFromCheckoutId support 1-step in-IDE activation from raw ch_ ID or URL', async () => {
  assert.equal(extractCheckoutId('ch_annual_49_abc123'), 'ch_annual_49_abc123');
  assert.equal(
    extractCheckoutId('https://slopsquat-api.tryouraitools.com/claim?checkout_id=ch_url_7890'),
    'ch_url_7890',
  );
  assert.equal(extractCheckoutId('https://www.creem.io/checkout/prod_4jslo9QjLAJehF1jED0zLv/ch_path_5555'), 'ch_path_5555');
  assert.equal(extractCheckoutId('hmg_live_existing_key'), null);

  const claimed = await claimKeyFromCheckoutId('ch_annual_49_abc123', {
    fetchImpl: async (url, init) => {
      assert.ok(String(url).endsWith('/v1/keys/claim'));
      assert.equal(JSON.parse(init.body).checkout_id, 'ch_annual_49_abc123');
      return new Response(
        JSON.stringify({ ok: true, apiKey: 'hmg_ck_test_999', tier: 'pro', monthlyQuota: 10000 }),
        { status: 200 },
      );
    },
  });
  assert.equal(claimed.ok, true);
  assert.equal(claimed.apiKey, 'hmg_ck_test_999');
  assert.equal(claimed.tier, 'pro');
  assert.equal(claimed.monthlyQuota, 10000);

  await assert.rejects(
    () =>
      claimKeyFromCheckoutId('ch_unpaid_123456', {
        fetchImpl: async () => new Response(JSON.stringify({ ok: false, error: 'CHECKOUT_NOT_PAID' }), { status: 402 }),
      }),
    /CHECKOUT_NOT_PAID/,
  );
});

test('GitHub Action CLI writes SARIF, Job Summary, outputs, and blocks path traversal (Track B only)', async () => {
  fs.mkdirSync('E:\\Temp', { recursive: true });
  const tmpDir = fs.mkdtempSync('E:\\Temp\\slopsquat-cli-');
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ name: 'demo', dependencies: { axois: '^1.0.0' } }),
    );
    const summaryPath = path.join(tmpDir, 'summary.md');
    const outputPath = path.join(tmpDir, 'output.txt');

    assert.throws(() => resolveSafeSarifPath(tmpDir, '../../outside.sarif'), /inside the target workspace/);

    const res = await runCli({
      dir: tmpDir,
      live: false,
      sarif: '.slopsquat-guard/report.sarif.json',
      failOnCritical: true,
      stepSummaryPath: summaryPath,
      githubOutputPath: outputPath,
    });

    assert.equal(res.ok, false);
    assert.ok(fs.existsSync(res.writtenSarif));
    const summary = fs.readFileSync(summaryPath, 'utf8');
    const outputs = fs.readFileSync(outputPath, 'utf8');
    assert.match(summary, /prod_6NCTbAQpNbz0gJk1asA9P1/);
    assert.doesNotMatch(summary, /prod_4jslo9QjLAJehF1jED0zLv/);
    assert.match(summary, /prod_1CENIyBiLdpYRZkObnGTce/);
    assert.match(outputs, /critical_count=1/);

    const root = path.resolve(import.meta.dirname, '..');
    const redlineRx = new RegExp(
      ['perm' + 'anent', 'life' + 'time', 'for' + 'ever', ['useaitools', 'me'].join('\\.'), ['g', 'mail'].join('') + '\\.com', '\\u2014'].join('|'),
      'i',
    );
    for (const rel of ['action.yml', 'src/cli.js', 'README.md']) {
      const txt = fs.readFileSync(path.join(root, rel), 'utf8');
      assert.equal(redlineRx.test(txt), false, `Redline hit in ${rel}`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('do not advertise the disputed VB1 annual SKU on any plugin sales surface', () => {
  const root = path.resolve(import.meta.dirname, '..');
  for (const file of ['action.yml', 'README.md', 'src/extension.js', 'src/scanner.js', 'src/cli.js', 'package.json']) {
    const text = fs.readFileSync(path.join(root, file), 'utf8');
    assert.doesNotMatch(text, /prod_4jslo9QjLAJehF1jED0zLv|annual pro|\$49\s*\/\s*(yr|year)/i, file);
  }
  const ide = fs.readFileSync(path.join(root, 'src/extension.js'), 'utf8');
  assert.ok(ide.includes('prod_1CENIyBiLdpYRZkObnGTce'));
  assert.ok(ide.includes('slopsquatMcpGuard.activateKey'));
});
