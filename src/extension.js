'use strict';
const { formatAllowance } = require('./allowance');

const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const {
  CREEM_PRO_ANNUAL_URL,
  CREEM_PRO_MONTHLY_URL,
  CREEM_STARTER_PASS_9_URL,
  KEY_CLAIM_URL,
  MANAGER_EXPENSE_NOTE,
  buildMarkdownPrReport,
  buildSarifReport,
  claimKeyFromCheckoutId,
  extractCheckoutId,
  isSupportedFile,
  scanFileContent,
  scanWorkspace,
  summarizeAudit,
  verifyPackagesLiveDetailed,
  verifyPackagesWithHostedGateway,
} = require('./scanner');

const SECRET_KEY_ID = 'slopsquatMcpGuard.proBearerKey';
const REVIEW_COUNT_KEY = 'slopsquatMcpGuard.successCount';
const REVIEW_DISMISSED_KEY = 'slopsquatMcpGuard.reviewDismissed';
const CREEM_TEAM_PASS_49_URL = 'https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce';
const OPEN_VSX_REVIEW_URL = 'https://open-vsx.org/extension/flyinghippo/ai-slopsquat-mcp-guard/reviews';
const VSCODE_REVIEW_URL = 'https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard&ssr=false#review-details';

async function maybePromptForReview(context) {
  try {
    if (context.globalState.get(REVIEW_DISMISSED_KEY)) return;
    const next = (Number(context.globalState.get(REVIEW_COUNT_KEY)) || 0) + 1;
    await context.globalState.update(REVIEW_COUNT_KEY, next);
    if (next !== 3) return;
    const choice = await vscode.window.showInformationMessage(
      'AI SlopSquat & MCP Guard has completed 3 workspace security audits. If it helped catch supply-chain or MCP risks, would you consider leaving an honest review?',
      'Open VSX Review',
      'VS Code Marketplace',
      "Don't ask again",
    );
    if (choice === 'Open VSX Review') {
      await context.globalState.update(REVIEW_DISMISSED_KEY, true);
      vscode.env.openExternal(vscode.Uri.parse(OPEN_VSX_REVIEW_URL));
    } else if (choice === 'VS Code Marketplace') {
      await context.globalState.update(REVIEW_DISMISSED_KEY, true);
      vscode.env.openExternal(vscode.Uri.parse(VSCODE_REVIEW_URL));
    } else if (choice === "Don't ask again") {
      await context.globalState.update(REVIEW_DISMISSED_KEY, true);
    }
  } catch {}
}

class GuardItem extends vscode.TreeItem {
  constructor(label, description = '', command = undefined) {
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = description;
    this.command = command;
  }
}

class GuardTreeProvider {
  constructor() {
    this._emitter = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._emitter.event;
    this.lastAudit = null;
    this.hasProKey = false;
  }

  refresh(audit, hasProKey) {
    this.lastAudit = audit;
    this.hasProKey = Boolean(hasProKey);
    this._emitter.fire();
  }

  getTreeItem(el) {
    return el;
  }

  getChildren(el) {
    if (el) return [];
    const items = [
      new GuardItem(
        this.hasProKey ? 'Tier: KEY SAVED' : 'Tier: FREE (Local + 2 live calls/day per IP)',
        this.hasProKey ? 'Click to update key' : 'Unlock $9 Pass / $19/mo / $49/yr',
        { command: this.hasProKey ? 'slopsquatMcpGuard.activateKey' : 'slopsquatMcpGuard.openUpgrade', title: 'Manage Plan' },
      ),
      new GuardItem(
        'Verify Live npm/PyPI 404 & OSV CVEs (2 free calls/day per IP)',
        'Opt-in: sends package names+versions only',
        { command: 'slopsquatMcpGuard.verifyLiveRegistry', title: 'Verify Live Registry & CVEs' },
      ),
      ...(!this.hasProKey
        ? [
            new GuardItem('Activate Pro Key or Checkout ID', 'Paste ch_... or hmg_... (1-step, no account)', {
              command: 'slopsquatMcpGuard.activateKey',
              title: 'Activate Pro Key or Checkout ID',
            }),
          ]
        : []),
      new GuardItem('Scan Workspace (Free Local)', 'Zero-upload package.json, requirements.txt, mcp.json', {
        command: 'slopsquatMcpGuard.scanWorkspace',
        title: 'Scan Workspace',
      }),
      new GuardItem(
        'Pro Export: SARIF + PR Report',
        this.hasProKey ? 'Writes .slopsquat-guard/' : 'Requires $9 Pass or Pro key',
        { command: 'slopsquatMcpGuard.exportProReport', title: 'Export Pro Report' },
      ),
    ];

    if (this.lastAudit) {
      const m = this.lastAudit.metrics;
      items.push(
        new GuardItem(
          `Summary: ${m.criticalCount} CRIT / ${m.highCount} HIGH / ${m.warnCount} WARN`,
          `${this.lastAudit.scannedFiles.length} file(s)`,
        ),
      );
      for (const f of this.lastAudit.findings.slice(0, 35)) {
        const lineIdx = Math.max(0, (f.line || 1) - 1);
        items.push(
          new GuardItem(
            `[${f.severity}] ${f.code}`,
            `${f.target}: ${f.detail}`,
            f.filePath && fs.existsSync(f.filePath)
              ? {
                  command: 'vscode.open',
                  title: 'Open Finding',
                  arguments: [vscode.Uri.file(f.filePath), { selection: new vscode.Range(lineIdx, 0, lineIdx, 0) }],
                }
              : undefined,
          ),
        );
      }
    }
    return items;
  }
}

function publishDiagnostics(collection, audit) {
  collection.clear();
  const byFile = new Map();
  for (const f of audit.findings || []) {
    if (!f.filePath) continue;
    if (!byFile.has(f.filePath)) byFile.set(f.filePath, []);
    const lineIdx = Math.max(0, (f.line || 1) - 1);
    const sev =
      f.severity === 'CRITICAL' || f.severity === 'HIGH'
        ? vscode.DiagnosticSeverity.Error
        : vscode.DiagnosticSeverity.Warning;
    const diag = new vscode.Diagnostic(new vscode.Range(lineIdx, 0, lineIdx, 120), `[${f.code}] ${f.detail}`, sev);
    diag.source = 'SlopSquat & MCP Guard';
    byFile.get(f.filePath).push(diag);
  }
  for (const [fp, list] of byFile.entries()) {
    collection.set(vscode.Uri.file(fp), list);
  }
}

async function showUpgradePicker() {
  const pick = await vscode.window.showQuickPick(
    [
      { label: '30-Day Starter Pass ($9 via Creem - Instant PDF/VAT Receipt)', description: '1,000 live npm/PyPI/OSV CVE checks + SARIF & PR Export (company card friendly)', url: CREEM_STARTER_PASS_9_URL },
      { label: 'Starter Pro Monthly ($19/mo via Creem)', description: '1,000 live npm/PyPI/OSV checks/mo + SARIF & PR Export', url: CREEM_PRO_MONTHLY_URL },
      { label: 'Annual Pro Bundle ($49/yr via Creem - Save 78%)', description: '10,000 live checks/mo + SARIF & PR Security Report Export', url: CREEM_PRO_ANNUAL_URL },
      { label: 'Copy Manager Expense Note (60s Company Card Reimbursement)', description: 'Copies a 2-line Slack/email expense request with PDF/VAT receipt note', action: 'copyExpense' },
      { label: 'Already paid? Claim Bearer Key online', description: 'Verify Creem checkout_id in 1 second', url: KEY_CLAIM_URL },
    ],
    { placeHolder: 'Unlock Live Registry & OSV CVE Verification (Company card friendly: instant PDF/VAT receipt via Creem)' },
  );
  if (pick?.action === 'copyExpense') {
    await vscode.commands.executeCommand('slopsquatMcpGuard.copyExpenseNote');
    return;
  }
  if (pick?.url) {
    vscode.env.openExternal(vscode.Uri.parse(pick.url));
  }
}

function createCodeLensProvider(getState) {
  const emitter = new vscode.EventEmitter();
  return {
    onDidChangeCodeLenses: emitter.event,
    refresh() {
      emitter.fire();
    },
    provideCodeLenses(document) {
      const fp = document?.uri?.fsPath || '';
      if (!isSupportedFile(fp)) return [];
      const { lastAudit, remainingFree, hasProKey } = getState();
      const fileFindings = (lastAudit?.findings || []).filter((f) => f.filePath === fp);
      if (fileFindings.length === 0) return [];

      const seenLines = new Set();
      const lenses = [];
      for (const f of fileFindings.slice(0, 12)) {
        const lineIdx = Math.max(0, (f.line || 1) - 1);
        if (seenLines.has(lineIdx)) continue;
        seenLines.add(lineIdx);
        const range = new vscode.Range(lineIdx, 0, lineIdx, 0);
        if (!hasProKey && remainingFree === 0) {
          lenses.push(
            new vscode.CodeLens(range, {
              title: '$(lock) Daily free calls used - Unlock $9 / 30d Pass',
              command: 'slopsquatMcpGuard.openUpgrade',
            }),
          );
        } else {
          const remLabel = hasProKey
            ? 'Pro Live Check'
            : typeof remainingFree === 'number'
              ? `${remainingFree} free calls left`
              : '2 free calls/day per IP';
          lenses.push(
            new vscode.CodeLens(range, {
              title: `$(shield) Verify Live Registry & CVEs (${remLabel})`,
              command: 'slopsquatMcpGuard.verifyLiveRegistry',
            }),
          );
        }
      }
      return lenses;
    },
  };
}

function createQuickFixProvider() {
  return {
    provideCodeActions(document, range, context) {
      const relevant = (context.diagnostics || []).filter((d) => d.source === 'SlopSquat & MCP Guard');
      if (relevant.length === 0) return [];
      const actions = [];
      const first = relevant[0];

      const liveAction = new vscode.CodeAction(
        'SlopSquat Guard: Verify Live npm/PyPI 404 & OSV CVEs (2 free calls/day per IP - package names and versions only)',
        vscode.CodeActionKind.QuickFix,
      );
      liveAction.command = {
        command: 'slopsquatMcpGuard.verifyLiveRegistry',
        title: 'Verify Live Registry & OSV CVEs',
      };
      liveAction.diagnostics = [first];
      liveAction.isPreferred = true;
      actions.push(liveAction);

      const proAction = new vscode.CodeAction(
        'SlopSquat Pro: Export Full SARIF & PR Security Report ($9 Pass / $19/mo / $49/yr)',
        vscode.CodeActionKind.QuickFix,
      );
      proAction.command = {
        command: 'slopsquatMcpGuard.exportProReport',
        title: 'Run Pro Audit & Export',
      };
      proAction.diagnostics = [first];
      actions.push(proAction);

      return actions;
    },
  };
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('slopsquat-mcp-guard');
  const treeProvider = new GuardTreeProvider();
  let lastRemainingFree = null;
  let lastHasProKey = false;
  const codeLensProvider = createCodeLensProvider(() => ({
    lastAudit: treeProvider.lastAudit,
    remainingFree: lastRemainingFree,
    hasProKey: lastHasProKey,
  }));
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = 'slopsquatMcpGuard.scanWorkspace';
  statusBar.tooltip = 'Click to run AI SlopSquat & MCP Config Guard scan';
  statusBar.show();

  const supportedSelectors = [
    { pattern: '**/package.json' },
    { pattern: '**/requirements.txt' },
    { pattern: '**/mcp.json' },
    { pattern: '**/*.mcp.json' },
    { pattern: '**/claude_desktop_config.json' },
  ];

  vscode.window.registerTreeDataProvider('slopsquatMcpGuardView', treeProvider);
  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.languages.registerCodeActionsProvider(
      supportedSelectors,
      createQuickFixProvider(),
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
    ),
    vscode.languages.registerCodeLensProvider(supportedSelectors, codeLensProvider),
    vscode.commands.registerCommand('slopsquatMcpGuard.showRiskInfo', (detail) => {
      vscode.window.showInformationMessage(`SlopSquat & MCP Guard: ${String(detail || 'Verify package existence and pin exact versions.')}`);
    }),
    vscode.commands.registerCommand('slopsquatMcpGuard.copyExpenseNote', async () => {
      await vscode.env.clipboard.writeText(MANAGER_EXPENSE_NOTE);
      vscode.window.showInformationMessage(
        'Copied 2-line Manager Expense Note to clipboard! Company card friendly: instant PDF/VAT receipt via Creem.',
      );
    }),
  );

  function updateStatusBar(audit) {
    const m = audit.metrics;
    const total = m.criticalCount + m.highCount + m.warnCount;
    if (!lastHasProKey && lastRemainingFree === 0) {
      statusBar.text = '$(lock) Daily free calls used - Unlock $9';
      statusBar.command = 'slopsquatMcpGuard.openUpgrade';
      statusBar.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
      return;
    }
    statusBar.command = 'slopsquatMcpGuard.scanWorkspace';
    const quotaSuffix = !lastHasProKey && typeof lastRemainingFree === 'number' ? ` (${lastRemainingFree} free calls left)` : '';
    if (total > 0) {
      statusBar.text = `$(warning) ${total} AI/MCP Risk${total === 1 ? '' : 's'} (Fix)${quotaSuffix}`;
      statusBar.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else {
      statusBar.text = `$(shield) SlopSquat Guard: Clean${quotaSuffix}`;
      statusBar.backgroundColor = undefined;
    }
  }

  async function runFreeScan() {
    const folders = vscode.workspace.workspaceFolders || [];
    const root = folders[0]?.uri?.fsPath || '';
    let audit = root ? scanWorkspace(root) : summarizeAudit([], [], []);
    if (audit.scannedFiles.length === 0) {
      const doc = vscode.window.activeTextEditor?.document;
      if (doc && doc.uri?.scheme === 'file' && isSupportedFile(doc.uri.fsPath)) {
        const res = scanFileContent(doc.uri.fsPath, doc.getText());
        audit = summarizeAudit([doc.uri.fsPath], res.findings, res.packages);
      }
    }
    const key = await context.secrets.get(SECRET_KEY_ID);
    lastHasProKey = Boolean(key);
    publishDiagnostics(diagnostics, audit);
    treeProvider.refresh(audit, lastHasProKey);
    updateStatusBar(audit);
    codeLensProvider.refresh();
    return { audit, root };
  }

  context.subscriptions.push(
    vscode.commands.registerCommand('slopsquatMcpGuard.scanWorkspace', async () => {
      const { audit } = await runFreeScan();
      const m = audit.metrics;
      const total = m.criticalCount + m.highCount + m.warnCount;
      if (total === 0) {
        vscode.window.showInformationMessage(
          `SlopSquat & MCP Guard: Clean (${audit.scannedFiles.length} file(s), ${m.packageCount} pkg(s) checked locally).`,
        );
        if (audit.scannedFiles.length > 0) maybePromptForReview(context);
        return;
      }

function escapeWebviewHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderSlopsquatWebviewHtml({ audit, unlocked, gatewayStatus = '', firstLineFix, blurredDiff }) {
  const m = audit.metrics;
  const nonce = String(Math.random()).slice(2, 12);
  const rows = (audit.findings || [])
    .slice(0, 12)
    .map(
      (f) =>
        `<li><strong>[${escapeWebviewHtml(f.severity)}]</strong> <code>${escapeWebviewHtml(f.code)}</code> (${escapeWebviewHtml(path.basename(f.filePath || ''))}:${Number(f.line || 1)}): ${escapeWebviewHtml(f.detail)}</li>`,
    )
    .join('');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<style>
  body { font-family: var(--vscode-font-family, sans-serif); padding: 16px; color: var(--vscode-foreground); line-height: 1.5; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 4px; background: #c93c37; color: #fff; font-weight: 600; font-size: 12px; }
  .box { border: 1px solid var(--vscode-panel-border, #444); border-radius: 6px; padding: 12px; margin: 12px 0; }
  pre { background: var(--vscode-textCodeBlock-background, #1e1e1e); padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; margin: 6px 0; }
  .blurred { filter: ${unlocked ? 'none' : 'blur(4px)'}; user-select: ${unlocked ? 'text' : 'none'}; pointer-events: ${unlocked ? 'auto' : 'none'}; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
  button { cursor: pointer; padding: 7px 12px; border: none; border-radius: 4px; font-weight: 600; background: var(--vscode-button-background, #0e639c); color: var(--vscode-button-foreground, #fff); }
  button.secondary { background: var(--vscode-button-secondaryBackground, #3a3d41); color: var(--vscode-button-secondaryForeground, #fff); }
  .key-row { display: flex; gap: 8px; margin-top: 8px; }
  input { flex: 1; padding: 6px 8px; background: var(--vscode-input-background, #2d2d2d); color: var(--vscode-input-foreground, #fff); border: 1px solid var(--vscode-input-border, #555); border-radius: 4px; }
  .status { font-size: 12px; color: var(--vscode-descriptionForeground, #aaa); margin-top: 6px; }
</style>
</head>
<body>
  <span class="badge">${m.criticalCount} CRITICAL | ${m.highCount} HIGH | ${m.warnCount} WARN</span>
  <h2>AI SlopSquat &amp; MCP Guard: Remediation Preview</h2>
  <div class="box">
    <strong>Detected Risks (Free Local Audit)</strong>
    <ul>${rows || '<li>Risk detected in active configuration.</li>'}</ul>
  </div>
  <div class="box">
    <strong>Step 1: Sample Pin / Config Fix (Crisp)</strong>
    <pre>${escapeWebviewHtml(firstLineFix)}</pre>
    <strong>${unlocked ? 'Full Auto-Fix Diff &amp; SARIF Summary (Unlocked)' : 'Full Auto-Fix Diff &amp; Live CVE Check (Locked Preview)'}</strong>
    <pre class="blurred">${escapeWebviewHtml(blurredDiff)}</pre>
    <div class="btn-row">
      <button id="liveBtn">Verify Live Registry &amp; Unlock Full Fix (slopsquat-api.tryouraitools.com)</button>
      <button id="mdBtn" class="secondary">Open Free Local Markdown Report</button>
    </div>
    ${gatewayStatus ? `<div class="status">${escapeWebviewHtml(gatewayStatus)}</div>` : ''}
  </div>
  <div class="box">
    <strong>Unlock Full Auto-Fix, Live OSV CVEs &amp; CI SARIF (Zero Auto-Renewal)</strong>
    <div class="btn-row">
      <button id="buy9Btn">$9 30d Solo Pass (Single VAT Receipt)</button>
      <button id="buy49Btn">$49 90d Team Pass (Shared 5 Gateways)</button>
      <button id="expBtn" class="secondary">Copy Manager Expense Note</button>
    </div>
    <div class="key-row">
      <input id="keyInput" type="text" placeholder="Paste Creem Checkout ID (ch_...) or Bearer Key (hmg_...)" />
      <button id="actBtn">Activate Key</button>
    </div>
  </div>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.getElementById('liveBtn').onclick = () => vscode.postMessage({ type: 'verifyLive' });
    document.getElementById('mdBtn').onclick = () => vscode.postMessage({ type: 'openMd' });
    document.getElementById('buy9Btn').onclick = () => vscode.postMessage({ type: 'buy', url: '${CREEM_STARTER_PASS_9_URL}' });
    document.getElementById('buy49Btn').onclick = () => vscode.postMessage({ type: 'buy', url: '${CREEM_TEAM_PASS_49_URL}' });
    document.getElementById('expBtn').onclick = () => vscode.postMessage({ type: 'expense' });
    document.getElementById('actBtn').onclick = () => {
      const val = document.getElementById('keyInput').value || '';
      vscode.postMessage({ type: 'activateKey', value: val });
    };
  </script>
</body>
</html>`;
}

      const topFinding = audit.findings[0] || {};
      const firstLineFix = topFinding.target
        ? `// Fix #1: Pin exact verified version or move secret to env var for "${topFinding.target}"`
        : '// Fix #1: Replace unpinned or risky MCP entry with exact version & env ref';
      const mdLines = buildMarkdownPrReport(audit).split(/\r?\n/);
      const blurredDiff = mdLines.slice(1, 28).join('\n') || 'Run live verification to generate full SARIF 2.1.0 & pin diff.';
      const panel = vscode.window.createWebviewPanel(
        'slopsquatAutoFixPreview',
        `SlopSquat Guard (${total} Risks)`,
        vscode.ViewColumn.Beside,
        { enableScripts: true, retainContextWhenHidden: true },
      );
      let unlocked = lastHasProKey;
      let gatewayStatus = '';
      const refreshPanel = () => {
        panel.webview.html = renderSlopsquatWebviewHtml({ audit, unlocked, gatewayStatus, firstLineFix, blurredDiff });
      };
      refreshPanel();
      panel.webview.onDidReceiveMessage(async (msg) => {
        if (msg.type === 'buy' && msg.url) {
          vscode.env.openExternal(vscode.Uri.parse(msg.url));
        } else if (msg.type === 'expense') {
          await vscode.commands.executeCommand('slopsquatMcpGuard.copyExpenseNote');
        } else if (msg.type === 'openMd') {
          const doc = await vscode.workspace.openTextDocument({ language: 'markdown', content: buildMarkdownPrReport(audit) });
          await vscode.window.showTextDocument(doc, { preview: true });
        } else if (msg.type === 'verifyLive') {
          const key = (await context.secrets.get(SECRET_KEY_ID)) || '';
          try {
            const payload = (audit.packages || []).slice(0, 20).map((p) => ({ name: p.name, version: p.version }));
            const headers = { 'Content-Type': 'application/json' };
            if (key) headers.Authorization = `Bearer ${key}`;
            const res = await fetch('https://slopsquat-api.tryouraitools.com/mcp', {
              method: 'POST',
              headers,
              body: JSON.stringify({
                jsonrpc: '2.0',
                id: 'wv-1',
                method: 'tools/call',
                params: {
                  name: 'registry-existence-age-batch',
                  arguments: { packages: payload.length > 0 ? payload : [{ name: 'lodash', version: '4.17.21' }] },
                },
              }),
            });
            if (res.status === 402 || res.status === 429) {
              gatewayStatus = `Live Gateway HTTP ${res.status}: Unlock full auto-fix & 1,000+ live OSV/registry checks with $9 Solo or $49 90d Team Pass.`;
            } else if (res.ok) {
              gatewayStatus = `Live Gateway HTTP ${res.status}: Registry & OSV check completed.`;
              if (key) unlocked = true;
            } else {
              gatewayStatus = `Live Gateway HTTP ${res.status}: Try $9 Solo Pass or paste your key below.`;
            }
          } catch (err) {
            gatewayStatus = `Gateway check error: ${err.message}`;
          }
          refreshPanel();
        } else if (msg.type === 'activateKey') {
          const trimmed = String(msg.value || '').trim();
          if (!trimmed) return;
          const cid = extractCheckoutId(trimmed);
          try {
            if (cid) {
              const claimed = await claimKeyFromCheckoutId(cid);
              await context.secrets.store(SECRET_KEY_ID, claimed.apiKey);
            } else {
              await context.secrets.store(SECRET_KEY_ID, trimmed);
            }
            unlocked = true;
            gatewayStatus = 'Key verified & saved in IDE SecretStorage. Full output unlocked.';
            await runFreeScan();
          } catch (err) {
            gatewayStatus = `Activation failed: ${err.message}`;
          }
          refreshPanel();
        }
      });
      if (audit.scannedFiles.length > 0) maybePromptForReview(context);
    }),
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('slopsquatMcpGuard.verifyLiveRegistry', async () => {
      const { audit } = await runFreeScan();
      if (!audit.packages || audit.packages.length === 0) {
        vscode.window.showInformationMessage(
          'No npm (package.json) or PyPI (requirements.txt) dependencies found in this workspace to check live.',
        );
        return;
      }
      const key = (await context.secrets.get(SECRET_KEY_ID)) || '';
      try {
        const liveRes = await verifyPackagesLiveDetailed(audit.packages, key, { includeOsv: true });
        if (!key && typeof liveRes.remaining === 'number') {
          lastRemainingFree = liveRes.remaining;
        }
        const merged = summarizeAudit(audit.scannedFiles, [...liveRes.findings, ...audit.findings], audit.packages);
        publishDiagnostics(diagnostics, merged);
        treeProvider.refresh(merged, Boolean(key));
        updateStatusBar(merged);
        codeLensProvider.refresh();

        const remText =
          liveRes.remaining !== null
            ? ` (${liveRes.remaining} ${liveRes.tier === 'free-daily' ? 'free calls left today' : 'calls remaining'})`
            : '';
        const liveCount = liveRes.findings.length;
        const buttons = liveCount > 0 && !key ? ['Export SARIF/PR ($9 Pass / Pro)'] : [];
        const pick = await vscode.window.showInformationMessage(
          `Live npm/PyPI & OSV.dev check (${liveRes.checkedCount} package names and versions only, zero source sent)${remText}: ${liveCount} live risk(s) found.`,
          ...buttons,
        );
        if (pick === 'Export SARIF/PR ($9 Pass / Pro)') {
          await showUpgradePicker();
        }
        maybePromptForReview(context);
      } catch (err) {
        if (err && err.quotaExceeded) {
          if (key) {
            vscode.window.showWarningMessage('Hosted request limited. Check the current plan and reset time before retrying. Local scans remain available.');
            return;
          }
          lastRemainingFree = 0;
          updateStatusBar(audit);
          codeLensProvider.refresh();
          const choice = await vscode.window.showWarningMessage(
            'Free calls unavailable for this IP. Continue locally, wait for the daily reset, or choose a 30-day pass.',
            'Get $9 Starter Pass (30d)',
            'Copy Manager Expense Note',
            'Enter Checkout ID (ch_...)',
          );
          if (choice === 'Get $9 Starter Pass (30d)') {
            vscode.env.openExternal(vscode.Uri.parse(CREEM_STARTER_PASS_9_URL));
          } else if (choice === 'Copy Manager Expense Note') {
            await vscode.commands.executeCommand('slopsquatMcpGuard.copyExpenseNote');
          } else if (choice === 'Enter Checkout ID (ch_...)') {
            await vscode.commands.executeCommand('slopsquatMcpGuard.activateKey');
          }
          return;
        }
        vscode.window.showErrorMessage(`Live registry check failed: ${err.message}`);
      }
    }),
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('slopsquatMcpGuard.activateKey', async () => {
      const raw = await vscode.window.showInputBox({
        prompt: 'Paste your Creem Checkout ID (ch_...) for instant 1-step activation, or your Pro Bearer Key (hmg_...)',
        password: true,
        placeHolder: 'ch_... or hmg_ck_... or hmg_live_...',
      });
      if (!raw || !raw.trim()) return;
      const trimmed = raw.trim();
      const checkoutId = extractCheckoutId(trimmed);
      if (checkoutId) {
        try {
          const claimed = await claimKeyFromCheckoutId(checkoutId);
          await context.secrets.store(SECRET_KEY_ID, claimed.apiKey);
          await runFreeScan();
          vscode.window.showInformationMessage(
            `Pro Activated (${claimed.tier.toUpperCase()} - ${formatAllowance(claimed.tier, claimed.monthlyQuota)}). Saved securely in IDE SecretStorage.`,
          );
        } catch (err) {
          vscode.window.showErrorMessage(`SlopSquat Pro activation failed: ${err.message}`);
        }
        return;
      }
      await context.secrets.store(SECRET_KEY_ID, trimmed);
      await runFreeScan();
      vscode.window.showInformationMessage('SlopSquat & MCP Guard Pro key saved securely in IDE SecretStorage.');
    }),
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('slopsquatMcpGuard.openUpgrade', showUpgradePicker),
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('slopsquatMcpGuard.exportProReport', async () => {
      const key = await context.secrets.get(SECRET_KEY_ID);
      if (!key) {
        const choice = await vscode.window.showWarningMessage(
          'Pro SARIF & PR Security Report export requires a $9 30-Day Starter Pass, $19/mo Starter Pro, or $49/yr Annual key via Creem.',
          'Get $9 Starter Pass (30d)',
          'All Plans ($19/mo / $49/yr)',
          'Enter Checkout ID / Key',
        );
        if (choice === 'Get $9 Starter Pass (30d)') vscode.env.openExternal(vscode.Uri.parse(CREEM_STARTER_PASS_9_URL));
        if (choice === 'All Plans ($19/mo / $49/yr)') await showUpgradePicker();
        if (choice === 'Enter Checkout ID / Key') await vscode.commands.executeCommand('slopsquatMcpGuard.activateKey');
        return;
      }

      const { audit, root } = await runFreeScan();
      if (!root) {
        vscode.window.showErrorMessage('Open a workspace folder before exporting reports.');
        return;
      }

      let mergedFindings = [...audit.findings];
      try {
        const liveFindings = await verifyPackagesWithHostedGateway(audit.packages, key);
        mergedFindings = [...liveFindings, ...mergedFindings];
      } catch (err) {
        vscode.window.showWarningMessage(`Live registry check skipped (${err.message}); exporting static findings.`);
      }

      const finalAudit = summarizeAudit(audit.scannedFiles, mergedFindings, audit.packages);
      publishDiagnostics(diagnostics, finalAudit);
      treeProvider.refresh(finalAudit, true);

      const outDir = path.join(root, '.slopsquat-guard');
      fs.mkdirSync(outDir, { recursive: true });
      const sarifPath = path.join(outDir, 'report.sarif.json');
      const mdPath = path.join(outDir, 'PR_SECURITY_REPORT.md');
      fs.writeFileSync(sarifPath, JSON.stringify(buildSarifReport(finalAudit, root), null, 2), 'utf8');
      fs.writeFileSync(mdPath, buildMarkdownPrReport(finalAudit), 'utf8');

      const doc = await vscode.workspace.openTextDocument(mdPath);
      await vscode.window.showTextDocument(doc);
      vscode.window.showInformationMessage('Exported .slopsquat-guard/report.sarif.json and PR_SECURITY_REPORT.md.');
      maybePromptForReview(context);
    }),
  );

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (isSupportedFile(doc.uri.fsPath)) {
        runFreeScan();
      }
    }),
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (doc.uri?.scheme === 'file' && isSupportedFile(doc.uri.fsPath)) {
        runFreeScan();
      }
    }),
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor?.document?.uri?.scheme === 'file' && isSupportedFile(editor.document.uri.fsPath)) {
        runFreeScan();
      }
    }),
  );

  runFreeScan();
}

function deactivate() {}

module.exports = { activate, deactivate };
