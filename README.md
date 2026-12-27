# AI SlopSquat & MCP Config Guard

Check dependency files and MCP settings in your editor. The free local scan flags patterns worth reviewing, including floating versions and some common package-name mistakes.

[Install in VS Code](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard) · [Open VSX](https://open-vsx.org/extension/flyinghippo/ai-slopsquat-mcp-guard) · [GitHub Action](https://github.com/marketplace/actions/ai-slopsquat-mcp-config-guard)

## Try a local scan without installing a dependency

1. Open an empty folder in the editor with the extension enabled. Save the line below as `package.json`. Use it as text only. Do not run a package installer.

   ```json
   {"dependencies":{"demo-widget":"latest"}}
   ```

2. Open the Command Palette and run **SlopSquat & MCP Guard: Scan Workspace (Free Local)**. Expect one warning about `demo-widget@latest`.
3. Replace `latest` with `1.0.0`, save and scan again. The wildcard warning clears. This synthetic name and version illustrate a rule. A clean local result cannot establish that a package exists or is safe.

**When would I pay?** Stay on the free local scan for editor warnings. The extension's SARIF and pull request report export requires a paid key. For CI, check the GitHub Action above before buying. Live registry checks are a separate online operation.

> **Pro (1-Field IDE Activation, No Account Required):**
> - **30-Day Pass ($9, 1,000 live checks)**: [Get $9 Starter Pass](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx) | **Annual ($49/yr, 10k/mo)**: [Get Annual Pro](https://www.creem.io/product/prod_4jslo9QjLAJehF1jED0zLv) | **Monthly ($19/mo)**: [Get Monthly Pro](https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1)
> - **Free Online Web Tool**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=openvsx&utm_medium=readme&utm_campaign=exp004_slopsquat) | **Claim Key**: [slopsquat-api.tryouraitools.com/claim](https://slopsquat-api.tryouraitools.com/claim)
> - **Installs**: [VS Code](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard) · [Open VSX](https://open-vsx.org/extension/flyinghippo/ai-slopsquat-mcp-guard) · [GitHub Action](https://github.com/marketplace/actions/ai-slopsquat-mcp-config-guard)

| Capability | Free (Built-In) | 30-Day Pass ($9) | Starter Pro ($19/mo) | Annual Pro ($49/yr) |
| :--- | :---: | :---: | :---: | :---: |
| Local zero-upload `package.json`, `requirements.txt` & `mcp.json` scan | Unlimited | Unlimited | Unlimited | Unlimited |
| Explicit opt-in live npm/PyPI 404, 30-day age & OSV CVE checks | 5/day | 1,000 / 30d | 1,000/mo | 10,000/mo |
| 1-Click SARIF 2.1.0 & PR Markdown Security Report Export | - | Included | Included | Included |
| Inline CodeLens + Manager Expense Note | Included | Included | Included | Included |
| Account creation required? | None | None (1-field key) | None (1-field key) | None (1-field key) |

## What It Catches Free (100% Local Zero-Upload Static Scan)
1. **`package.json` & `requirements.txt` Phantom / Slopsquat Risks**:
   - Known typosquats of popular AI/web libraries (`lodsh`, `axois`, `reqeusts`, `open-ai-sdk`, `langchain-core-utils`, etc.)
   - Unpinned wildcards (`*`, `latest`, `>=0`) and raw remote URL / `http://` package sources
   - Suspicious AI-generated helper package patterns (`-gpt-helper`, `-ai-utils-pro`, `-auto-wrapper`)
2. **AI IDE MCP Config Security (`.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`, `claude_desktop_config.json`)**:
   - Hardcoded plaintext secrets in `env` or `headers` (`sk-`, `ghp_`, `xoxb-`, `AKIA`, `creem_`, `Bearer ...`)
   - Unpinned `npx -y <pkg>` or `uvx <pkg>` commands without explicit `@version` pin (supply-chain rug-pull risk)
   - Overly permissive filesystem roots (`/` or `C:\`) passed to filesystem MCP servers
   - Unencrypted `http://` remote MCP URLs (non-localhost)

## Pro Audit & Export ($9 Starter Pass, $19/mo or $49/yr via Creem)
- **Live npm / PyPI Existence, 30-Day Age & OSV CVE Check** via our Hosted MCP Gateway (`https://slopsquat-api.tryouraitools.com/mcp`, explicit opt-in with 5 free daily calls without signup; sends package names & versions only).
- **1-Click SARIF 2.1.0 & Markdown PR Security Report Export** (writes `.slopsquat-guard/report.sarif.json` and `.slopsquat-guard/PR_SECURITY_REPORT.md` for GitHub Code Scanning & PR reviews).
- **Instant Activation**:
  - 30-Day Starter Pass ($9 for 30 days, 1,000 live checks): `https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx`
  - Starter Pro Export ($19/mo, 1,000 live checks/mo, cancel anytime): `https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1`
  - Annual Pro Bundle ($49/yr via Creem): `https://www.creem.io/product/prod_4jslo9QjLAJehF1jED0zLv`
  - Self-serve Bearer key claim: `https://slopsquat-api.tryouraitools.com/claim`

## Related Developer Security & Compliance Toolkits
- **VibeCheck RLS & Claude Security Audit**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat)
- **Full Developer & Indie Toolkit Catalog**: [tryouraitools.com/kit/](https://tryouraitools.com/kit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat)
- **Germany 2027 E-Rechnung / XRechnung API Sandbox**: [einvoice-api.tryouraitools.com/de-erechnung-2027/](https://einvoice-api.tryouraitools.com/de-erechnung-2027/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp004_slopsquat)

## GitHub Action (CI/CD Supply-Chain Gate)
Block AI-hallucinated phantom packages and exposed MCP server credentials in every pull request:

```yaml
name: AI SlopSquat & MCP Security
on: [push, pull_request]
jobs:
  slopsquat-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: xiaomo945/ai-slopsquat-mcp-guard@v1
        with:
          target-dir: '.'
          live-check: 'true'
          sarif-output: '.slopsquat-guard/report.sarif.json'
          fail-on-critical: 'false'
```

## Full Toolkit Hub
- Browse all free zero-upload utilities & compliance kits: [tryouraitools.com/kit/](https://tryouraitools.com/kit/?utm_source=github&utm_medium=readme&utm_campaign=exp004_slopsquat)

## Local Build & Test
```bash
npm test
npm run package
```

- **Study #20 (Top 120 npm MCP Supply-Chain Empirical Audit · 1.3B Monthly DLs)**: [Open Audit Findings Gist](https://gist.github.com/xiaomo945/3a26930b3197b8c845a1c3d294c1f703) · [Zero-Upload MCP Token & Security Calculator](https://tryouraitools.com/tools/mcp-token-calculator/)
- **Live Study #20 Canonical Report (Top 120 npm MCP Supply-Chain Provenance Audit)**: [Read Full Canonical Report](https://tryouraitools.com/research/mcp-npm-supply-chain-provenance-audit-2027/)
- **Study #22 (2027 Python PyPI MCP PEP 740 Attestation & Supply-Chain Audit)**: [View Open Findings Gist](https://gist.github.com/xiaomo945/1e2347fa789818e5efc6ee95f3f5761c) · [Companion npm MCP Study #20](https://tryouraitools.com/research/mcp-npm-supply-chain-provenance-audit-2027/)
- **Live Study #22 Canonical Report (2027 Python PyPI MCP Supply-Chain & PEP 740 Audit)**: [Read Full Canonical Report](https://tryouraitools.com/research/python-pypi-mcp-supply-chain-pep740-audit-2027/)

[![Listed in ToolIndex](https://toolindex.org/badges/toolindex.svg)](https://toolindex.org/)
