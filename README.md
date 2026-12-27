[![Listed in ToolIndex](https://toolindex.org/badges/toolindex.svg)](https://toolindex.org/)

# AI SlopSquat & MCP Config Guard (VS Code, Open VSX & GitHub Action)

Protect **Cursor, Windsurf, VS Code, and VSCodium** projects from **AI coding supply-chain attacks** and **misconfigured MCP servers** (`Copy Manager Expense Note` for instant PDF/VAT receipt via Creem).

Start with a free local scan. Hosted checks share 2 calls/day per IP.

> **Optional hosted plans**
> - **30-Day Pass ($9, 1,000 live calls)**: [Get $9 Starter Pass](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx) | **Annual ($49/yr, 10k/mo)**: [Get Annual Pro](https://www.creem.io/product/prod_4jslo9QjLAJehF1jED0zLv) | **Monthly ($19/mo)**: [Get Monthly Pro](https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1)
> - **Free Online Web Tool**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=openvsx&utm_medium=readme&utm_campaign=exp004_slopsquat) | **Claim Key**: [slopsquat-api.tryouraitools.com/claim](https://slopsquat-api.tryouraitools.com/claim)
> - **Installs**: [VS Code](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard) · [Open VSX](https://open-vsx.org/extension/flyinghippo/ai-slopsquat-mcp-guard) · [GitHub Action](https://github.com/marketplace/actions/ai-slopsquat-mcp-config-guard)

## Start free

Install from the links above and run **Scan Workspace (Free Local)** from the extension sidebar. Local analysis does not use the hosted allowance. To try hosted checks, select the live option only if you can share dependency names and versions with the service.

**Count calls, not clicks.** Registry and OSV lookups are separate gateway calls. A single ecosystem can use both free calls in one run. A shared office IP shares the same daily allowance. A partial result does not mean all checks ran.

**Which option fits?** Keep local scans free. For a single project, the $9 pass covers 1,000 calls over 30 days. For ongoing use compare monthly quotas and the full renewal price below.

| Capability | Free (Built-In) | 30-Day Pass ($9) | Starter Pro ($19/mo) | Annual Pro ($49/yr) |
| :--- | :---: | :---: | :---: | :---: |
| Local zero-upload `package.json`, `requirements.txt` & `mcp.json` scan | Unlimited | Unlimited | Unlimited | Unlimited |
| Explicit opt-in live npm/PyPI 404, 30-day age & OSV CVE checks | 2/day per IP | 1,000 / 30d | 1,000/mo | 10,000/mo |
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
- **Live npm / PyPI Existence, 30-Day Age & OSV CVE Check** via our Hosted MCP Gateway (`https://slopsquat-api.tryouraitools.com/mcp`, explicit opt-in with 2 free daily calls per IP without signup; sends package names & versions only).
- **1-Click SARIF 2.1.0 & Markdown PR Security Report Export** (writes `.slopsquat-guard/report.sarif.json` and `.slopsquat-guard/PR_SECURITY_REPORT.md` for GitHub Code Scanning & PR reviews).
- **Instant Activation**:
  - 30-Day Starter Pass ($9 for 30 days, 1,000 live calls): `https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx`
  - Starter Pro Export ($19/mo, 1,000 live calls/mo, cancel anytime): `https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1`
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
