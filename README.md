[![Listed in ToolIndex](https://toolindex.org/badges/toolindex.svg)](https://toolindex.org/)

# AI SlopSquat & MCP Config Guard

> **$0 unlimited local scan** + **2 free calls/day per IP** live npm/PyPI/OSV checks | **$9 30d Solo Pass** ([Get $9](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx)) · **$49 90d Team Pass** (5 devs, 15,000 calls, zero auto-renew, shared across 5 gateways: [Get $49](https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce)) · [Claim / Copy mcp.json](https://slopsquat-api.tryouraitools.com/claim) · [GitHub Action CI](https://github.com/marketplace/actions/ai-slopsquat-mcp-config-guard)

![AI SlopSquat & MCP Config Guard 30s Demo](media/demo-30s.gif)

Check dependency files and MCP settings in your editor. The free local scan flags patterns worth reviewing, including floating versions and common package-name mistakes. Hosted checks share **2/day per IP**.
[Install in VS Code](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard) · [Open VSX](https://open-vsx.org/extension/flyinghippo/ai-slopsquat-mcp-guard) · [GitHub Action](https://github.com/marketplace/actions/ai-slopsquat-mcp-config-guard)

```bash
code --install-extension flyinghippo.ai-slopsquat-mcp-guard
```


## Try a local scan without installing a dependency

1. Open an empty folder in the editor with the extension enabled. Save the line below as `package.json`. Use it as text only. Do not run a package installer.

   ```json
   {"dependencies":{"demo-widget":"latest"}}
   ```

2. Open the Command Palette and run **SlopSquat & MCP Guard: Scan Workspace (Free Local)**. Expect one warning about `demo-widget@latest`.
3. Replace `latest` with `1.0.0`, save and scan again. The wildcard warning clears. This synthetic name and version illustrate a rule. A clean local result cannot establish that a package exists or is safe.

**Count calls, not clicks.** Registry and OSV lookups are separate gateway calls. A single ecosystem can use both free calls in one run. A shared office IP shares the same daily allowance. A partial result does not mean all checks ran.

**When would I pay?** Stay on the free local scan for editor warnings. The extension's SARIF and pull request report export requires a paid key. For CI, check the GitHub Action above before buying. Live registry checks are a separate online operation.

> For expense approval, confirm whether you can get the required PDF/VAT receipt via Creem before purchase.
>
> **Optional hosted plans (1-Field IDE Activation, No Account Required):**
> - **30-Day Solo Pass ($9 one-time, 1,000 live calls, zero auto-renew)**: [Get $9 Solo Pass](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx) | **90-Day Team Pass ($49 one-time, up to 5 devs, 15,000 calls, zero auto-renew)**: [Get $49 Team Pass](https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce)
> - **Free Online Web Tool**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=github&utm_medium=readme&utm_campaign=exp004_slopsquat) | **Claim Key**: [slopsquat-api.tryouraitools.com/claim](https://slopsquat-api.tryouraitools.com/claim)
> - **Installs**: [VS Code](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard) · [Open VSX](https://open-vsx.org/extension/flyinghippo/ai-slopsquat-mcp-guard) · [GitHub Action](https://github.com/marketplace/actions/ai-slopsquat-mcp-config-guard)

![Free Local vs $9 Solo or $49 Team CI Pass](media/pricing-comparison.png)

| Capability | Free (Built-In) | 30-Day Solo Pass ($9 one-time) | 90-Day Team Pass ($49 one-time) |
| :--- | :---: | :---: | :---: |
| Local zero-upload `package.json`, `requirements.txt` & `mcp.json` scan | Unlimited | Unlimited | Unlimited |
| Explicit opt-in live npm/PyPI 404, 30-day age & OSV CVE checks | 2/day per IP | 1,000 / 30 days | 15,000 / 90 days (up to 5 devs) |
| 1-Click SARIF 2.1.0 & PR Markdown Security Report Export | - | Included | Included |
| Inline CodeLens + Manager Expense Note | Included | Included | Included |
| Renewal model | None | One-time (zero auto-renew) | One-time (zero auto-renew) |
| Account creation required? | None | None (1-field key) | None (1-field key) |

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

## Pro Audit & Export ($9 One-Time Solo or $49 One-Time Team Pass via Creem)
- **Live npm / PyPI Existence, 30-Day Age & OSV CVE Check** via our Hosted MCP Gateway (`https://slopsquat-api.tryouraitools.com/mcp`, explicit opt-in with 2 free daily calls per IP without signup; sends package names and versions only).
- **1-Click SARIF 2.1.0 & Markdown PR Security Report Export** (writes `.slopsquat-guard/report.sarif.json` and `.slopsquat-guard/PR_SECURITY_REPORT.md` for GitHub Code Scanning & PR reviews).
- **Instant Activation**:
  - 30-Day Solo Pass ($9 one-time for 30 days, 1,000 live calls, zero auto-renew): `https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx`
  - 90-Day Team Project Pass ($49 one-time for 90 days, up to 5 devs, 15,000 live calls, zero auto-renew, shared across 5 Track B MCP gateways): `https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce`
  - Self-serve Bearer key claim: `https://slopsquat-api.tryouraitools.com/claim`

## Related Developer Security & Compliance Toolkits
- **VibeCheck RLS & Claude Security Audit**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=github&utm_medium=readme&utm_campaign=exp004_slopsquat)
- **Full Developer & Indie Toolkit Catalog**: [tryouraitools.com/kit/](https://tryouraitools.com/kit/?utm_source=github&utm_medium=readme&utm_campaign=exp004_slopsquat)
- **Germany 2027 E-Rechnung / XRechnung API Sandbox**: [einvoice-api.tryouraitools.com/de-erechnung-2027/](https://einvoice-api.tryouraitools.com/de-erechnung-2027/?utm_source=github&utm_medium=readme&utm_campaign=exp004_slopsquat)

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
- **Official Microsoft VS Code Marketplace Extensions (#11 & #12 Live)**: [EU Data Act Cloud Switching & Zero-Egress Linter](https://marketplace.visualstudio.com/items?itemName=flyinghippo.eu-data-act-switching-linter) · [EU CRA SBOM & Art.14 ENISA Linter](https://marketplace.visualstudio.com/items?itemName=flyinghippo.eu-cra-sbom-art14-linter)

### Empirical Research: 2027 npm AI Agent SDK Supply-Chain Audit (3.51B Downloads/Mo)
- **Full Empirical Report**: [2027 npm AI Agent SDK Supply-Chain & SLSA Provenance Audit](https://tryouraitools.com/research/npm-ai-agent-sdk-supply-chain-audit-2027/) (516.6M monthly downloads lack SLSA provenance; single-maintainer packages show 3.4x lower provenance coverage and 4.6x heavier unpacked bundles at 21.55 MB)
- **MIT Companion Dataset & Gist**: [GitHub Gist Raw Benchmark Summary](https://gist.github.com/xiaomo945/9ef277b71ddb06c0542d033e2291d791)

### Empirical Research: 2027 Python PyPI AI/LLM SDK PEP 740 Provenance Audit (#38)
- **Full Empirical Report**: [2027 PyPI AI/LLM SDK PEP 740 Provenance & Dependency Pinning Audit](https://tryouraitools.com/research/python-pypi-ai-llm-sdk-pep740-provenance-audit-2027/) (Only 30.8% of top PyPI AI SDKs publish PEP 740 attestations vs 78.3% SLSA on npm, a 2.5x supply-chain gap, while 44.2% ship unpinned dependencies)

### Empirical Research: 2027 Open VSX AI Coding & MCP Extension Supply-Chain Audit (#46)
- **Full Empirical Report**: [2027 Open VSX AI Coding & MCP Extension OIDC Provenance Audit](https://tryouraitools.com/research/openvsx-ai-coding-mcp-extension-supply-chain-audit-2027/) (Audit of top 120 Open VSX AI coding and MCP extensions representing 167.62M installs: 95.0% / 114 of 120 covering 88.55M installs lack OIDC Trusted Publishing provenance, 10.0% sit in unverified namespaces, and average .vsix size reaches 36.52 MB)
- **MIT Companion Dataset & Gist**: [GitHub Gist Raw Benchmark Summary](https://gist.github.com/xiaomo945/1836462e3f6bc7593882e064957051f3)

## Feedback & Reviews

Found a real issue caught before CI or production? Please [leave a quick review on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard&ssr=false#review-details) (or open a GitHub issue) so we can prioritize new checks.
