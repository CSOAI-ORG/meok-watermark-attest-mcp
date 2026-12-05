[![MCP Scorecard: 90/100](https://img.shields.io/badge/proofof.ai-90%2F100-5b21b6)](https://proofof.ai/scorecard/meok-watermark-attest-mcp.html)

# Meok Watermark Attest MCP

[![MEOK AI Labs](https://img.shields.io/badge/MEOK-AI%20Labs-667eea)](https://meok.ai)
[![GSPC](https://img.shields.io/badge/GSPC-UNMEASURED-9ca3af)](https://councilof.ai/api/gspc)
[![C2PA Member](https://img.shields.io/badge/C2PA-Contributor%20Member%20(LF)-d4a843)](https://c2pa.org)
[![VAP Aligned](https://img.shields.io/badge/IETF%20VAP-Profile%20Proposed-0066cc)](https://datatracker.ietf.org/doc/draft-ailex-vap-legal-ai-provenance/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/badge/PyPI-Install-3775a9)](https://pypi.org/project/meok_watermark_attest_mcp/)
[![PyPI](https://img.shields.io/pypi/v/meok-watermark-attest-mcp)](https://pypi.org/project/meok-watermark-attest-mcp/) [![Python](https://img.shields.io/pypi/pyversions/meok-watermark-attest-mcp)](https://pypi.org/project/meok-watermark-attest-mcp/)


**EU AI Act Article 50 watermarking + transparency MCP. Article 50 applied 2 August 2026; marking grace to 2 December 2026 (EUR-Lex).**

> EU AI Act Article 50 watermarking compliance MCP — C2PA, content provenance, deepfake disclosure,...

EU AI Act Article 50 watermarking compliance MCP — C2PA, content provenance, deepfake disclosure, AI-content labelling. By MEOK AI Labs.

---

## Quick Install

| Client | Install |
|--------|---------|
| **Claude Desktop** | [![Install in Claude](https://img.shields.io/badge/Install-Claude-blue)](https://claude.ai) |
| **Cursor** | [![Install in Cursor](https://img.shields.io/badge/Install-Cursor-black)](https://cursor.com) |
| **VS Code** | [![Install in VS Code](https://img.shields.io/badge/Install-VS_Code-blue)](https://code.visualstudio.com) |
| **Windsurf** | [![Install in Windsurf](https://img.shields.io/badge/Install-Windsurf-purple)](https://codeium.com/windsurf) |
| **Docker** | `docker run -p 8000:8000 meok-watermark-attest-mcp` |
| **pip** | `pip install meok-watermark-attest-mcp` |

## Who needs this

## 🚀 Quick Start

```bash
# Install via pip
pip install meok_watermark_attest_mcp

# Or install via Smithery
npx -y @smithery/cli@latest install meok-watermark-attest-mcp --client claude
```

## ✨ Features

- AI content watermarking
- Article 50 compliance
- Detection & verification
- Batch processing
- API integration
- **Free** — 10 audits/day, full classifier + disclosure templates
- **£499 one-off Article 50 Readiness Pack** — bespoke audit + signed attestation

## 📖 Documentation

- [Full Documentation](https://docs.meok.ai/meok-watermark-attest-mcp)
- [API Reference](https://meok-attestation-api.vercel.app)
- [EU AI Act Compliance Guide](https://councilof.ai)

## 🛡️ Compliance

This MCP server is built with **EU AI Act compliance** built-in:

- ✅ Article 9 — Risk Management System
- ✅ Article 13 — Transparency & Instructions for Use
- ✅ Article 15 — Bias Detection & Testing
- ✅ Article 26 — FRIA Support (where applicable)
- ✅ Article 50 — AI Content Watermarking (where applicable)

Need help getting compliant? **[Book a free 15-min diagnostic →](mailto:nicholas@meok.ai?subject=Compliance%20diagnostic)**

## 🏢 Enterprise

Need custom development, SLA guarantees, or white-label deployment?


[View Pricing →](https://councilof.ai/payg) | [Contact Sales →](mailto:sales@meok.ai)

## 🤝 Part of the MEOK Ecosystem

This server is part of the **[MEOK AI Labs](https://meok.ai)** ecosystem — 26 PyPI packages · ~16,300 monthly installs.

| Domain | Purpose |
|--------|---------|
| [councilof.ai](https://councilof.ai) | Independent AI measurement body — measurement, not certification |
| [safetyof.ai](https://safetyof.ai) | AI safety & monitoring |
| [meok.ai](https://meok.ai) | Sovereign AI platform |
| [cobolbridge.ai](https://cobolbridge.ai) | Legacy modernization |

## 📜 License

MIT © [CSOAI-ORG](https://github.com/CSOAI-ORG)

---

<p align="center">
  <sub>Built with 💜 by <a href="https://meok.ai">MEOK AI Labs</a> · UK Companies House 16939677</sub>
</p>
<!-- mcp-name: io.github.CSOAI-ORG/meok-watermark-attest-mcp -->

<!-- meok-moat-footer-v1 -->
---

## Pairs with MEOK Governance Suite

Build something that touches users? You need compliance. MEOK ships 38 governance MCPs that drop in alongside this tool — EU AI Act, DORA, NIS2, CRA, GDPR, ISO 42001, FDA SaMD, MDR, Basel, MiFID II, MiCA, COPPA, and more.

```bash
# One-shot install of the governance pack
npx meok-setup --pack governance
```

Free tier: 10 calls/day per MCP.

→ Full catalogue: [councilof.ai/catalogue](https://councilof.ai/catalogue)
→ MEOK AI Labs: [meok.ai](https://meok.ai)




## Configuration

Add to your `claude_desktop_config.json` (Claude Desktop) or your MCP client config:

```json
{
  "mcpServers": {
    "meok-watermark-attest-mcp": {
      "command": "uvx",
      "args": ["meok-watermark-attest-mcp"]
    }
  }
}
```

Or: `pip install meok-watermark-attest-mcp` then run the `meok-watermark-attest-mcp` command (stdio transport).

## Examples

Once configured, ask your assistant, for example:
- "Use `get_deadline_status` to …"
- "Use `classify_obligations` to …"
- "Use `generate_disclosure_text` to …"
