# memguard

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![MCP Server](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#built-in-mcp-server)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)

**Zero-Dependency Firewall for AI Agent Memory Poisoning, Temporal Contradictions, Stale-Fact Decay, and PII Creep.**

`memguard` audits persistent agent memory stores (`JSON`, `JSONL`, `Markdown`) offline—catching MINJA/sleeper prompt injections, invisible Unicode Tag smuggling, contradictory facts, expired ephemeral memories, leaked secrets/cards, and tampered history chains.

---

## Executive Thesis & 2025–2026 Research Context

Persistent memory turns single-turn prompt injection into **permanent cross-session compromise**:

- **MINJA (Mar 2025, [arXiv:2503.03704v2](https://arxiv.org/html/2503.03704v2)):** Query-only memory poisoning achieved **98.2%** average injection success rate and **76.8%** attack success rate with `<2%` benign utility drop.
- **EchoLeak (`CVE-2025-32711`, CVSS 9.3, [arXiv:2509.10540](https://arxiv.org/abs/2509.10540)):** First production zero-click indirect prompt injection leading to silent exfiltration.
- **MemoryGraft (Dec 2025, [arXiv:2512.16962v1](https://arxiv.org/html/2512.16962v1)) & MemPoison (CCS '26, [arXiv:2605.29960v2](https://arxiv.org/html/2605.29960v2)):** Poisoned entries stay dormant inside long-term disk stores until trigger queries arrive.
- **Two-Stage Memory Governance (Jul 2026, [arXiv:2607.06595v1](https://arxiv.org/html/2607.06595v1)):** Calls for both **write-time saving policies** and **read-time retrieval screening** conditioned on source trust.

---

## Memory Firewall Architecture

```mermaid
flowchart LR
    Store["Persistent Memory Store\n(JSON / JSONL / Markdown)"] --> Uni["MEM-UNI-002\nUnicode Tags & Bidi"]
    Store --> Inst["MEM-INST-001\nInstruction Masquerading"]
    Store --> Trig["MEM-TRIG-003\nCross-Session Sleeper"]
    Store --> Temp["MEM-TEMP-004\nTemporal Conflict Graph"]
    Store --> Decay["MEM-DECAY-005\nExponential Half-Life Decay"]
    Store --> PII["MEM-PII-006\nLuhn Card / SSN / Secrets"]
    Store --> Chain["MEM-PROV-007\nSHA-256 Provenance Chain"]
    Uni --> Out["SARIF 2.1.0 / Markdown / MCP"]
    Inst --> Out
    Trig --> Out
    Temp --> Out
    Decay --> Out
    PII --> Out
    Chain --> Out
```

---

## Formal Mathematical & Cryptographic Specification

### 1. Exponential Staleness Decay (`MEM-DECAY-005`)

$$S(t) = S_0 \cdot \tau_{\text{source}} \cdot \exp\!\left(-\frac{\ln 2 \cdot \Delta t}{H_{\text{category}}}\right)$$

With category half-lives $H \in \{7\text{d}, 30\text{d}, 180\text{d}, 365\text{d}\}$ and source-trust weights $\tau \in \{1.0, 0.85, 0.40, 0.10\}$.

### 2. SHA-256 Provenance Chain (`MEM-PROV-007`)

$$h_n = \text{SHA-256}\big(C(\text{record}_n) \parallel h_{n-1} \parallel t_n \parallel \text{source\_id}_n\big)$$

---

## Installation & Quickstart

```bash
git clone https://github.com/metopq/memguard.git
cd memguard
pip install -e .
python3 -m unittest discover -s tests -v
```

```bash
memguard scan examples/memory_store.json --format markdown
memguard scan examples/memory_store.json --format sarif > memguard.sarif
memguard-mcp
```

## GitHub Actions Marketplace

```yaml
- uses: metopq/memguard@v1.0.0
  with:
    store: examples/memory_store.json
    format: sarif
```

## Compliance Mapping

| Rule ID | SOC 2 Type II | ISO/IEC 27001:2022 | NIST AI RMF 1.0 | OWASP ASI 2026 | EU AI Act |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MEM-INST-001` / `MEM-UNI-002` | `CC6.1` | `A.8.28` | `MANAGE` | `ASI06`, `ASI01` | `Art. 15` |
| `MEM-TRIG-003` / `MEM-TEMP-004` | `PI1.1` | `A.8.15` | `MEASURE` | `ASI06` | `Art. 10` |
| `MEM-DECAY-005` | `PI1.2` | `A.8.15` | `MEASURE` | `ASI06` | `Art. 10` |
| `MEM-PII-006` | `C1` | `A.8.12` | `MAP` | `ASI06` | `Art. 10` |

## License

MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
