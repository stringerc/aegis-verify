# 🛡️ Aegis Verify (`@cortex/aegis-verify`)

[![MIT License](https://img.shields.io/badge/license-MIT-10b981?style=for-the-badge)](./LICENSE)
[![CNSA 2.0 Ready](https://img.shields.io/badge/Aegis_CNSA_2.0-1H_2027_READY-0ea5e9?style=for-the-badge&logo=shield&logoColor=white)](https://stringerc.github.io/aegis-verify)
[![Zero Dependencies](https://img.shields.io/badge/deps-0_runtime-a855f7?style=for-the-badge)](#)

<p align="center">
  <a href="https://stringerc.github.io/aegis-verify">
    <img src="./docs/og-card.png" alt="Aegis Verify - Local NSA Step-1 CBOM Scanner and AI Agent Security Firewall" width="100%" />
  </a>
</p>

> **Zero-dependency MIT pre-sign firewall, NSA Step-1 CBOM + GhostAction CI scanner, offline RFC-9162 Merkle proof verifier, and NSA CNSA 2.0 Category-5 (`ML-KEM-1024` + `ML-DSA-87` + zero-lattice `SLH-DSA-SHA2-256f`) Clearinghouse SDK for AI agents.**

**[Launch Interactive 6-Level "Break Aegis" Red-Team CTF & Live Browser CBOM Scanner →](https://stringerc.github.io/aegis-verify)**

---

## Real-World OSS `--scan-cbom` Benchmarks (Measured Dec 27, 2026)

Reproducible locally with `node cli.mjs --scan-cbom <repo> --max-files 400`:

| Repository (400-file shallow scan) | CNSA 2.0 Score | Critical | High | Primary Debt Detected |
| :--- | :---: | :---: | :---: | :--- |
| `modelcontextprotocol/servers` | **15/100** | 16 | 0 | `GhostAction` CI triggers (`pull_request_target` / unpinned actions in `.github/workflows/dco.yml`, etc.) |
| `modelcontextprotocol/typescript-sdk` | **15/100** | 10 | 4 | Unpinned secrets workflow (`.github/workflows/claude.yml`) + legacy `RS256` examples |
| `vercel/ai` | **25/100** | 5 | 0 | `pull_request_target` workflows + legacy `RSA` OAuth reference |
| `stringerc/aegis-verify` (self-scan) | **100/100** | 0 | 0 | Zero-secret `contents: read` CI + CNSA 2.0 compliant |

---

## Why This Exists (December 2026)

In December 2026, two realities collided for every engineering team:
1. **Anthropic & OpenAI** disclosed that unreleased AI models discovered underlying mathematical weaknesses in conventional internet cryptography (`RSA`/`ECC`), pulling internal migrations forward to **1H 2027**, alongside **NSA/CISA CNSA 2.0** mandates and Anthropic's *Galactic Lattice* papers on structured lattice margins.
2. Meanwhile, real-world production incidents hit four unpatched blind spots in standard PQC rollouts:
   - **Deterministic `ML-DSA` Fault Key Recovery:** Voltage/DRAM glitches during deterministic signing expose $s_1 = (z - z')(c - c')^{-1} \pmod q$.
   - **CVE-2025-49596 Localhost CSRF & DNS Rebinding:** Browser tabs on untrusted origins exploit `Access-Control-Allow-Origin: *` or loopback IP trust.
   - **MCP Tool-Description Poisoning & GhostAction CI Hijacks:** Silent tool-description edits or `pull_request_target` + unpinned third-party Actions exfiltrate keys before code ever runs.
   - **Store-Now-Decrypt-Later (SNDL) without Forward Secrecy:** Signing payloads doesn't encrypt them; static KEM keys don't protect past sessions after compromise.

---

## Quickstart (30 Seconds, Zero Network Required)

```bash
# 1. Scan any codebase (JS/TS/Python/Go/Rust/GitHub Actions) for 1H-2027 crypto + CI hijack risks
npx @cortex/aegis-verify --scan-cbom .

# 2. Output GitHub PR Markdown + live CNSA 2.0 Shield Badge
npx @cortex/aegis-verify --scan-cbom . --format markdown

# 3. Deterministic Pre-Sign Firewall (blocks hex keys, BIP-39 seeds, cryptanalysis abuse & numeric swaps)
npx @cortex/aegis-verify --claim "Stripe settled 49 USD" --evidence "Stripe ledger confirms 49 USD"

# 4. Offline RFC-9162 SHA-512 Merkle Transparency Proof Verifier
npx @cortex/aegis-verify --verify-proof proof.json --receipt-hash <sha512>
```

---

## Drop-In Zero-Secret GitHub Action (`permissions: contents: read`)

Designed against *GhostAction* and *hackerbot-claw* CI exploits: runs completely offline, requires **zero tokens or repository secrets**, and posts your live README Shield Badge in `$GITHUB_STEP_SUMMARY`.

```yaml
name: Aegis CNSA 2.0 & AI Security Scan
on: [push, pull_request]
permissions:
  contents: read
jobs:
  aegis-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: stringerc/aegis-verify@v1
        with:
          target-dir: '.'
          fail-on-critical: 'true'
```

---

## Sovereign v3 Threat Matrix (Hosted Clearinghouse vs. Open Core)

| Threat Vector | MIT Open Core (`@cortex/aegis-verify`) | Aegis Sovereign v3 Clearinghouse |
| :--- | :---: | :---: |
| Secret / `0x` key / BIP-39 / Numeric-Swap NLI Gate | ✅ Local (`0ms`) | ✅ Hosted + PQC Signed Receipt |
| AI Cryptanalytic Exploit Generation Block | ✅ Local | ✅ Audited in SHA-512 Hash Chain |
| Multi-Lang CBOM + `GhostAction` CI Hijack Scanner | ✅ Local CLI & Action | ✅ API + Insurer Audit Bundle |
| Hedged Context `ML-DSA-87` + `SLH-DSA-256f` + Verify-After-Sign | ❌ | ✅ (`0` fault-leak / cross-context replay) |
| **X-Wing `ML-KEM-1024` + Single-Use PQXDH Pre-Keys** | ❌ | ✅ (True PQ Forward Secrecy) |
| **2-of-2 OS Keychain Split Custody + Monotonic Epoch Floor** | ❌ | ✅ (Survives ECC *and* Lattice breaks) |
| **MCP Tool Manifest Pinning + CVE-2025-49596 CSRF Shield** | ❌ | ✅ (`403` evil cross-origin / `402` remote) |
| **Conditional Stripe Manual-Capture Escrow + `HTTP 402`** | ❌ | ✅ (Auto-captures on pass, voids on hallucination) |

---

## Hosted Clearinghouse Upgrades (`HTTP 402` / Stripe)

- **Pro Pass ($19):** Hosted CNSA 2.0 `ML-KEM-1024` + `ML-DSA-87` + `SLH-DSA-256f` receipt oracle & metered keys — https://buy.stripe.com/fZubJ14UvcMPbxydYI3cc03
- **Repo & CNSA 2.0 CBOM Audit Pack ($49):** Full remediation kit, badge & insurer-ready bundle before 1H 2027 — https://buy.stripe.com/eVq5kD1Ij28b9pq9Is3cc04
- **Done-For-You PQC Escrow & Guardrail Setup ($99):** Same-day PQXDH + Ring 0/1/2 + Stripe escrow integration — https://buy.stripe.com/bJedR9aeP4gjgRS4o83cc05
