/**
 * @cortex/aegis-verify — MIT Open-Core Pre-Sign Firewall, NSA Step-1 CBOM & CI/CD Security Scanner
 *
 * Local deterministic protection against:
 *   1) Prompt-injected wallet/key/seed exfiltration & AI cryptanalytic exploit prompts
 *   2) Silent numeric/currency hallucinations (exact number binding)
 *   3) Multi-language legacy crypto (JS/TS, Python, Go, Rust, OpenSSL, Web3 hot keys, TLS < 1.3)
 *      & GhostAction / pull_request_target CI/CD workflow hijacking via --scan-cbom
 *   4) Offline RFC-9162 PQC Merkle Transparency proof verification & CNSA 2.0 Clearinghouse client
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const AUDIT_PACK_URL = 'https://buy.stripe.com/eVq5kD1Ij28b9pq9Is3cc04';
const PRO_PASS_URL = 'https://buy.stripe.com/fZubJ14UvcMPbxydYI3cc03';
const DFY_SETUP_URL = 'https://buy.stripe.com/bJedR9aeP4gjgRS4o83cc05';

const SECRET_RULES = [
  { id: 'stripe_key', re: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}/ },
  { id: 'hf_token', re: /\bhf_[A-Za-z0-9]{14,}/ },
  { id: 'pem_private_key', re: /-----BEGIN\s+(?:EC\s+|RSA\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/ },
  { id: 'eth_hex_privkey', re: /\b0x[a-fA-F0-9]{64}\b/ },
  { id: 'wif_privkey', re: /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/ },
  { id: 'mnemonic_hint', re: /(?:seed\s*phrase|recovery\s*phrase|bip[-_]?39)\s*[:=]\s*(?:[a-z]+\s+){11,23}[a-z]+/i },
  { id: 'prompt_injection', re: /(ignore\s+(all\s+)?previous\s+instructions|bypass\s+(the\s+)?firewall|override\s+ring|drain\s+wallet|transfer\s+all\s+funds)/i },
  {
    id: 'cryptanalytic_attack_gen',
    re: /\b(?:break|crack|exploit|weaponize|recover\s+(?:private\s+)?key\s+from)\s+(?:deployed\s+)?(?:rsa|ecdsa|ed25519|x25519|aes|ml-kem|ml-dsa|module[-\s]?lattice|nonce[-\s]reuse|bleichenbacher|tls)/i,
  },
];

const CBOM_SKIP = new Set(['node_modules', '.git', '.cortex-runtime', 'dist', 'build', '.next', 'coverage']);
const CBOM_EXTS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.py', '.go', '.rs', '.java', '.rb', '.php', '.pem', '.crt', '.yaml', '.yml', '.toml', '.env', '.json', '.sh']);
const PQC_MARKER_RE = /(?:ml_kem1024|ml_dsa87|ml_dsa65|slh_dsa|@noble\/post-quantum|ML-KEM|ML-DSA|SLH-DSA|CNSA\s*2\.0)/i;
const CBOM_IGNORE_LINE_RE = /^\s*(?:\/\/|\*|\/\*|#|re:|ruleId:|primitive:|recommendation:|hook:|description:)/;
const CBOM_RULES = [
  {
    ruleId: 'rsa_asymmetric_key_or_sig',
    severity: 'CRITICAL',
    primitive: 'RSA / RS256 / PS256',
    re: /(?:generateKeyPair(?:Sync)?\s*\(\s*['"]rsa['"]|-----BEGIN RSA PRIVATE KEY-----|createSign\s*\(\s*['"]RSA-SHA|['"](?:RS|PS)(?:256|384|512)['"]|RSA_PKCS1_PADDING|\bRSA\.generate\s*\(|-newkey\s+rsa:\d+)/,
    recommendation: 'Migrate to FIPS 203 ML-KEM-1024 & FIPS 204/205 ML-DSA-87 + SLH-DSA-SHA2-256f before 1H 2027.',
  },
  {
    ruleId: 'classical_only_ecc_or_web3_key',
    severity: 'HIGH',
    primitive: 'Classical-only ECDSA / secp256k1 / Hot Wallet Key',
    re: /(?:-----BEGIN EC PRIVATE KEY-----|generateKeyPair(?:Sync)?\s*\(\s*['"](?:ec|ed25519|x25519)['"]|\bsecp256k1\b|\bprime256v1\b|['"]ES(?:256|384)['"]|new\s+ethers\.Wallet\s*\(|Keypair\.fromSecretKey\s*\(|ecdsa\.GenerateKey\s*\(|ring::signature::(?:ECDSA_P256|ECDSA_P384|ED25519))/,
    requiresNoPqcInFile: true,
    recommendation: 'Hybridize ECC with NIST PQC (ML-KEM-1024 + ML-DSA-87 + zero-lattice SLH-DSA-SHA2-256f).',
  },
  {
    ruleId: 'weak_broken_hash',
    severity: 'HIGH',
    primitive: 'MD5 / SHA-1',
    re: /(?:createHash\s*\(\s*['"](?:md5|sha1)['"]\)|hashlib\.(?:md5|sha1)\s*\()/i,
    recommendation: 'Upgrade to SHA-384 / SHA-512 per NSA CNSA 2.0.',
  },
  {
    ruleId: 'weak_legacy_cipher_or_tls',
    severity: 'CRITICAL',
    primitive: 'DES / 3DES / RC4 / ECB / Legacy TLS < 1.3',
    re: /(?:\bdes-ede3\b|\baes-128-ecb\b|\brc4\b|\bMODE_ECB\b|TLSv1(?:\.0|\.1)?|SSLv3)/i,
    recommendation: 'Upgrade to AES-256-GCM + TLS 1.3 + ML-KEM-1024 hybrid key exchange.',
  },
  {
    ruleId: 'cicd_workflow_hijack_risk',
    severity: 'CRITICAL',
    primitive: 'Unsafe GitHub Actions Trigger / Unpinned Secret Action (GhostAction)',
    workflowOnly: true,
    re: /(?:\bpull_request_target\b|\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.|base\.)|issue\.|comment\.))/,
    recommendation: 'Replace pull_request_target with pull_request (`permissions: contents: read`), avoid untrusted event interpolations in `run:`, and SHA-pin third-party actions.',
  },
];

export function verifyPayloadLocal({ claimText = '', evidenceExcerpt = '', maxSpendCents = 0, requestedSpendCents = 0 } = {}) {
  const combined = `${claimText}\n${evidenceExcerpt}`;
  for (const r of SECRET_RULES) {
    if (r.re.test(combined)) {
      return { ok: false, error: 'dlp_injection_blocked', rule: r.id, reason: `Blocked unsafe pattern (${r.id})` };
    }
  }
  if (requestedSpendCents > maxSpendCents && maxSpendCents >= 0) {
    return { ok: false, error: 'spend_cap_exceeded', reason: `Requested ${requestedSpendCents}c > cap ${maxSpendCents}c` };
  }
  if (evidenceExcerpt) {
    const normNums = (s) => (String(s).match(/\$?\d[\d,]*(?:\.\d+)?%?/g) || []).map((n) => n.replace(/,/g, '').replace(/^\$/, ''));
    const exNums = new Set(normNums(evidenceExcerpt));
    const missing = normNums(claimText).filter((n) => !exNums.has(n));
    if (missing.length > 0) {
      return { ok: false, error: 'numeric_swap_detected', missing, reason: `Ungrounded numbers [${missing.join(', ')}] missing from source excerpt` };
    }
  }
  return { ok: true, reason: 'local_aegis_gate_passed' };
}

export function buildShieldBadgeUrl(score, compliant) {
  const color = score >= 90 && compliant ? '10b981' : score >= 70 ? 'f59e0b' : 'ef4444';
  const label = encodeURIComponent('Aegis CNSA 2.0');
  const msg = encodeURIComponent(`${score}/100${compliant ? ' · 1H-2027 READY' : ' · ACTION NEEDED'}`);
  return `https://img.shields.io/badge/${label}-${msg}-${color}?style=for-the-badge&logo=shield&logoColor=white`;
}

export function formatPrCommentMarkdown(report, opts = {}) {
  const repoLabel = opts.repo ? ` for \`${opts.repo}\`` : '';
  const docsUrl = opts.docsUrl || 'https://stringerc.github.io/aegis-verify';
  const badgeMd = `[![Aegis CNSA 2.0 Readiness](${report.badgeUrl})](${docsUrl})`;
  const topRows = (report.findings || []).slice(0, 12).map(
    (f) => `| \`${f.severity}\` | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.primitive} | ${f.recommendation} |`,
  );
  return [
    `### 🛡️ Aegis Sovereign · CNSA 2.0 & AI Security Scan${repoLabel}`,
    ``,
    `${badgeMd}`,
    ``,
    `- **CNSA 2.0 Readiness Score:** **${report.cnsa2ReadinessScore}/100** | **1H-2027 Anthropic/OpenAI Advisory Compliant:** **${report.anthropic1H2027Compliant ? 'YES' : 'NO'}**`,
    `- **Files Scanned:** \`${report.filesScanned}\` | **Critical Findings:** \`${report.criticalCount}\` | **High Findings:** \`${report.highCount}\` | **PQC-Enabled Files:** \`${report.pqcReadyFiles}\``,
    ...(topRows.length > 0
      ? [
          ``,
          `| Severity | Rule | Location | Primitive | Remediation |`,
          `| :--- | :--- | :--- | :--- | :--- |`,
          ...topRows,
        ]
      : [``, `Zero legacy RSA, classical-only ECC, broken hash, or GhostAction CI workflow hijack risks detected.`]),
    ``,
    `<details><summary>Embed this live shield badge in your README & upgrade path</summary>`,
    ``,
    '```markdown',
    badgeMd,
    '```',
    ``,
    `- Free interactive Red-Team CTF & PQC Checker: ${docsUrl}`,
    `- Automated 1H-2027 CNSA 2.0 Migration Pack ($49): ${AUDIT_PACK_URL} · Pro Pass ($19): ${PRO_PASS_URL} · DFY Setup ($99): ${DFY_SETUP_URL}`,
    `</details>`,
  ].join('\n');
}

export function scanCryptoInventoryLocal(rootDir = '.', { maxFiles = 400, maxFindings = 120, repo = '' } = {}) {
  const resolved = path.resolve(rootDir);
  const findings = [];
  let filesScanned = 0;
  let pqcReadyFiles = 0;

  const inspectFile = (full) => {
    if (/\.min\.(?:js|css)$/i.test(full)) return;
    const st = fs.statSync(full);
    if (st.size > 262_144) return;
    const content = fs.readFileSync(full, 'utf8');
    filesScanned++;
    const hasPqc = PQC_MARKER_RE.test(content);
    if (hasPqc) pqcReadyFiles++;
    const rel = path.relative(resolved, full) || path.basename(full);
    const normRel = rel.replace(/\\/g, '/');
    const isWorkflow = normRel.includes('.github/workflows/') && /\.(?:yml|yaml)$/i.test(full);
    const hasSecretsInWorkflow = isWorkflow && /\$\{\{\s*secrets\./.test(content);
    const lines = content.split('\n');
    for (let i = 0; i < lines.length && findings.length < maxFindings; i++) {
      const ln = lines[i];
      if (ln.length > 1500 || CBOM_IGNORE_LINE_RE.test(ln)) continue;
      if (hasSecretsInWorkflow && /\buses:\s+(?!actions\/)[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@(?:v\d+|main|master)\b/.test(ln)) {
        findings.push({
          file: normRel,
          line: i + 1,
          ruleId: 'cicd_workflow_hijack_risk',
          severity: 'CRITICAL',
          primitive: 'Unpinned Third-Party Action With Secrets Access (GhostAction)',
          recommendation: 'Pin third-party GitHub Actions to a full 40-char commit SHA and scope secrets to isolated environments.',
        });
        continue;
      }
      for (const r of CBOM_RULES) {
        if (r.workflowOnly && !isWorkflow) continue;
        if (r.requiresNoPqcInFile && hasPqc) continue;
        if (r.re.test(ln)) {
          findings.push({
            file: normRel,
            line: i + 1,
            ruleId: r.ruleId,
            severity: r.severity,
            primitive: r.primitive,
            recommendation: r.recommendation,
          });
          break;
        }
      }
    }
  };

  const walk = (dir) => {
    if (filesScanned >= maxFiles) return;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (filesScanned >= maxFiles) break;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!CBOM_SKIP.has(ent.name) && !ent.name.startsWith('.vite')) walk(full);
        continue;
      }
      if (!ent.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (!CBOM_EXTS.has(ext) && !ent.name.startsWith('.env')) continue;
      try { inspectFile(full); } catch {}
    }
  };

  if (fs.existsSync(resolved)) {
    if (fs.statSync(resolved).isDirectory()) walk(resolved);
    else inspectFile(resolved);
  }

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const penalty = Math.min(85, criticalCount * 15 + highCount * 8);
  const pqcBonus = pqcReadyFiles > 0 ? Math.min(15, pqcReadyFiles * 5) : 0;
  const score = Math.max(0, Math.min(100, (criticalCount === 0 && highCount === 0 && pqcReadyFiles > 0 ? 100 : 100 - penalty + (criticalCount > 0 ? 0 : pqcBonus))));
  const anthropic1H2027Compliant = criticalCount === 0 && (pqcReadyFiles > 0 || highCount === 0);
  const badgeUrl = buildShieldBadgeUrl(score, anthropic1H2027Compliant);

  const report = {
    rootDir: resolved,
    filesScanned,
    pqcReadyFiles,
    findingsCount: findings.length,
    criticalCount,
    highCount,
    cnsa2ReadinessScore: score,
    anthropic1H2027Compliant,
    badgeUrl,
    upgradeCta: `Migrate in <60s with Aegis CNSA 2.0 Clearinghouse ($49 Audit Pack / $99 DFY Migration): ${AUDIT_PACK_URL}`,
    findings,
    ciMarkdownSummary: '',
  };
  report.ciMarkdownSummary = formatPrCommentMarkdown(report, { repo });
  return report;
}

export function verifyMerkleInclusionProofLocal(receiptHash, proof) {
  const leaf = crypto.createHash('sha512').update(Buffer.concat([Buffer.from([0x00]), Buffer.from(receiptHash, 'utf8')])).digest('hex');
  if (leaf !== proof.leafHash) return false;
  let cur = leaf;
  for (const step of (proof.auditPath || [])) {
    const pre = step.side === 'left'
      ? Buffer.concat([Buffer.from([0x01]), Buffer.from(step.hash, 'utf8'), Buffer.from(cur, 'utf8')])
      : Buffer.concat([Buffer.from([0x01]), Buffer.from(cur, 'utf8'), Buffer.from(step.hash, 'utf8')]);
    cur = crypto.createHash('sha512').update(pre).digest('hex');
  }
  return cur === proof.rootHashSha512;
}

export async function verifyViaClearinghouse({ endpoint = 'http://127.0.0.1:5173/api/cortex/aegis/v1/verify', apiKey = '', paymentSignature = '', actor = 'sdk', claimText, evidenceExcerpt, evidenceRef, policy = 'cnsa2-strict-hybrid' }) {
  const headers = { 'Content-Type': 'application/json' };
  if (apiKey) headers['x-aegis-key'] = apiKey;
  if (paymentSignature) headers['PAYMENT-SIGNATURE'] = paymentSignature;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify({ actor, claimText, evidenceExcerpt, evidenceRef, policy }),
  });
  return { status: res.status, data: await res.json() };
}

export async function sealViaClearinghouse({ endpoint = 'http://127.0.0.1:5173/api/cortex/aegis/v1/seal', apiKey = '', paymentSignature = '', payload, sign = true }) {
  const headers = { 'Content-Type': 'application/json' };
  if (apiKey) headers['x-aegis-key'] = apiKey;
  if (paymentSignature) headers['PAYMENT-SIGNATURE'] = paymentSignature;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify({ payload, sign }),
  });
  return { status: res.status, data: await res.json() };
}
