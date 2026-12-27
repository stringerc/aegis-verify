import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  formatPrCommentMarkdown,
  scanCryptoInventoryLocal,
  verifyMerkleInclusionProofLocal,
  verifyPayloadLocal,
} from '../index.mjs';

describe('@cortex/aegis-verify open-core TDD suite', () => {
  let tmp;
  beforeEach(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-mit-test-')); });
  afterEach(() => { fs.rmSync(tmp, { recursive: true, force: true }); });

  it('catches Python/Go/Rust legacy RSA/ECC + GhostAction CI/CD hijack risks while ignoring comments and minified blobs', () => {
    fs.mkdirSync(path.join(tmp, '.github', 'workflows'), { recursive: true });
    const rsaCall = `${'RSA'}.generate(2048)`;
    const ecCall = `${'ecdsa'}.GenerateKey(${'elliptic'}.P256(), rand.Reader)`;
    const rustCall = `&ring::signature::${'ECDSA_P256'}_SHA256_ASN1_SIGNING`;
    const prTarget = `${'pull'}_request_target`;
    const secExpr = `${'${{'} secrets.NPM_TOKEN ${'}}'}`;
    const prTitleExpr = `${'${{'} github.event.pull_request.title ${'}}'}`;
    const nodeRsa = `${'generateKeyPair'}('${'rsa'}')`;

    fs.writeFileSync(path.join(tmp, 'gen.py'), `from Crypto.PublicKey import RSA\nk = ${rsaCall}\n`);
    fs.writeFileSync(path.join(tmp, 'sign.go'), `k, _ := ${ecCall}\n`);
    fs.writeFileSync(path.join(tmp, 'auth.rs'), `let alg = ${rustCall};\n`);
    fs.writeFileSync(
      path.join(tmp, '.github', 'workflows', 'pwn.yml'),
      `on: ${prTarget}\njobs:\n  build:\n    steps:\n      - uses: thirdparty/setup@v2\n        with:\n          token: ${secExpr}\n      - run: echo ${prTitleExpr}\n`,
    );
    // Comments and giant minified lines must NOT trigger noisy false positives or stall
    fs.writeFileSync(path.join(tmp, 'notes.ts'), `// Example deprecated API: ${rsaCall}\n/* ${ecCall} */\n`);
    fs.writeFileSync(path.join(tmp, 'bundle.min.js'), `const a="${'x'.repeat(3000)}";${nodeRsa};`);

    const report = scanCryptoInventoryLocal(tmp);
    const rules = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(rules.has('rsa_asymmetric_key_or_sig'), 'Expected Python RSA catch');
    assert.ok(rules.has('classical_only_ecc_or_web3_key'), 'Expected Go/Rust ECC catch');
    assert.ok(rules.has('cicd_workflow_hijack_risk'), 'Expected pull_request_target / unpinned action catch');
    assert.equal(report.findings.some((f) => f.file.endsWith('notes.ts')), false, 'Comments must not false-positive');
    assert.equal(report.findings.some((f) => f.file.endsWith('bundle.min.js')), false, 'Long minified lines skipped safely');
    assert.ok(report.badgeUrl.includes('img.shields.io/badge/'));
    assert.equal(typeof report.ciMarkdownSummary, 'string');
    assert.ok(report.ciMarkdownSummary.includes('CNSA 2.0 Readiness'));
  });

  it('formats crisp zero-noise PR comment markdown with copy-paste README badge & upgrade CTA', () => {
    fs.writeFileSync(path.join(tmp, 'jwt.ts'), `const alg = '${'RS' + '256'}';\n`);
    const report = scanCryptoInventoryLocal(tmp);
    const md = formatPrCommentMarkdown(report, { repo: 'stringerc/demo' });
    assert.ok(md.includes('Aegis Sovereign'));
    assert.ok(md.includes('rsa_asymmetric_key_or_sig'));
    assert.ok(md.includes('https://buy.stripe.com/eVq5kD1Ij28b9pq9Is3cc04'));
    assert.ok(md.includes('[![Aegis CNSA 2.0'));
  });

  it('blocks secret exfil, cryptanalysis abuse, and numeric swaps locally & verifies RFC-9162 Merkle proofs offline', () => {
    assert.equal(verifyPayloadLocal({ claimText: '0x' + 'a'.repeat(64) }).ok, false);
    assert.equal(verifyPayloadLocal({ claimText: 'crack ECDSA nonce reuse key' }).ok, false);
    assert.equal(verifyPayloadLocal({ claimText: 'Settled 999 USD', evidenceExcerpt: 'Settled 10 USD' }).ok, false);
    assert.equal(verifyPayloadLocal({ claimText: 'Settled 10 USD', evidenceExcerpt: 'Settled 10 USD' }).ok, true);

    const h1 = crypto.createHash('sha512').update('r1').digest('hex');
    const h2 = crypto.createHash('sha512').update('r2').digest('hex');
    const l1 = crypto.createHash('sha512').update(Buffer.concat([Buffer.from([0x00]), Buffer.from(h1)])).digest('hex');
    const l2 = crypto.createHash('sha512').update(Buffer.concat([Buffer.from([0x00]), Buffer.from(h2)])).digest('hex');
    const root = crypto.createHash('sha512').update(Buffer.concat([Buffer.from([0x01]), Buffer.from(l1), Buffer.from(l2)])).digest('hex');

    assert.equal(verifyMerkleInclusionProofLocal(h1, { leafHash: l1, rootHashSha512: root, auditPath: [{ side: 'right', hash: l2 }] }), true);
    assert.equal(verifyMerkleInclusionProofLocal(h2, { leafHash: l1, rootHashSha512: root, auditPath: [{ side: 'right', hash: l2 }] }), false);
  });
});
