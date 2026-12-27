#!/usr/bin/env node
import fs from 'node:fs';
import {
  scanCryptoInventoryLocal,
  sealViaClearinghouse,
  verifyMerkleInclusionProofLocal,
  verifyPayloadLocal,
  verifyViaClearinghouse,
} from './index.mjs';

const args = process.argv.slice(2);
const fmtIdx = args.indexOf('--format');
const format = fmtIdx >= 0 ? (args[fmtIdx + 1] || 'json') : 'json';

const proofIdx = args.indexOf('--verify-proof');
if (proofIdx >= 0) {
  const hashIdx = args.indexOf('--receipt-hash');
  const receiptHash = hashIdx >= 0 ? (args[hashIdx + 1] || '') : '';
  const proofInput = args[proofIdx + 1] || '';
  const proof = fs.existsSync(proofInput) ? JSON.parse(fs.readFileSync(proofInput, 'utf8')) : JSON.parse(proofInput);
  const ok = verifyMerkleInclusionProofLocal(receiptHash || proof.receiptHash || '', proof);
  console.log(JSON.stringify({ ok, seq: proof.seq ?? null, rootHashSha512: proof.rootHashSha512 }, null, 2));
  process.exit(ok ? 0 : 1);
}

const cbomIdx = args.indexOf('--scan-cbom');
if (cbomIdx >= 0) {
  const targetDir = args[cbomIdx + 1] && !args[cbomIdx + 1].startsWith('--') ? args[cbomIdx + 1] : '.';
  const failFlag = !args.includes('--no-fail');
  const report = scanCryptoInventoryLocal(targetDir, { repo: process.env.GITHUB_REPOSITORY || '' });
  console.log(format === 'markdown' ? report.ciMarkdownSummary : JSON.stringify(report, null, 2));
  process.exit(failFlag && report.criticalCount > 0 ? 1 : 0);
}

const claimIdx = args.indexOf('--claim');
const evIdx = args.indexOf('--evidence');
const refIdx = args.indexOf('--ref');
const cloudFlag = args.includes('--cloud');
const sealFlag = args.includes('--seal');

const claimText = claimIdx >= 0 ? (args[claimIdx + 1] || '') : args.filter((a) => !a.startsWith('--')).join(' ');
const evidenceExcerpt = evIdx >= 0 ? (args[evIdx + 1] || '') : '';
const evidenceRef = refIdx >= 0 ? (args[refIdx + 1] || 'cli:local') : 'cli:local';

if (!claimText) {
  console.log('Usage: npx aegis-verify --claim "<text>" [--evidence "<excerpt>"] [--cloud] [--seal] | --scan-cbom <dir> [--format json|markdown] | --verify-proof <file|json>');
  process.exit(0);
}

const local = verifyPayloadLocal({ claimText, evidenceExcerpt });
if (!local.ok || (!cloudFlag && !sealFlag)) {
  console.log(JSON.stringify(local, null, 2));
  process.exit(local.ok ? 0 : 1);
}

if (sealFlag) {
  const sealed = await sealViaClearinghouse({
    endpoint: process.env.AEGIS_SEAL_URL || 'http://127.0.0.1:5173/api/cortex/aegis/v1/seal',
    apiKey: process.env.AEGIS_API_KEY || '',
    payload: { claimText, evidenceRef },
  });
  console.log(JSON.stringify(sealed, null, 2));
  process.exit(sealed.status === 200 ? 0 : 1);
}

const remote = await verifyViaClearinghouse({
  endpoint: process.env.AEGIS_URL || 'http://127.0.0.1:5173/api/cortex/aegis/v1/verify',
  apiKey: process.env.AEGIS_API_KEY || '',
  claimText,
  evidenceExcerpt,
  evidenceRef,
});
console.log(JSON.stringify(remote, null, 2));
process.exit(remote.status === 200 ? 0 : 1);
