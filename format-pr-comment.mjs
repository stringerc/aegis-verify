#!/usr/bin/env node
import fs from 'node:fs';
import { formatPrCommentMarkdown, scanCryptoInventoryLocal } from './index.mjs';

const args = process.argv.slice(2);
const scanIdx = args.indexOf('--scan');
const failIdx = args.indexOf('--fail-on-critical');

const targetDir = scanIdx >= 0 && args[scanIdx + 1] ? args[scanIdx + 1] : '.';
const failOnCritical = failIdx >= 0 ? args[failIdx + 1] !== 'false' : true;

const report = scanCryptoInventoryLocal(targetDir, { repo: process.env.GITHUB_REPOSITORY || '' });
const summaryMd = formatPrCommentMarkdown(report, { repo: process.env.GITHUB_REPOSITORY || '' });

if (process.env.GITHUB_STEP_SUMMARY) {
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summaryMd}\n`, 'utf8');
}
if (process.env.GITHUB_OUTPUT) {
  fs.appendFileSync(
    process.env.GITHUB_OUTPUT,
    [
      `score=${report.cnsa2ReadinessScore}`,
      `critical_count=${report.criticalCount}`,
      `compliant=${report.anthropic1H2027Compliant}`,
      `badge_url=${report.badgeUrl}`,
    ].join('\n') + '\n',
    'utf8',
  );
}

console.log(summaryMd);
if (failOnCritical && report.criticalCount > 0) {
  process.exit(1);
}
