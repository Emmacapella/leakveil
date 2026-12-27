'use strict';

const crypto = require('node:crypto');
const { scan } = require('./scanner');

/**
 * Formats a replacement token for a detected secret according to the chosen mode.
 *
 * Modes:
 * - 'mask' (default): [REDACTED:RULE_ID]
 * - 'partial': keeps first 4 and last 4 chars for log debugging (falls back to mask if short)
 * - 'hash': [REDACTED:RULE_ID:8char_sha256] so recurring tokens remain correlatable in prompts/logs
 *
 * @param {object} finding
 * @param {'mask' | 'partial' | 'hash'} mode
 * @returns {string}
 */
function formatReplacement(finding, mode) {
  const label = finding.ruleId.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
  const secret = finding.match;

  if (mode === 'partial') {
    if (secret.length <= 12) {
      return `[REDACTED:${label}]`;
    }
    return `${secret.slice(0, 4)}...[REDACTED:${label}]...${secret.slice(-4)}`;
  }

  if (mode === 'hash') {
    const digest = crypto.createHash('sha256').update(secret).digest('hex').slice(0, 8);
    return `[REDACTED:${label}:${digest}]`;
  }

  return `[REDACTED:${label}]`;
}

/**
 * Redacts all detected secrets in an input string.
 *
 * @param {string} text
 * @param {object} [options]
 * @param {'mask' | 'partial' | 'hash'} [options.mode='mask']
 * @returns {{ text: string, count: number, findings: Array<object> }}
 */
function redact(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return { text: text || '', count: 0, findings: [] };
  }

  const mode = options.mode || 'mask';
  const findings = scan(text, options);

  if (findings.length === 0) {
    return { text, count: 0, findings: [] };
  }

  let cursor = 0;
  const chunks = [];

  for (const finding of findings) {
    if (finding.index > cursor) {
      chunks.push(text.slice(cursor, finding.index));
    }
    chunks.push(formatReplacement(finding, mode));
    cursor = finding.index + finding.length;
  }

  if (cursor < text.length) {
    chunks.push(text.slice(cursor));
  }

  return {
    text: chunks.join(''),
    count: findings.length,
    findings
  };
}

module.exports = {
  redact,
  formatReplacement
};
