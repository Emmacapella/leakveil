'use strict';

const { loadRules } = require('./registry');
const { shannonEntropy, isLikelyPlaceholder } = require('./entropy');

const SEVERITY_RANK = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

/**
 * Builds an array of newline offsets for fast O(log n) index -> line/column lookup.
 *
 * @param {string} text
 * @returns {number[]}
 */
function computeLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

/**
 * Converts a 0-based character index into 1-based { line, column }.
 *
 * @param {number[]} lineStarts
 * @param {number} index
 * @returns {{ line: number, column: number }}
 */
function getLocation(lineStarts, index) {
  let low = 0;
  let high = lineStarts.length - 1;

  while (low <= high) {
    const mid = (low + high) >>> 1;
    if (lineStarts[mid] <= index) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }

  const lineIndex = Math.max(0, high);
  return {
    line: lineIndex + 1,
    column: index - lineStarts[lineIndex] + 1
  };
}

/**
 * Creates a safe truncated preview of a secret value.
 *
 * @param {string} secret
 * @returns {string}
 */
function maskPreview(secret) {
  if (secret.length <= 8) {
    return '*'.repeat(secret.length);
  }
  return `${secret.slice(0, 4)}...${secret.slice(-4)}`;
}

/**
 * Deduplicates overlapping findings, preferring longer or higher-severity matches.
 *
 * @param {Array<object>} findings
 * @returns {Array<object>}
 */
function deduplicateOverlaps(findings) {
  if (findings.length <= 1) return findings;

  const sorted = [...findings].sort((a, b) => {
    if (a.index !== b.index) return a.index - b.index;
    if (b.length !== a.length) return b.length - a.length;
    return (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
  });

  const kept = [];
  for (const item of sorted) {
    const prev = kept[kept.length - 1];
    const itemEnd = item.index + item.length;
    const prevEnd = prev ? prev.index + prev.length : -1;

    if (!prev || item.index >= prevEnd) {
      kept.push(item);
    }
  }

  return kept;
}

/**
 * Scans an input string for exposed secrets and credentials.
 *
 * @param {string} text
 * @param {object} [options]
 * @param {string} [options.minSeverity='low']
 * @param {string[]} [options.onlyRules]
 * @param {string[]} [options.ignoreRules]
 * @param {boolean} [options.allowPlaceholders=false]
 * @param {Array<object>} [options.customRules]
 * @returns {Array<object>}
 */
function scan(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return [];
  }

  const minRank = SEVERITY_RANK[options.minSeverity || 'low'] || 1;
  const onlySet = options.onlyRules ? new Set(options.onlyRules) : null;
  const ignoreSet = options.ignoreRules ? new Set(options.ignoreRules) : null;

  const rules = [...loadRules(), ...(options.customRules || [])];
  const lineStarts = computeLineStarts(text);
  const findings = [];

  for (const rule of rules) {
    if (onlySet && !onlySet.has(rule.id)) continue;
    if (ignoreSet && ignoreSet.has(rule.id)) continue;
    if ((SEVERITY_RANK[rule.severity] || 0) < minRank) continue;

    const flags = rule.pattern.flags.includes('g')
      ? rule.pattern.flags
      : `${rule.pattern.flags}g`;
    const regex = new RegExp(rule.pattern.source, flags);

    let match;
    while ((match = regex.exec(text)) !== null) {
      const fullMatch = match[0];
      const secret =
        rule.secretGroup > 0 && match[rule.secretGroup]
          ? match[rule.secretGroup]
          : fullMatch;

      const secretOffsetInMatch =
        rule.secretGroup > 0 ? fullMatch.indexOf(secret) : 0;
      const secretIndex =
        match.index + (secretOffsetInMatch >= 0 ? secretOffsetInMatch : 0);

      if (!options.allowPlaceholders && isLikelyPlaceholder(secret)) {
        continue;
      }

      const entropy = shannonEntropy(secret);
      if (rule.minEntropy && entropy < rule.minEntropy) {
        continue;
      }

      if (rule.validate && !rule.validate(secret, match)) {
        continue;
      }

      const { line, column } = getLocation(lineStarts, secretIndex);

      findings.push({
        ruleId: rule.id,
        provider: rule.provider,
        title: rule.title,
        severity: rule.severity,
        match: secret,
        preview: maskPreview(secret),
        entropy,
        index: secretIndex,
        length: secret.length,
        line,
        column
      });

      if (match.index === regex.lastIndex) {
        regex.lastIndex += 1;
      }
    }
  }

  return deduplicateOverlaps(findings);
}

module.exports = {
  scan,
  SEVERITY_RANK
};
