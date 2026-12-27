'use strict';

/**
 * Computes Shannon entropy (bits per character) of a string.
 * Useful for filtering low-entropy placeholder values like "token_111111111111111111111111".
 *
 * @param {string} value
 * @returns {number}
 */
function shannonEntropy(value) {
  if (!value || typeof value !== 'string') {
    return 0;
  }

  const len = value.length;
  const counts = new Map();

  for (let i = 0; i < len; i += 1) {
    const ch = value[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }

  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return Number(entropy.toFixed(4));
}

/**
 * Checks whether a candidate string looks like an obvious placeholder or dummy value.
 *
 * @param {string} value
 * @returns {boolean}
 */
function isLikelyPlaceholder(value) {
  if (!value) return true;
  const lower = value.toLowerCase();

  const placeholderTokens = [
    'your_api_key',
    'your-api-key',
    'replace_me',
    'changeme',
    'example',
    'placeholder',
    'xxxxxxxx',
    '00000000',
    '12345678'
  ];

  for (const token of placeholderTokens) {
    if (lower.includes(token)) {
      return true;
    }
  }

  // Repeated single character runs of 10+ chars
  if (/(.)\1{9,}/.test(value)) {
    return true;
  }

  return false;
}

module.exports = {
  shannonEntropy,
  isLikelyPlaceholder
};
