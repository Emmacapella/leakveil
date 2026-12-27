'use strict';

/**
 * Decodes a base64url segment and checks whether it parses into a valid JWT header JSON object.
 * Eliminates false positives on random dot-separated base64 strings.
 *
 * @param {string} token
 * @returns {boolean}
 */
function isValidJwtStructure(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return false;

  try {
    const normalized = parts[0].replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(normalized, 'base64').toString('utf8');
    const header = JSON.parse(json);
    return Boolean(header && typeof header === 'object' && typeof header.alg === 'string');
  } catch {
    return false;
  }
}

module.exports = [
  {
    id: 'jwt-token',
    provider: 'jwt',
    title: 'JSON Web Token (JWT)',
    severity: 'medium',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/,
    minEntropy: 3.6,
    validate: isValidJwtStructure
  }
];
