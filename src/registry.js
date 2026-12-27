'use strict';

const fs = require('node:fs');
const path = require('node:path');

const PROVIDERS_DIR = path.join(__dirname, 'providers');

let cachedRules = null;

/**
 * Auto-discovers all provider rule modules inside `src/providers/*.js`.
 * Each file exports either a single rule object or an array of rule objects.
 *
 * This architecture allows contributors to add new secret detectors by adding
 * a single file in `src/providers/` without touching shared registry code.
 *
 * @returns {Array<object>}
 */
function loadRules() {
  if (cachedRules) {
    return cachedRules;
  }

  const files = fs
    .readdirSync(PROVIDERS_DIR)
    .filter((file) => file.endsWith('.js') && !file.startsWith('_'))
    .sort();

  const rules = [];

  for (const file of files) {
    const fullPath = path.join(PROVIDERS_DIR, file);
    const exported = require(fullPath);
    const entries = Array.isArray(exported) ? exported : [exported];

    for (const rule of entries) {
      if (!rule || !rule.id || !(rule.pattern instanceof RegExp)) {
        throw new Error(`Invalid detector rule in ${file}: missing "id" or RegExp "pattern"`);
      }
      rules.push({
        id: rule.id,
        provider: rule.provider || rule.id,
        title: rule.title || rule.id,
        severity: rule.severity || 'high',
        pattern: rule.pattern,
        secretGroup: typeof rule.secretGroup === 'number' ? rule.secretGroup : 0,
        minEntropy: typeof rule.minEntropy === 'number' ? rule.minEntropy : 0,
        validate: typeof rule.validate === 'function' ? rule.validate : null
      });
    }
  }

  cachedRules = rules;
  return rules;
}

/**
 * Resets cached rules (useful in tests).
 */
function clearRuleCache() {
  cachedRules = null;
}

module.exports = {
  loadRules,
  clearRuleCache
};
