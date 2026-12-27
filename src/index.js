'use strict';

const { scan, SEVERITY_RANK } = require('./scanner');
const { redact, formatReplacement } = require('./redactor');
const { scanFiles, collectFiles } = require('./files');
const { loadRules, clearRuleCache } = require('./registry');
const { shannonEntropy, isLikelyPlaceholder } = require('./entropy');

module.exports = {
  scan,
  redact,
  scanFiles,
  collectFiles,
  loadRules,
  clearRuleCache,
  shannonEntropy,
  isLikelyPlaceholder,
  formatReplacement,
  SEVERITY_RANK
};
