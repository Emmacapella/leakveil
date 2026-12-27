import cjs from './index.js';

export const {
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
} = cjs;

export default cjs;
