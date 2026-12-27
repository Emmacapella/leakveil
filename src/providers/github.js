'use strict';

module.exports = [
  {
    id: 'github-pat',
    provider: 'github',
    title: 'GitHub Personal Access or App Token',
    severity: 'critical',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/,
    minEntropy: 3.5
  },
  {
    id: 'github-fine-grained-pat',
    provider: 'github',
    title: 'GitHub Fine-Grained Personal Access Token',
    severity: 'critical',
    pattern: /\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b/,
    minEntropy: 3.6
  }
];
