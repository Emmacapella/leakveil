'use strict';

module.exports = [
  {
    id: 'anthropic-api-key',
    provider: 'anthropic',
    title: 'Anthropic API Key',
    severity: 'critical',
    pattern: /\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,120}\b/,
    minEntropy: 3.4
  }
];
