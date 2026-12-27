'use strict';

module.exports = [
  {
    id: 'slack-token',
    provider: 'slack',
    title: 'Slack Bot, User, or App Token',
    severity: 'critical',
    pattern: /\bxox(?:b|p|a|r|s|e)-[0-9A-Za-z-]{20,120}\b/,
    minEntropy: 3.3
  },
  {
    id: 'slack-webhook-url',
    provider: 'slack',
    title: 'Slack Incoming Webhook URL',
    severity: 'high',
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,32}/,
    minEntropy: 3.5
  }
];
