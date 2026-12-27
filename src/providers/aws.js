'use strict';

module.exports = [
  {
    id: 'aws-access-key-id',
    provider: 'aws',
    title: 'AWS IAM Access Key ID',
    severity: 'high',
    pattern: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/,
    minEntropy: 3.0
  },
  {
    id: 'aws-secret-access-key',
    provider: 'aws',
    title: 'AWS Secret Access Key Assignment',
    severity: 'critical',
    pattern: /\b(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/,
    secretGroup: 1,
    minEntropy: 3.8
  }
];
