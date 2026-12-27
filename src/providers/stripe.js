'use strict';

module.exports = [
  {
    id: 'stripe-secret-key',
    provider: 'stripe',
    title: 'Stripe Live Secret or Restricted Key',
    severity: 'critical',
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{24,99}\b/,
    minEntropy: 3.4
  },
  {
    id: 'stripe-webhook-secret',
    provider: 'stripe',
    title: 'Stripe Webhook Signing Secret',
    severity: 'high',
    pattern: /\bwhsec_[A-Za-z0-9]{24,99}\b/,
    minEntropy: 3.4
  }
];
