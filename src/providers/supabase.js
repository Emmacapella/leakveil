'use strict';

module.exports = [
  {
    id: 'supabase-access-token',
    provider: 'supabase',
    title: 'Supabase Personal Access Token',
    severity: 'critical',
    pattern: /\bsbp(?:_oauth)?_[a-fA-F0-9]{40}\b/,
    minEntropy: 3.2
  }
];
