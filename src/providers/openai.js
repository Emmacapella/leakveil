'use strict';

module.exports = [
  {
    id: 'openai-api-key',
    provider: 'openai',
    title: 'OpenAI API Key',
    severity: 'critical',
    pattern: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,160}\b/,
    minEntropy: 3.5
  },
  {
    id: 'openai-legacy-key',
    provider: 'openai',
    title: 'OpenAI Legacy API Key',
    severity: 'critical',
    pattern: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/,
    minEntropy: 3.5
  }
];
