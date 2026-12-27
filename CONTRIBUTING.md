# Contributing to leakveil

Thank you for helping improve `leakveil`! Because `leakveil` has **zero external dependencies** and auto-discovers provider rules, you can clone the repo and run the entire test suite immediately with Node.js 18+:

```bash
npm test
```

No `npm install`, Docker, or API keys required.

---

## How to Add a New Provider Detector (Zero Merge Conflicts)

`src/registry.js` automatically loads every `.js` file inside `src/providers/`. You **do not** need to edit any shared index file—just create two files:

### 1. Create `src/providers/<provider>.js`

```js
'use strict';

module.exports = [
  {
    id: 'example-api-key',
    provider: 'example',
    title: 'Example Service API Key',
    severity: 'critical', // 'low' | 'medium' | 'high' | 'critical'
    pattern: /\bex_live_[A-Za-z0-9]{32}\b/,
    minEntropy: 3.4
  }
];
```

### 2. Create `test/providers/<provider>.test.js`

> **Important (GitHub Push Protection Tip):** Never paste real secrets or literal unbroken live token strings into test files! Construct synthetic test tokens dynamically (for example `'ex_live_' + 'A9b8C7d6...'`) so GitHub's secret scanner does not mistake your unit test fixture for a real leaked key.

```js
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, redact } = require('../../src');

test('detects and redacts Example Service API keys', () => {
  const fakeToken = ['ex', 'live', 'A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4'].join('_');
  const input = `TOKEN=${fakeToken}`;

  const findings = scan(input);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'example-api-key');

  const redacted = redact(input);
  assert.equal(redacted.text, 'TOKEN=[REDACTED:EXAMPLE_API_KEY]');
});

test('ignores invalid or placeholder Example tokens', () => {
  const findings = scan('TOKEN=ex_live_YOUR_API_KEY_HERE');
  assert.equal(findings.length, 0);
});
```

### 3. Verify Locally

```bash
npm run lint:rules
npm test
```

Open a Pull Request referencing the issue number (e.g., `Closes #12`). Maintainers review clean PRs quickly!
