'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, shannonEntropy, isLikelyPlaceholder } = require('../src');

test('shannonEntropy returns 0 for empty input and high entropy for random tokens', () => {
  assert.equal(shannonEntropy(''), 0);
  assert.ok(shannonEntropy('aaaaaa') < 0.1);
  assert.ok(shannonEntropy('A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4') > 4.0);
});

test('isLikelyPlaceholder catches dummy and repeated-character values', () => {
  assert.equal(isLikelyPlaceholder('key_YOUR_API_KEY_HERE'), true);
  assert.equal(isLikelyPlaceholder('ghp_' + 'x'.repeat(36)), true);
  assert.equal(isLikelyPlaceholder('ghp_' + 'A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4Q3r2'), false);
});

test('scan tracks accurate 1-based line and column locations across multiline files', () => {
  const fakeGh = 'ghp_' + 'A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4Q3r2';
  const text = ['# App config', 'PORT=3000', `GITHUB_TOKEN=${fakeGh}`, 'DEBUG=false'].join('\n');

  const findings = scan(text);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'github-pat');
  assert.equal(findings[0].line, 3);
  assert.equal(findings[0].column, 14);
});

test('scan filters by minSeverity and ignoreRules', () => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: 'user_94812', role: 'admin' })).toString('base64url');
  const jwt = `${header}.${payload}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`;
  const fakeAnt = ['sk', 'ant', 'api03', 'K8mP2vX9qL4zR7nW3yC6bH1jD5gS0fA8eT2u'].join('-');

  const input = `JWT=${jwt}\nCLAUDE=${fakeAnt}`;

  const highOnly = scan(input, { minSeverity: 'high' });
  assert.equal(highOnly.length, 1);
  assert.equal(highOnly[0].ruleId, 'anthropic-api-key');

  const ignored = scan(input, { ignoreRules: ['anthropic-api-key'] });
  assert.equal(ignored.length, 1);
  assert.equal(ignored[0].ruleId, 'jwt-token');
});
