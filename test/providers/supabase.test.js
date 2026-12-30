'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, redact } = require('../../src');

const hexBody = ['9f2c7a41', 'b8e03d6f', '5a1c94e2', '7b60d831', 'c4e58a09'].join('');

function syntheticToken(prefix = 'sbp', body = hexBody) {
  return [prefix, '_', body].join('');
}

test('detects Supabase personal access tokens', () => {
  const token = syntheticToken();
  const findings = scan(`SUPABASE_ACCESS_TOKEN=${token}`);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'supabase-access-token');
  assert.equal(findings[0].provider, 'supabase');
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].match, token);
});

test('detects Supabase OAuth access tokens', () => {
  const token = syntheticToken(['sbp', 'oauth'].join('_'));
  const findings = scan(`SUPABASE_ACCESS_TOKEN=${token}`);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'supabase-access-token');
  assert.equal(findings[0].match, token);
});

test('detects uppercase hexadecimal Supabase access tokens', () => {
  const token = syntheticToken('sbp', hexBody.toUpperCase());
  const findings = scan(token);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'supabase-access-token');
});

test('redacts Supabase access tokens', () => {
  const token = syntheticToken();
  const redacted = redact(`SUPABASE_ACCESS_TOKEN=${token}`);

  assert.equal(redacted.count, 1);
  assert.equal(
    redacted.text,
    'SUPABASE_ACCESS_TOKEN=[REDACTED:SUPABASE_ACCESS_TOKEN]'
  );
});

test('ignores malformed Supabase access tokens', () => {
  const malformed = [
    syntheticToken('sbp', hexBody.slice(0, 39)),
    syntheticToken('sbp', `${hexBody}0`),
    syntheticToken('sbp', `${hexBody.slice(0, 39)}g`),
    syntheticToken('sbx'),
    syntheticToken('sbp', '0'.repeat(40)),
    ['sbp', '_', 'YOUR_ACCESS_TOKEN_HERE'].join('')
  ];

  for (const token of malformed) {
    assert.equal(scan(token).length, 0, token);
  }
});
