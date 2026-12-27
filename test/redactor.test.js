'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { redact } = require('../src');

test('redact masks secrets by default', () => {
  const fakeOpenAi = ['sk', 'proj', 'M9nB8vC7xZ6lK5jH4gF3dS2aQ1wE0rT9yU8i'].join('-');
  const result = redact(`Authorization: Bearer ${fakeOpenAi}`);

  assert.equal(result.count, 1);
  assert.equal(result.text, 'Authorization: Bearer [REDACTED:OPENAI_API_KEY]');
});

test('redact hash mode produces deterministic fingerprints for identical tokens', () => {
  const tokenA = ['sk', 'ant', 'api03', 'R4tY6uI8oP0aS2dF4gH6jK8lZ0xC2vB4nM6q'].join('-');
  const tokenB = ['sk', 'ant', 'api03', 'W1eR3tY5uI7oP9aS2dF4gH6jK8lZ0xC2vB4n'].join('-');

  const prompt = `First call used ${tokenA}, retry used ${tokenA}, fallback used ${tokenB}.`;
  const result = redact(prompt, { mode: 'hash' });

  assert.equal(result.count, 3);
  const matches = result.text.match(/\[REDACTED:ANTHROPIC_API_KEY:([0-9a-f]{8})\]/g);
  assert.equal(matches.length, 3);
  assert.equal(matches[0], matches[1]);
  assert.notEqual(matches[0], matches[2]);
});

test('redact partial mode retains prefix and suffix for local debugging', () => {
  const fakeGh = 'ghp_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2';
  const result = redact(`token=${fakeGh}`, { mode: 'partial' });

  assert.equal(result.text, 'token=ghp_...[REDACTED:GITHUB_PAT]...J3i2');
});
