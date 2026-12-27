'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'leakveil.js');

test('CLI rules --json outputs loaded detector metadata', () => {
  const out = execFileSync(process.execPath, [CLI_PATH, 'rules', '--json'], {
    encoding: 'utf8'
  });
  const rules = JSON.parse(out);
  assert.ok(Array.isArray(rules));
  assert.ok(rules.length >= 12);
});

test('CLI scan exits with code 1 when a secret is present and 0 when clean', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leakveil-test-'));
  const cleanFile = path.join(tmpDir, 'clean.env');
  const leakyFile = path.join(tmpDir, 'leaky.env');

  try {
    fs.writeFileSync(cleanFile, 'PORT=8080\nNODE_ENV=production\n', 'utf8');
    const cleanOut = execFileSync(process.execPath, [CLI_PATH, 'scan', cleanFile], {
      encoding: 'utf8'
    });
    assert.match(cleanOut, /0 secrets detected/);

    const fakeToken = 'ghp_' + 'M4n5B6v7C8x9Z0l1K2j3H4g5F6d7S8a9Q0w1';
    fs.writeFileSync(leakyFile, `GH_TOKEN=${fakeToken}\n`, 'utf8');

    let exitStatus = 0;
    try {
      execFileSync(process.execPath, [CLI_PATH, 'scan', leakyFile, '--json'], {
        encoding: 'utf8'
      });
    } catch (err) {
      exitStatus = err.status;
      const parsed = JSON.parse(err.stdout);
      assert.equal(parsed.totalFindings, 1);
      assert.equal(parsed.findings[0].ruleId, 'github-pat');
    }
    assert.equal(exitStatus, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
