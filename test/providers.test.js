'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan } = require('../src');

test('detects AWS Access Key ID and Secret Access Key assignment', () => {
  const awsId = 'AKIA' + '9F2M7Q4L8X3V6N1P';
  const awsSecret = 'wJalrXUtnFEMI' + '/K7MDENG/bPxRfiCY9Xk2Lm4Qp8';
  const input = `AWS_ACCESS_KEY_ID=${awsId}\nAWS_SECRET_ACCESS_KEY=${awsSecret}`;

  const findings = scan(input);
  assert.equal(findings.length, 2);
  assert.deepEqual(
    findings.map((f) => f.ruleId),
    ['aws-access-key-id', 'aws-secret-access-key']
  );
  assert.equal(findings[1].match, awsSecret);
});

test('detects Stripe live key and webhook secret', () => {
  const stripeKey = ['sk', 'live', '9aB8cD7eF6gH5iJ4kL3mN2oP1qR0'].join('_');
  const whSecret = 'whsec_' + '4tY6uI8oP0aS2dF4gH6jK8lZ0xC2vB4n';

  const findings = scan(`STRIPE_KEY=${stripeKey}\nWEBHOOK=${whSecret}`);
  assert.equal(findings.length, 2);
  assert.equal(findings[0].ruleId, 'stripe-secret-key');
  assert.equal(findings[1].ruleId, 'stripe-webhook-secret');
});

test('detects Slack bot token and incoming webhook URL', () => {
  const slackBot = ['xoxb', '847291038472', '918273645019', 'Ab9Cd8Ef7Gh6Ij5Kl4Mn3Op2'].join('-');
  const slackHook =
    'https://hooks.slack.com/services/' + 'T9K2M4P8Q1/B7X3V6N9L2/mQ4zR8wY2cH6jD1gS5fA9eT3';

  const findings = scan(`${slackBot}\n${slackHook}`);
  assert.equal(findings.length, 2);
  assert.equal(findings[0].ruleId, 'slack-token');
  assert.equal(findings[1].ruleId, 'slack-webhook-url');
});

test('detects PEM private key block', () => {
  const header = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----';
  const body = '\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n';
  const footer = '-----END ' + 'OPENSSH PRIVATE KEY-----';

  const findings = scan(header + body + footer);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'private-key-pem');
});

test('validates JWT header JSON to reject non-JWT dot strings', () => {
  const validHeader = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const validPayload = Buffer.from(JSON.stringify({ iss: 'auth.example', exp: 1999999999 })).toString('base64url');
  const validJwt = `${validHeader}.${validPayload}.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`;

  const invalidJwt = 'eyJub3Rqc29uMTIzNDU.eyJub3Rqc29uNjc4OTA.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

  assert.equal(scan(validJwt).length, 1);
  assert.equal(scan(invalidJwt).length, 0);
});
