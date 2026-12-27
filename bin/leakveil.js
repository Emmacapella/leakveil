#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { scan, redact, scanFiles, loadRules } = require('../src');
const pkg = require('../package.json');

function printHelp() {
  console.log(`leakveil v${pkg.version} — Zero-dependency secret scanner & prompt/log redactor

Usage:
  leakveil scan [paths...] [--json] [--min-severity <low|medium|high|critical>]
  leakveil redact [file] [--mode <mask|partial|hash>] [--output <file>]
  leakveil rules [--json]

Examples:
  leakveil scan .
  leakveil scan .env config/ --json
  leakveil redact server.log --mode hash
  cat prompt.txt | leakveil redact --mode mask
`);
}

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
  });
}

function parseFlags(args) {
  const positionals = [];
  const flags = {
    json: false,
    minSeverity: 'low',
    mode: 'mask',
    output: null,
    help: false,
    version: false
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') {
      flags.json = true;
    } else if (arg === '--help' || arg === '-h') {
      flags.help = true;
    } else if (arg === '--version' || arg === '-v') {
      flags.version = true;
    } else if (arg === '--min-severity' && args[i + 1]) {
      flags.minSeverity = args[++i];
    } else if (arg === '--mode' && args[i + 1]) {
      flags.mode = args[++i];
    } else if ((arg === '--output' || arg === '-o') && args[i + 1]) {
      flags.output = args[++i];
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

async function main() {
  const rawArgs = process.argv.slice(2);
  const { positionals, flags } = parseFlags(rawArgs);

  if (flags.version) {
    console.log(pkg.version);
    return;
  }

  const command = positionals[0];
  if (flags.help || !command) {
    printHelp();
    return;
  }

  if (command === 'rules') {
    const rules = loadRules().map((r) => ({
      id: r.id,
      provider: r.provider,
      severity: r.severity,
      title: r.title
    }));

    if (flags.json) {
      console.log(JSON.stringify(rules, null, 2));
      return;
    }

    console.log(`Loaded ${rules.length} detector rules:\n`);
    for (const r of rules) {
      console.log(`  [${r.severity.toUpperCase().padEnd(8)}] ${r.id.padEnd(24)} ${r.title}`);
    }
    return;
  }

  if (command === 'scan') {
    const targets = positionals.slice(1);

    if (targets.length === 0 && !process.stdin.isTTY) {
      const input = await readStdin();
      const findings = scan(input, { minSeverity: flags.minSeverity }).map((f) => ({
        ...f,
        match: undefined
      }));

      if (flags.json) {
        console.log(JSON.stringify({ findings }, null, 2));
      } else if (findings.length === 0) {
        console.log('No secrets detected in stdin.');
      } else {
        for (const f of findings) {
          console.log(
            `stdin:${f.line}:${f.column} [${f.severity.toUpperCase()}] ${f.ruleId} (${f.preview})`
          );
        }
      }
      process.exitCode = findings.length > 0 ? 1 : 0;
      return;
    }

    const scanTargets = targets.length > 0 ? targets : ['.'];
    const result = scanFiles(scanTargets, { minSeverity: flags.minSeverity });
    const safeFindings = result.findings.map((f) => ({
      file: path.relative(process.cwd(), f.file) || f.file,
      line: f.line,
      column: f.column,
      severity: f.severity,
      ruleId: f.ruleId,
      provider: f.provider,
      title: f.title,
      preview: f.preview
    }));

    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            filesScanned: result.filesScanned,
            totalFindings: safeFindings.length,
            findings: safeFindings
          },
          null,
          2
        )
      );
    } else if (safeFindings.length === 0) {
      console.log(`Scanned ${result.filesScanned} file(s): 0 secrets detected.`);
    } else {
      for (const f of safeFindings) {
        console.log(
          `${f.file}:${f.line}:${f.column} [${f.severity.toUpperCase()}] ${f.ruleId} — ${f.title} (${f.preview})`
        );
      }
      console.log(
        `\nFound ${safeFindings.length} secret(s) across ${result.filesScanned} scanned file(s).`
      );
    }

    process.exitCode = safeFindings.length > 0 ? 1 : 0;
    return;
  }

  if (command === 'redact') {
    const fileArg = positionals[1];
    let input = '';

    if (fileArg) {
      input = fs.readFileSync(path.resolve(fileArg), 'utf8');
    } else if (!process.stdin.isTTY) {
      input = await readStdin();
    } else {
      console.error('Error: Provide a file path or pipe text via stdin to "leakveil redact".');
      process.exitCode = 1;
      return;
    }

    const result = redact(input, {
      mode: flags.mode,
      minSeverity: flags.minSeverity
    });

    if (flags.output) {
      fs.writeFileSync(path.resolve(flags.output), result.text, 'utf8');
      console.error(`Redacted ${result.count} secret(s) -> ${flags.output}`);
    } else {
      process.stdout.write(result.text);
    }
    return;
  }

  console.error(`Unknown command: "${command}". Run "leakveil --help" for usage.`);
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err.message || err);
  process.exitCode = 1;
});
