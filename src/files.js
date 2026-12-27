'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { scan } = require('./scanner');

const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.turbo',
  'vendor',
  '__pycache__',
  '.venv',
  'venv'
]);

const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.7z',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.mp4',
  '.mp3',
  '.wasm',
  '.pyc'
]);

/**
 * Heuristic check for binary buffer (contains NUL byte in first 4KB).
 *
 * @param {Buffer} buffer
 * @returns {boolean}
 */
function isBinaryBuffer(buffer) {
  const sampleLength = Math.min(buffer.length, 4096);
  for (let i = 0; i < sampleLength; i += 1) {
    if (buffer[i] === 0) {
      return true;
    }
  }
  return false;
}

/**
 * Recursively collects candidate text files from a list of file or directory paths.
 *
 * @param {string[]} targetPaths
 * @param {object} [options]
 * @param {number} [options.maxFileSizeBytes=2097152]
 * @returns {string[]}
 */
function collectFiles(targetPaths, options = {}) {
  const maxBytes = options.maxFileSizeBytes || 2 * 1024 * 1024;
  const collected = [];

  function walk(currentPath) {
    let stat;
    try {
      stat = fs.statSync(currentPath);
    } catch {
      return;
    }

    if (stat.isDirectory()) {
      const base = path.basename(currentPath);
      if (DEFAULT_IGNORED_DIRS.has(base)) {
        return;
      }
      const entries = fs.readdirSync(currentPath);
      for (const entry of entries) {
        walk(path.join(currentPath, entry));
      }
      return;
    }

    if (!stat.isFile() || stat.size === 0 || stat.size > maxBytes) {
      return;
    }

    const ext = path.extname(currentPath).toLowerCase();
    if (BINARY_EXTENSIONS.has(ext)) {
      return;
    }

    collected.push(currentPath);
  }

  for (const target of targetPaths) {
    walk(path.resolve(target));
  }

  return collected;
}

/**
 * Scans files and directories for secrets.
 *
 * @param {string[]} targetPaths
 * @param {object} [options]
 * @returns {{ filesScanned: number, findings: Array<object> }}
 */
function scanFiles(targetPaths, options = {}) {
  const files = collectFiles(targetPaths, options);
  const allFindings = [];
  let filesScanned = 0;

  for (const filePath of files) {
    let buffer;
    try {
      buffer = fs.readFileSync(filePath);
    } catch {
      continue;
    }

    if (isBinaryBuffer(buffer)) {
      continue;
    }

    filesScanned += 1;
    const content = buffer.toString('utf8');
    const fileFindings = scan(content, options);

    for (const finding of fileFindings) {
      allFindings.push({
        file: filePath,
        ...finding
      });
    }
  }

  return {
    filesScanned,
    findings: allFindings
  };
}

module.exports = {
  collectFiles,
  scanFiles
};
