# leakveil

Zero-dependency secret scanner and deterministic token redactor for `.env` files, application logs, and AI/LLM prompts.

`leakveil` detects leaked API keys, tokens, private keys, and credentials locally in Node.js (with **0 third-party dependencies**) and redacts them before they end up in git commits, CI logs, or AI coding assistant context windows.

---

## Features

- **Zero dependencies** — pure Node.js (`>=18`), instant startup, zero supply-chain bloat.
- **Deterministic hash redaction (`--mode hash`)** — replaces recurring secrets with short SHA-256 fingerprints like `[REDACTED:ANTHROPIC_API_KEY:9f2c1a4e]` so you can still correlate whether two logs or prompt snippets used the same credential without exposing it.
- **Low false positives** — combines provider regex patterns with Shannon entropy filtering, placeholder filtering, and structural validation (e.g., verifying JWT Base64URL JSON headers).
- **Dual CJS + ESM + TypeScript definitions** out of the box.
- **Conflict-free modular detectors** — every provider lives in its own standalone file under `src/providers/`.

---

## Quick Start

### CLI

```bash
# Scan a directory or specific files (exits with code 1 if secrets are found)
npx leakveil scan .
npx leakveil scan .env config/ --json

# Sanitize a prompt or log file before sharing with an LLM or issue tracker
cat debug.log | npx leakveil redact --mode hash
npx leakveil redact prompt.txt --mode partial --output prompt.safe.txt

# List all loaded detector rules
npx leakveil rules
```

### JavaScript / TypeScript API

```js
import { scan, redact } from 'leakveil';

const rawLog = 'Authorization: Bearer ' + myApiKey;

// 1. Inspect findings (line, column, severity, entropy, safe preview)
const findings = scan(rawLog);

// 2. Redact before logging or sending to an AI model
const safe = redact(rawLog, { mode: 'hash' });
console.log(safe.text);
// => "Authorization: Bearer [REDACTED:OPENAI_API_KEY:4b8e19c2]"
```

### Redaction Modes

| Mode | Example Output | Best For |
| :--- | :--- | :--- |
| `mask` *(default)* | `[REDACTED:GITHUB_PAT]` | Public logs, markdown docs, sanitized fixtures |
| `hash` | `[REDACTED:GITHUB_PAT:7a19d03c]` | AI prompts & debugging where token identity correlation matters |
| `partial` | `ghp_...[REDACTED:GITHUB_PAT]...Q3r2` | Local developer troubleshooting |

---

## Built-in Detectors

Run `node ./bin/leakveil.js rules` for the full active rule table:

- **Anthropic** (`anthropic-api-key`)
- **OpenAI** (`openai-api-key`, `openai-legacy-key`)
- **GitHub** (`github-pat`, `github-fine-grained-pat`)
- **AWS** (`aws-access-key-id`, `aws-secret-access-key`)
- **Stripe** (`stripe-secret-key`, `stripe-webhook-secret`)
- **Slack** (`slack-token`, `slack-webhook-url`)
- **Private Keys** (`private-key-pem`)
- **JWT** (`jwt-token` with Base64URL header verification)

---

## Contributing (Beginner & First-PR Friendly!)

We designed `leakveil` so adding a new secret detector takes **only 2 new files** and **never causes merge conflicts** with other open pull requests:

1. Add `src/providers/<provider>.js` (`src/registry.js` auto-discovers all files in `src/providers/`).
2. Add `test/providers/<provider>.test.js` and run `npm test` (uses built-in `node:test`, **no `npm install` needed!**).

Check out [**CONTRIBUTING.md**](./CONTRIBUTING.md) for a 60-second copy-paste detector template, and browse our open [`good first issue`](https://github.com/ZohaibAhmedOG/leakveil/labels/good%20first%20issue) tickets to claim one!

---

## License

[MIT](./LICENSE) © Zohaib Ahmed
