# git0x CLI

Command-line tool to scan your code for exposed secrets before committing.

## Installation

```bash
npm install -g git0x
```

## Usage

### Scan a directory
```bash
git0x scan .
git0x scan src/
```

### Install pre-commit hook
```bash
git0x init
```

This adds a hook that automatically scans staged files before each commit.

### List detection patterns
```bash
git0x patterns
```

### CI mode (exit code 1 if secrets found)
```bash
git0x scan . --ci
```

### Set minimum confidence
```bash
git0x scan . --min-confidence 70
```

## What It Detects (50+ Patterns)

**Cloud & Infrastructure**
- AWS Access Keys & Secrets
- Google Cloud / Gemini API Keys
- Heroku API Keys

**Payment & SaaS**
- Stripe API Keys (Live & Test)
- SendGrid, Twilio API Keys

**Code Hosting**
- GitHub Personal Access Tokens
- GitLab Tokens
- NPM, PyPI Tokens

**AI Services**
- OpenAI API Keys
- Anthropic (Claude) API Keys
- Google Gemini Keys
- Hugging Face Tokens
- Cohere, Replicate, Mistral, Groq, Perplexity
- Pinecone, Weaviate (Vector DBs)

**Communication**
- Slack Bot Tokens & Webhooks
- Discord Bot Tokens & Webhooks

**Databases**
- MongoDB, PostgreSQL, MySQL, Redis URLs

**Security**
- Private Keys (RSA, SSH, EC)
- JWT Tokens
- Basic Auth Credentials

## Example Output

```
🔍 Scanning ./src...

Scanned 42 files

config.js
  L14 CRITICAL Stripe Live API Key
     sk_l]ve_****************************

database.js
  L8 CRITICAL MongoDB Connection String
     mongodb://admin:****@cluster0...

Found 2 secret(s) in 2 file(s)
```

## License

MIT
