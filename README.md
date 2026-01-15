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

## What It Detects

- AWS Access Keys & Secrets
- Stripe API Keys
- GitHub Personal Access Tokens
- GitLab Tokens
- Slack Bot Tokens
- Google API Keys
- Database Connection Strings (MongoDB, PostgreSQL, Redis)
- JWT Secrets
- Private Keys (RSA, SSH)
- Generic API Keys & Passwords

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
