#!/usr/bin/env node

import { fileURLToPath } from 'url';
import { dirname, resolve, join, relative } from 'path';
import { existsSync, readFileSync, writeFileSync, readdirSync, statSync, chmodSync } from 'fs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Colors for terminal output
const colors = {
    reset: '\x1b[0m',
    red: '\x1b[31m',
    green: '\x1b[32m',
    yellow: '\x1b[33m',
    blue: '\x1b[34m',
    cyan: '\x1b[36m',
    dim: '\x1b[2m',
    bold: '\x1b[1m',
};

const log = {
    error: (msg) => console.log(`${colors.red}✗${colors.reset} ${msg}`),
    success: (msg) => console.log(`${colors.green}✓${colors.reset} ${msg}`),
    warn: (msg) => console.log(`${colors.yellow}⚠${colors.reset} ${msg}`),
    info: (msg) => console.log(`${colors.blue}ℹ${colors.reset} ${msg}`),
    dim: (msg) => console.log(`${colors.dim}${msg}${colors.reset}`),
};

// Import scanner
import { scanContent, quickScan } from '../src/scanner/engine.js';
import { SECRET_PATTERNS } from '../src/scanner/patterns.js';

// File extensions to scan
const SCANNABLE_EXTENSIONS = new Set([
    '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
    '.py', '.rb', '.go', '.rs', '.java', '.kt', '.scala',
    '.php', '.cs', '.cpp', '.c', '.h', '.hpp',
    '.sh', '.bash', '.zsh', '.fish',
    '.yml', '.yaml', '.json', '.xml', '.toml',
    '.env', '.properties', '.ini', '.cfg', '.conf',
    '.md', '.txt', '.sql', '.graphql',
]);

const IGNORE_DIRS = new Set([
    'node_modules', '.git', 'dist', 'build', '.next',
    'vendor', '__pycache__', '.venv', 'venv',
    'target', 'bin', 'obj', '.idea', '.vscode',
]);

function getAllFiles(dir, files = []) {
    const entries = readdirSync(dir);

    for (const entry of entries) {
        const fullPath = join(dir, entry);

        if (IGNORE_DIRS.has(entry)) continue;

        try {
            const stat = statSync(fullPath);

            if (stat.isDirectory()) {
                getAllFiles(fullPath, files);
            } else if (stat.isFile()) {
                const ext = entry.includes('.') ? '.' + entry.split('.').pop() : '';
                if (SCANNABLE_EXTENSIONS.has(ext.toLowerCase()) || entry.startsWith('.env')) {
                    files.push(fullPath);
                }
            }
        } catch (e) {
            // Skip files we can't access
        }
    }

    return files;
}

function printBanner() {
    console.log(`
${colors.bold}${colors.cyan}  git0x${colors.reset} ${colors.dim}v1.0.0${colors.reset}
${colors.dim}  Secret scanner for your codebase${colors.reset}
`);
}

function printHelp() {
    printBanner();
    console.log(`${colors.bold}Usage:${colors.reset}
  git0x scan [path]     Scan directory for secrets
  git0x init            Install pre-commit hook
  git0x patterns        List detection patterns
  git0x --help          Show this help
  git0x --version       Show version

${colors.bold}Examples:${colors.reset}
  git0x scan .          Scan current directory
  git0x scan src/       Scan specific folder
  git0x init            Add pre-commit hook to current repo

${colors.bold}Options:${colors.reset}
  --ci                  Exit with code 1 if secrets found
  --min-confidence N    Minimum confidence (0-100, default: 50)
`);
}

async function scanCommand(targetPath, options = {}) {
    const { ci = false, minConfidence = 50 } = options;
    const resolvedPath = resolve(targetPath || '.');

    if (!existsSync(resolvedPath)) {
        log.error(`Path not found: ${resolvedPath}`);
        process.exit(1);
    }

    console.log(`${colors.blue}🔍${colors.reset} Scanning ${colors.cyan}${resolvedPath}${colors.reset}...\n`);

    const files = getAllFiles(resolvedPath);
    const allFindings = [];

    for (const file of files) {
        try {
            const content = readFileSync(file, 'utf-8');
            const findings = await scanContent(content, file);

            // Filter by confidence
            const filtered = findings.filter(f => (f.confidence || 70) >= minConfidence);

            if (filtered.length > 0) {
                allFindings.push({ file, findings: filtered });
            }
        } catch (e) {
            // Skip files we can't read
        }
    }

    // Print results
    console.log(`${colors.dim}Scanned ${files.length} files${colors.reset}\n`);

    if (allFindings.length === 0) {
        log.success(`${colors.bold}No secrets detected${colors.reset}`);
        console.log(`${colors.dim}Your code looks clean!${colors.reset}\n`);
        return;
    }

    // Print findings
    let totalFindings = 0;

    for (const { file, findings } of allFindings) {
        const relPath = relative(resolvedPath, file);
        console.log(`${colors.bold}${relPath}${colors.reset}`);

        for (const f of findings) {
            totalFindings++;
            const severityColor = f.severity === 'critical' ? colors.red :
                f.severity === 'high' ? colors.yellow : colors.blue;

            console.log(`  ${colors.dim}L${f.line}${colors.reset} ${severityColor}${f.severity.toUpperCase()}${colors.reset} ${f.name}`);
            console.log(`     ${colors.dim}${f.match.substring(0, 50)}${f.match.length > 50 ? '...' : ''}${colors.reset}`);
        }
        console.log();
    }

    // Summary
    console.log(`${colors.red}${colors.bold}Found ${totalFindings} secret(s) in ${allFindings.length} file(s)${colors.reset}\n`);

    if (ci) {
        process.exit(1);
    }
}

function initCommand() {
    const gitDir = resolve('.git');

    if (!existsSync(gitDir)) {
        log.error('Not a git repository. Run this command from your project root.');
        process.exit(1);
    }

    const hooksDir = join(gitDir, 'hooks');
    const hookPath = join(hooksDir, 'pre-commit');

    const hookScript = `#!/bin/sh
# git0x pre-commit hook
# Scans staged files for secrets before allowing commit

echo "🔍 git0x: Scanning staged files..."

# Get list of staged files
STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACM)

if [ -z "$STAGED_FILES" ]; then
  exit 0
fi

# Create temp file with staged content
TEMP_DIR=$(mktemp -d)
trap "rm -rf $TEMP_DIR" EXIT

for FILE in $STAGED_FILES; do
  if [ -f "$FILE" ]; then
    mkdir -p "$TEMP_DIR/$(dirname "$FILE")"
    git show ":$FILE" > "$TEMP_DIR/$FILE" 2>/dev/null || true
  fi
done

# Run git0x scan
git0x scan "$TEMP_DIR" --ci

if [ $? -ne 0 ]; then
  echo ""
  echo "❌ Commit blocked: secrets detected"
  echo "   Remove the secrets and try again."
  echo ""
  exit 1
fi

echo "✓ No secrets detected"
exit 0
`;

    try {
        writeFileSync(hookPath, hookScript);
        chmodSync(hookPath, '755');
        log.success('Pre-commit hook installed!');
        console.log(`${colors.dim}Location: ${hookPath}${colors.reset}`);
        console.log(`\n${colors.green}git0x will now scan your code before each commit.${colors.reset}\n`);
    } catch (e) {
        log.error(`Failed to install hook: ${e.message}`);
        process.exit(1);
    }
}

function patternsCommand() {
    printBanner();
    const patterns = Object.values(SECRET_PATTERNS);
    console.log(`${colors.bold}Detection Patterns (${patterns.length})${colors.reset}\n`);

    for (const p of patterns) {
        const severityColor = p.severity === 'critical' ? colors.red :
            p.severity === 'high' ? colors.yellow : colors.blue;
        console.log(`  ${severityColor}●${colors.reset} ${p.name} ${colors.dim}(${p.severity})${colors.reset}`);
    }
    console.log();
}

// Parse args
const args = process.argv.slice(2);
const command = args[0];

// Parse options
const options = {
    ci: args.includes('--ci'),
    minConfidence: 50,
};

const confIndex = args.indexOf('--min-confidence');
if (confIndex !== -1 && args[confIndex + 1]) {
    options.minConfidence = parseInt(args[confIndex + 1], 10);
}

// Route commands
switch (command) {
    case 'scan':
        printBanner();
        await scanCommand(args[1], options);
        break;
    case 'init':
        printBanner();
        initCommand();
        break;
    case 'patterns':
        patternsCommand();
        break;
    case '--version':
    case '-v':
        console.log('git0x v1.0.0');
        break;
    case '--help':
    case '-h':
    case undefined:
        printHelp();
        break;
    default:
        log.error(`Unknown command: ${command}`);
        printHelp();
        process.exit(1);
}
