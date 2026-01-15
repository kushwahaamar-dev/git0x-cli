#!/usr/bin/env node

import { fileURLToPath } from 'url';
import { dirname, resolve, join, relative, basename } from 'path';
import { existsSync, readFileSync, writeFileSync, readdirSync, statSync, chmodSync, mkdirSync } from 'fs';
import { createHash } from 'crypto';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const VERSION = '2.0.0';

// ===== Colors =====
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
    error: (msg) => console.error(`${colors.red}✗${colors.reset} ${msg}`),
    success: (msg) => console.log(`${colors.green}✓${colors.reset} ${msg}`),
    warn: (msg) => console.log(`${colors.yellow}⚠${colors.reset} ${msg}`),
    info: (msg) => console.log(`${colors.blue}ℹ${colors.reset} ${msg}`),
    dim: (msg) => console.log(`${colors.dim}${msg}${colors.reset}`),
};

// ===== Imports =====
import { scanContent } from '../src/scanner/engine.js';
import { SECRET_PATTERNS } from '../src/scanner/patterns.js';

// ===== Constants =====
const SCANNABLE_EXTENSIONS = new Set([
    '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
    '.py', '.rb', '.go', '.rs', '.java', '.kt', '.scala',
    '.php', '.cs', '.cpp', '.c', '.h', '.hpp',
    '.sh', '.bash', '.zsh', '.fish',
    '.yml', '.yaml', '.json', '.xml', '.toml',
    '.env', '.properties', '.ini', '.cfg', '.conf',
    '.md', '.txt', '.sql', '.graphql', '.gql',
    '.tf', '.tfvars', '.hcl', // Terraform
]);

const DEFAULT_IGNORE = [
    'node_modules', '.git', 'dist', 'build', '.next', 'out',
    'vendor', '__pycache__', '.venv', 'venv', 'env',
    'target', 'bin', 'obj', '.idea', '.vscode',
    '.gradle', '.maven', 'coverage', '.nyc_output',
    '.terraform', '.serverless',
];

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };

// ===== Ignore File Parsing =====
function parseIgnoreFile(content) {
    return content
        .split('\n')
        .map(line => line.trim())
        .filter(line => line && !line.startsWith('#'));
}

function loadIgnorePatterns(basePath) {
    const patterns = [...DEFAULT_IGNORE];

    // Load .gitignore
    const gitignorePath = join(basePath, '.gitignore');
    if (existsSync(gitignorePath)) {
        try {
            patterns.push(...parseIgnoreFile(readFileSync(gitignorePath, 'utf-8')));
        } catch (e) { /* ignore */ }
    }

    // Load .git0xignore
    const git0xignorePath = join(basePath, '.git0xignore');
    if (existsSync(git0xignorePath)) {
        try {
            patterns.push(...parseIgnoreFile(readFileSync(git0xignorePath, 'utf-8')));
        } catch (e) { /* ignore */ }
    }

    return patterns;
}

function matchesIgnorePattern(path, patterns) {
    const name = basename(path);
    for (const pattern of patterns) {
        if (pattern === name) return true;
        if (pattern.endsWith('/') && path.includes(pattern.slice(0, -1))) return true;
        if (pattern.startsWith('*') && name.endsWith(pattern.slice(1))) return true;
        if (pattern.endsWith('*') && name.startsWith(pattern.slice(0, -1))) return true;
        if (pattern.includes('**') && path.includes(pattern.replace('**/', ''))) return true;
    }
    return false;
}

// ===== Baseline (Allowlist) =====
function loadBaseline(basePath) {
    const baselinePath = join(basePath, '.git0xbaseline');
    if (!existsSync(baselinePath)) return new Set();

    try {
        const content = readFileSync(baselinePath, 'utf-8');
        return new Set(parseIgnoreFile(content));
    } catch (e) {
        return new Set();
    }
}

function hashFinding(finding) {
    const str = `${finding.name}:${finding.match}`;
    return createHash('sha256').update(str).digest('hex').substring(0, 16);
}

// ===== File Discovery =====
function getAllFiles(dir, ignorePatterns, files = []) {
    let entries;
    try {
        entries = readdirSync(dir);
    } catch (e) {
        return files;
    }

    for (const entry of entries) {
        const fullPath = join(dir, entry);

        if (matchesIgnorePattern(fullPath, ignorePatterns)) continue;
        if (matchesIgnorePattern(entry, ignorePatterns)) continue;

        try {
            const stat = statSync(fullPath);

            if (stat.isDirectory()) {
                getAllFiles(fullPath, ignorePatterns, files);
            } else if (stat.isFile()) {
                const ext = entry.includes('.') ? '.' + entry.split('.').pop().toLowerCase() : '';
                if (SCANNABLE_EXTENSIONS.has(ext) || entry.startsWith('.env')) {
                    files.push(fullPath);
                }
            }
        } catch (e) { /* skip */ }
    }

    return files;
}

// ===== Output Formatters =====
function formatHuman(results, resolvedPath) {
    if (results.length === 0) {
        log.success(`${colors.bold}No secrets detected${colors.reset}`);
        console.log(`${colors.dim}Your code looks clean!${colors.reset}\n`);
        return;
    }

    let total = 0;
    for (const { file, findings } of results) {
        const relPath = relative(resolvedPath, file);
        console.log(`${colors.bold}${relPath}${colors.reset}`);

        for (const f of findings) {
            total++;
            const sev = f.severity || 'medium';
            const sevColor = sev === 'critical' ? colors.red : sev === 'high' ? colors.yellow : colors.blue;
            console.log(`  ${colors.dim}L${f.line}${colors.reset} ${sevColor}${sev.toUpperCase()}${colors.reset} ${f.name}`);
            console.log(`     ${colors.dim}${f.match.substring(0, 50)}${f.match.length > 50 ? '...' : ''}${colors.reset}`);
        }
        console.log();
    }

    console.log(`${colors.red}${colors.bold}Found ${total} secret(s) in ${results.length} file(s)${colors.reset}\n`);
}

function formatJSON(results, resolvedPath) {
    const output = {
        version: VERSION,
        timestamp: new Date().toISOString(),
        path: resolvedPath,
        summary: {
            files: results.length,
            findings: results.reduce((acc, r) => acc + r.findings.length, 0),
        },
        results: results.map(({ file, findings }) => ({
            file: relative(resolvedPath, file),
            findings: findings.map(f => ({
                line: f.line,
                severity: f.severity,
                name: f.name,
                match: f.match.substring(0, 20) + '***',
                confidence: f.confidence,
                hash: hashFinding(f),
            })),
        })),
    };
    console.log(JSON.stringify(output, null, 2));
}

function formatSARIF(results, resolvedPath) {
    const sarif = {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: {
                driver: {
                    name: 'git0x',
                    version: VERSION,
                    informationUri: 'https://github.com/kushwahaamar-dev/git0x-cli',
                    rules: Object.entries(SECRET_PATTERNS).map(([id, p]) => ({
                        id,
                        name: p.name,
                        shortDescription: { text: p.name },
                        fullDescription: { text: p.description || p.name },
                        defaultConfiguration: { level: p.severity === 'critical' ? 'error' : p.severity === 'high' ? 'warning' : 'note' },
                    })),
                },
            },
            results: results.flatMap(({ file, findings }) =>
                findings.map(f => ({
                    ruleId: f.patternKey || 'unknown',
                    level: f.severity === 'critical' ? 'error' : f.severity === 'high' ? 'warning' : 'note',
                    message: { text: `${f.name}: Secret detected` },
                    locations: [{
                        physicalLocation: {
                            artifactLocation: { uri: relative(resolvedPath, file) },
                            region: { startLine: f.line },
                        },
                    }],
                    fingerprints: { 'git0x/hash': hashFinding(f) },
                }))
            ),
        }],
    };
    console.log(JSON.stringify(sarif, null, 2));
}

function formatGitHub(results, resolvedPath) {
    // GitHub Actions workflow commands
    for (const { file, findings } of results) {
        const relPath = relative(resolvedPath, file);
        for (const f of findings) {
            const level = f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning';
            console.log(`::${level} file=${relPath},line=${f.line}::${f.name}: Secret detected`);
        }
    }
}

// ===== Main Scan Command =====
async function scanCommand(targetPath, options) {
    const {
        ci = false,
        minConfidence = 50,
        minSeverity = 'low',
        format = 'human',
    } = options;

    const resolvedPath = resolve(targetPath || '.');

    if (!existsSync(resolvedPath)) {
        log.error(`Path not found: ${resolvedPath}`);
        process.exit(1);
    }

    if (format === 'human') {
        console.log(`${colors.blue}🔍${colors.reset} Scanning ${colors.cyan}${resolvedPath}${colors.reset}...\n`);
    }

    const ignorePatterns = loadIgnorePatterns(resolvedPath);
    const baseline = loadBaseline(resolvedPath);
    const files = getAllFiles(resolvedPath, ignorePatterns);
    const allFindings = [];

    for (const file of files) {
        try {
            const content = readFileSync(file, 'utf-8');
            const findings = await scanContent(content, file);

            // Filter by confidence
            let filtered = findings.filter(f => (f.confidence || 70) >= minConfidence);

            // Filter by severity
            filtered = filtered.filter(f => SEVERITY_ORDER[f.severity || 'medium'] >= SEVERITY_ORDER[minSeverity]);

            // Filter by baseline
            filtered = filtered.filter(f => !baseline.has(hashFinding(f)));

            if (filtered.length > 0) {
                allFindings.push({ file, findings: filtered });
            }
        } catch (e) { /* skip unreadable files */ }
    }

    if (format === 'human') {
        console.log(`${colors.dim}Scanned ${files.length} files${colors.reset}\n`);
    }

    // Output based on format
    switch (format) {
        case 'json':
            formatJSON(allFindings, resolvedPath);
            break;
        case 'sarif':
            formatSARIF(allFindings, resolvedPath);
            break;
        case 'github':
            formatGitHub(allFindings, resolvedPath);
            break;
        default:
            formatHuman(allFindings, resolvedPath);
    }

    const hasFindings = allFindings.length > 0;
    if (ci && hasFindings) {
        process.exit(1);
    }

    return hasFindings;
}

// ===== Init Command =====
function initCommand() {
    const gitDir = resolve('.git');

    if (!existsSync(gitDir)) {
        log.error('Not a git repository. Run this from your project root.');
        process.exit(1);
    }

    const hooksDir = join(gitDir, 'hooks');
    if (!existsSync(hooksDir)) {
        mkdirSync(hooksDir, { recursive: true });
    }

    const hookPath = join(hooksDir, 'pre-commit');

    // Use npx for robust fallback
    const hookScript = `#!/bin/sh
# git0x pre-commit hook v${VERSION}
# Automatically scans staged files for secrets

echo "🔍 git0x: Scanning staged files..."

# Try global git0x first, fall back to npx
if command -v git0x >/dev/null 2>&1; then
  SCANNER="git0x"
else
  SCANNER="npx -y git0x"
fi

# Get staged files
STAGED=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null)
if [ -z "$STAGED" ]; then
  echo "✓ No files to scan"
  exit 0
fi

# Create temp directory for staged content
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

for FILE in $STAGED; do
  if [ -f "$FILE" ]; then
    mkdir -p "$TEMP_DIR/$(dirname "$FILE")" 2>/dev/null
    git show ":$FILE" > "$TEMP_DIR/$FILE" 2>/dev/null
  fi
done

# Run scan
$SCANNER scan "$TEMP_DIR" --ci --min-severity high

STATUS=$?
if [ $STATUS -ne 0 ]; then
  echo ""
  echo "❌ Commit blocked: secrets detected"
  echo "   Remove secrets and try again, or use --no-verify to bypass."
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
        console.log(`\n${colors.green}git0x will scan your code before each commit.${colors.reset}`);
        console.log(`${colors.dim}Bypass with: git commit --no-verify${colors.reset}\n`);
    } catch (e) {
        log.error(`Failed to install hook: ${e.message}`);
        process.exit(1);
    }
}

// ===== Baseline Command =====
function baselineCommand(targetPath) {
    const resolvedPath = resolve(targetPath || '.');
    const baselinePath = join(resolvedPath, '.git0xbaseline');

    console.log(`${colors.blue}📝${colors.reset} Creating baseline from current findings...\n`);

    (async () => {
        const ignorePatterns = loadIgnorePatterns(resolvedPath);
        const files = getAllFiles(resolvedPath, ignorePatterns);
        const hashes = [];

        for (const file of files) {
            try {
                const content = readFileSync(file, 'utf-8');
                const findings = await scanContent(content, file);
                for (const f of findings) {
                    hashes.push(`${hashFinding(f)}  # ${f.name} in ${relative(resolvedPath, file)}:${f.line}`);
                }
            } catch (e) { /* skip */ }
        }

        if (hashes.length === 0) {
            log.info('No findings to baseline.');
            return;
        }

        const content = `# git0x baseline - findings to ignore\n# Generated: ${new Date().toISOString()}\n\n${hashes.join('\n')}\n`;
        writeFileSync(baselinePath, content);
        log.success(`Created .git0xbaseline with ${hashes.length} entries`);
        console.log(`${colors.dim}These findings will be ignored in future scans.${colors.reset}\n`);
    })();
}

// ===== Patterns Command =====
function patternsCommand() {
    const patterns = Object.values(SECRET_PATTERNS);
    console.log(`${colors.bold}Detection Patterns (${patterns.length})${colors.reset}\n`);

    const grouped = { critical: [], high: [], medium: [], low: [] };
    for (const p of patterns) {
        (grouped[p.severity] || grouped.medium).push(p);
    }

    for (const sev of ['critical', 'high', 'medium', 'low']) {
        const c = sev === 'critical' ? colors.red : sev === 'high' ? colors.yellow : sev === 'medium' ? colors.blue : colors.dim;
        console.log(`${c}${sev.toUpperCase()}${colors.reset}`);
        for (const p of grouped[sev]) {
            console.log(`  ${c}●${colors.reset} ${p.name}`);
        }
        console.log();
    }
}

// ===== Help =====
function printBanner() {
    console.log(`
${colors.bold}${colors.cyan}  git0x${colors.reset} ${colors.dim}v${VERSION}${colors.reset}
${colors.dim}  Secret scanner for your codebase${colors.reset}
`);
}

function printHelp() {
    printBanner();
    console.log(`${colors.bold}Usage:${colors.reset}
  git0x scan [path]      Scan directory for secrets
  git0x init             Install pre-commit hook
  git0x baseline [path]  Create baseline from current findings
  git0x patterns         List detection patterns
  git0x --help           Show this help
  git0x --version        Show version

${colors.bold}Scan Options:${colors.reset}
  --ci                   Exit code 1 if secrets found
  --format <type>        Output format: human, json, sarif, github
  --min-severity <sev>   Minimum severity: critical, high, medium, low
  --min-confidence <n>   Minimum confidence (0-100, default: 50)

${colors.bold}Examples:${colors.reset}
  git0x scan .                          Scan current directory
  git0x scan src/ --format json         JSON output for CI
  git0x scan . --min-severity high      Only high/critical
  git0x scan . --format sarif > out.sarif   GitHub Code Scanning

${colors.bold}Files:${colors.reset}
  .git0xignore     Patterns to ignore (like .gitignore)
  .git0xbaseline   Hashes of findings to ignore
`);
}

// ===== CLI Parser =====
const args = process.argv.slice(2);
const command = args[0];

function getArg(name, defaultVal = null) {
    const idx = args.indexOf(`--${name}`);
    if (idx === -1) return defaultVal;
    return args[idx + 1] || defaultVal;
}

const options = {
    ci: args.includes('--ci'),
    format: getArg('format', 'human'),
    minSeverity: getArg('min-severity', 'low'),
    minConfidence: parseInt(getArg('min-confidence', '50'), 10),
};

// ===== Route Commands =====
switch (command) {
    case 'scan':
        printBanner();
        await scanCommand(args[1], options);
        break;
    case 'init':
        printBanner();
        initCommand();
        break;
    case 'baseline':
        printBanner();
        baselineCommand(args[1]);
        break;
    case 'patterns':
        printBanner();
        patternsCommand();
        break;
    case '--version':
    case '-v':
        console.log(`git0x v${VERSION}`);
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
