#!/usr/bin/env node

import { resolve, join, relative, basename } from 'path';
import {
    existsSync, readFileSync, writeFileSync, readdirSync, statSync,
    chmodSync, mkdirSync, openSync, readSync, closeSync, realpathSync,
} from 'fs';
import { fileURLToPath } from 'url';
import { createHash } from 'crypto';
import { scanContent, maskSecret, SCANNABLE_EXTENSIONS, SEVERITY_ORDER } from '../src/scanner/engine.js';
import { SECRET_PATTERNS } from '../src/scanner/patterns.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf-8')).version;
const MAX_FILE_SIZE = 2 * 1024 * 1024;
const SNIFF_BUF = Buffer.allocUnsafe(8192);

const C = {
    reset: '\x1b[0m', red: '\x1b[31m', green: '\x1b[32m',
    yellow: '\x1b[33m', blue: '\x1b[34m', cyan: '\x1b[36m', dim: '\x1b[2m', bold: '\x1b[1m',
};
const log = {
    error: (m) => console.error(`${C.red}✗${C.reset} ${m}`),
    success: (m) => console.log(`${C.green}✓${C.reset} ${m}`),
    info: (m) => console.log(`${C.blue}ℹ${C.reset} ${m}`),
};

const DEFAULT_IGNORE = [
    'node_modules', '.git', 'dist', 'build', '.next', 'out',
    'vendor', '__pycache__', '.venv', 'venv', 'env',
    'target', 'bin', 'obj', '.idea', '.vscode',
    '.gradle', '.maven', 'coverage', '.nyc_output', '.terraform', '.serverless',
];

export const parseIgnoreFile = (content) =>
    content.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));

export function compileIgnorePatterns(patterns) {
    const exact = new Set(), dirSubs = [], suffixes = [], prefixes = [], subpaths = [];
    for (const p of patterns) {
        if (p.endsWith('/')) dirSubs.push(p.slice(0, -1).replace(/^\/+/, ''));
        else if (p.includes('**')) subpaths.push(p.replace('**/', ''));
        else if (p.startsWith('*')) suffixes.push(p.slice(1));
        else if (p.endsWith('*')) prefixes.push(p.slice(0, -1));
        else exact.add(p);
    }
    return { exact, dirSubs, suffixes, prefixes, subpaths };
}

export function matchesIgnorePattern(targetPath, c) {
    const name = basename(targetPath);
    const dirPath = `/${targetPath.replace(/\\/g, '/')}/`;
    return (
        c.exact.has(name) ||
        c.dirSubs.some(d => dirPath.includes(`/${d}/`)) ||
        c.suffixes.some(s => name.endsWith(s)) ||
        c.prefixes.some(p => name.startsWith(p)) ||
        c.subpaths.some(s => targetPath.includes(s))
    );
}

function loadIgnorePatterns(basePath) {
    const patterns = [...DEFAULT_IGNORE];
    for (const f of ['.gitignore', '.git0xignore']) {
        const p = join(basePath, f);
        if (existsSync(p)) {
            try { patterns.push(...parseIgnoreFile(readFileSync(p, 'utf-8'))); } catch { }
        }
    }
    return compileIgnorePatterns(patterns);
}

export function parseBaseline(content) {
    const hashes = new Set();
    for (const line of content.split('\n')) {
        const hash = line.split('#')[0].trim();
        if (hash) hashes.add(hash);
    }
    return hashes;
}

function loadBaseline(basePath) {
    const p = join(basePath, '.git0xbaseline');
    if (!existsSync(p)) return new Set();
    try { return parseBaseline(readFileSync(p, 'utf-8')); } catch { return new Set(); }
}

export const hashFinding = (finding) =>
    createHash('sha256').update(`${finding.name}:${finding.match}`).digest('hex').slice(0, 16);

function isBinaryFile(filePath) {
    let fd;
    try {
        fd = openSync(filePath, 'r');
        const n = readSync(fd, SNIFF_BUF, 0, SNIFF_BUF.length, 0);
        return SNIFF_BUF.subarray(0, n).includes(0);
    } catch {
        return false;
    } finally {
        if (fd !== undefined) try { closeSync(fd); } catch { }
    }
}

function isScannableName(name) {
    const lower = name.toLowerCase();
    if (lower === 'dockerfile' || lower.startsWith('.env')) return true;
    const dot = lower.lastIndexOf('.');
    return dot !== -1 && SCANNABLE_EXTENSIONS.has(lower.slice(dot));
}

function getAllFiles(targetPath, ignore) {
    const files = [];
    const addIfScannable = (filePath) => {
        try {
            const st = statSync(filePath);
            if (st.size <= MAX_FILE_SIZE && !isBinaryFile(filePath)) files.push(filePath);
        } catch { }
    };

    try {
        if (statSync(targetPath).isFile()) {
            addIfScannable(targetPath);
            return files;
        }
    } catch {
        return files;
    }

    const walk = (dir) => {
        let entries;
        try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
        for (const entry of entries) {
            const fullPath = join(dir, entry.name);
            if (matchesIgnorePattern(relative(targetPath, fullPath), ignore)) continue;
            if (entry.isDirectory()) walk(fullPath);
            else if (entry.isFile() && isScannableName(entry.name)) addIfScannable(fullPath);
        }
    };
    walk(targetPath);
    return files;
}

const toRelPosix = (basePath, filePath) => (relative(basePath, filePath) || basename(filePath)).replace(/\\/g, '/');
const toSarifLevel = (sev) => (sev === 'critical' ? 'error' : sev === 'high' ? 'warning' : 'note');

function formatHuman(results, resolvedPath) {
    if (results.length === 0) {
        log.success(`${C.bold}No secrets detected${C.reset}`);
        console.log(`${C.dim}Your code looks clean!${C.reset}\n`);
        return;
    }
    let total = 0;
    for (const { file, findings } of results) {
        console.log(`${C.bold}${toRelPosix(resolvedPath, file)}${C.reset}`);
        for (const f of findings) {
            total++;
            const sev = f.severity || 'medium';
            const col = sev === 'critical' ? C.red : sev === 'high' ? C.yellow : C.blue;
            console.log(`  ${C.dim}L${f.line}${C.reset} ${col}${sev.toUpperCase()}${C.reset} ${f.name}`);
            console.log(`     ${C.dim}${f.masked || maskSecret(f.match)}${C.reset}`);
        }
        console.log();
    }
    console.log(`${C.red}${C.bold}Found ${total} secret(s) in ${results.length} file(s)${C.reset}\n`);
}

export function buildJSONReport(results, resolvedPath) {
    return {
        version: VERSION,
        timestamp: new Date().toISOString(),
        path: resolvedPath,
        summary: {
            files: results.length,
            findings: results.reduce((acc, r) => acc + r.findings.length, 0),
        },
        results: results.map(({ file, findings }) => ({
            file: toRelPosix(resolvedPath, file),
            findings: findings.map(f => ({
                line: f.line,
                severity: f.severity,
                name: f.name,
                match: f.masked || maskSecret(f.match),
                confidence: f.confidence,
                hash: hashFinding(f),
            })),
        })),
    };
}

export function buildSARIFReport(results, resolvedPath) {
    const rules = Object.entries(SECRET_PATTERNS).map(([id, p]) => ({
        id,
        name: p.name,
        shortDescription: { text: p.name },
        fullDescription: { text: p.description || p.name },
        defaultConfiguration: { level: toSarifLevel(p.severity) },
    }));
    rules.push({
        id: 'high_entropy',
        name: 'High Entropy String',
        shortDescription: { text: 'High Entropy String' },
        fullDescription: { text: 'Detected high-randomness string near secret-related keywords.' },
        defaultConfiguration: { level: 'warning' },
    });

    return {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: {
                driver: {
                    name: 'git0x',
                    version: VERSION,
                    informationUri: 'https://github.com/kushwahaamar-dev/git0x-cli',
                    rules,
                },
            },
            results: results.flatMap(({ file, findings }) =>
                findings.map(f => ({
                    ruleId: f.patternKey || f.type || 'unknown',
                    level: toSarifLevel(f.severity),
                    message: { text: `${f.name}: Secret detected` },
                    locations: [{
                        physicalLocation: {
                            artifactLocation: { uri: toRelPosix(resolvedPath, file) },
                            region: { startLine: Math.max(1, f.line || 1) },
                        },
                    }],
                    fingerprints: { 'git0x/hash': hashFinding(f) },
                }))
            ),
        }],
    };
}

function formatGitHub(results, resolvedPath) {
    for (const { file, findings } of results) {
        const relPath = toRelPosix(resolvedPath, file);
        for (const f of findings) {
            const level = f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning';
            console.log(`::${level} file=${relPath},line=${f.line}::${f.name}: Secret detected`);
        }
    }
}

async function scanCommand(targetPath, options) {
    const { ci = false, minConfidence = 50, minSeverity = 'low', format = 'human' } = options;

    if (!(minSeverity in SEVERITY_ORDER)) {
        log.error(`Invalid --min-severity: ${minSeverity} (expected: critical, high, medium, low)`);
        process.exit(1);
    }

    const resolvedPath = resolve(targetPath || '.');
    if (!existsSync(resolvedPath)) {
        log.error(`Path not found: ${resolvedPath}`);
        process.exit(1);
    }

    if (format === 'human') {
        printBanner();
        console.log(`${C.blue}🔍${C.reset} Scanning ${C.cyan}${resolvedPath}${C.reset}...\n`);
    }

    const minSevRank = SEVERITY_ORDER[minSeverity];
    const files = getAllFiles(resolvedPath, loadIgnorePatterns(resolvedPath));
    const baseline = loadBaseline(resolvedPath);
    const allFindings = [];
    const unreadable = [];

    for (const file of files) {
        try {
            const findings = await scanContent(readFileSync(file, 'utf-8'), toRelPosix(resolvedPath, file));
            const filtered = findings.filter(f =>
                (f.confidence ?? 70) >= minConfidence &&
                (SEVERITY_ORDER[f.severity || 'medium'] || 0) >= minSevRank &&
                !baseline.has(hashFinding(f))
            );
            if (filtered.length > 0) allFindings.push({ file, findings: filtered });
        } catch (e) {
            unreadable.push(file);
            console.error(`${C.red}✗${C.reset} Could not scan ${toRelPosix(resolvedPath, file)}: ${e.message}`);
        }
    }

    if (format === 'human') console.log(`${C.dim}Scanned ${files.length} files${C.reset}\n`);

    if (format === 'json') console.log(JSON.stringify(buildJSONReport(allFindings, resolvedPath), null, 2));
    else if (format === 'sarif') console.log(JSON.stringify(buildSARIFReport(allFindings, resolvedPath), null, 2));
    else if (format === 'github') formatGitHub(allFindings, resolvedPath);
    else formatHuman(allFindings, resolvedPath);

    const hasFindings = allFindings.length > 0;
    if (ci && (hasFindings || unreadable.length > 0)) process.exit(1);
    return hasFindings;
}

function initCommand() {
    const gitDir = resolve('.git');
    if (!existsSync(gitDir)) {
        log.error('Not a git repository. Run this from your project root.');
        process.exit(1);
    }
    const hooksDir = join(gitDir, 'hooks');
    if (!existsSync(hooksDir)) mkdirSync(hooksDir, { recursive: true });
    const hookPath = join(hooksDir, 'pre-commit');

    const hookScript = `#!/bin/sh
# git0x pre-commit hook
echo "🔍 git0x: Scanning staged files..."
SCANNER="npx -y git0x"
command -v git0x >/dev/null 2>&1 && SCANNER="git0x"
STAGED=$(git -c core.quotePath=false diff --cached --name-only --diff-filter=ACM 2>/dev/null)
[ -z "$STAGED" ] && echo "✓ No files to scan" && exit 0
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT
printf '%s\\n' "$STAGED" | while IFS= read -r FILE; do
  if [ -f "$FILE" ]; then
    mkdir -p "$TEMP_DIR/$(dirname "$FILE")" 2>/dev/null
    git show ":$FILE" > "$TEMP_DIR/$FILE" 2>/dev/null
  fi
done
$SCANNER scan "$TEMP_DIR" --ci --min-severity high
if [ $? -ne 0 ]; then
  echo "\\n❌ Commit blocked: secrets detected\\n   Remove secrets or use --no-verify to bypass."
  exit 1
fi
echo "✓ No secrets detected"
`;

    try {
        writeFileSync(hookPath, hookScript);
        chmodSync(hookPath, '755');
        log.success('Pre-commit hook installed!');
        console.log(`${C.dim}Location: ${hookPath}${C.reset}\n${C.green}git0x will scan your code before each commit.${C.reset}\n${C.dim}Bypass with: git commit --no-verify${C.reset}\n`);
    } catch (e) {
        log.error(`Failed to install hook: ${e.message}`);
        process.exit(1);
    }
}

async function baselineCommand(targetPath) {
    const resolvedPath = resolve(targetPath || '.');
    console.log(`${C.blue}📝${C.reset} Creating baseline from current findings...\n`);

    const files = getAllFiles(resolvedPath, loadIgnorePatterns(resolvedPath));
    const hashes = [];
    for (const file of files) {
        try {
            for (const f of await scanContent(readFileSync(file, 'utf-8'), toRelPosix(resolvedPath, file))) {
                hashes.push(`${hashFinding(f)}  # ${f.name} in ${toRelPosix(resolvedPath, file)}:${f.line}`);
            }
        } catch (e) {
            console.error(`${C.red}✗${C.reset} Could not scan ${toRelPosix(resolvedPath, file)}: ${e.message}`);
        }
    }

    if (hashes.length === 0) {
        log.info('No findings to baseline.');
        return;
    }

    const content = `# git0x baseline - findings to ignore\n# Generated: ${new Date().toISOString()}\n\n${hashes.join('\n')}\n`;
    writeFileSync(join(resolvedPath, '.git0xbaseline'), content);
    log.success(`Created .git0xbaseline with ${hashes.length} entries`);
    console.log(`${C.dim}These findings will be ignored in future scans.${C.reset}\n`);
}

function patternsCommand() {
    const patterns = Object.values(SECRET_PATTERNS);
    console.log(`${C.bold}Detection Patterns (${patterns.length})${C.reset}\n`);
    const grouped = { critical: [], high: [], medium: [], low: [] };
    for (const p of patterns) (grouped[p.severity] || grouped.medium).push(p);

    for (const sev of ['critical', 'high', 'medium', 'low']) {
        const col = sev === 'critical' ? C.red : sev === 'high' ? C.yellow : sev === 'medium' ? C.blue : C.dim;
        console.log(`${col}${sev.toUpperCase()}${C.reset}`);
        for (const p of grouped[sev]) console.log(`  ${col}●${C.reset} ${p.name}`);
        console.log();
    }
}

const printBanner = () =>
    console.log(`\n${C.bold}${C.cyan}  git0x${C.reset} ${C.dim}v${VERSION}${C.reset}\n${C.dim}  Secret scanner for your codebase${C.reset}\n`);

function printHelp() {
    printBanner();
    console.log(`Usage:
  git0x scan [path]      Scan directory for secrets
  git0x init             Install pre-commit hook
  git0x baseline [path]  Create baseline from current findings
  git0x patterns         List detection patterns
  git0x --help           Show this help
  git0x --version        Show version

Options:
  --ci                   Exit code 1 if secrets found
  --format <type>        Output: human, json, sarif, github
  --min-severity <sev>   Filter: critical, high, medium, low
  --min-confidence <n>   Minimum confidence (0-100)

Examples:
  git0x scan .
  git0x scan src/ --format json
  git0x scan . --min-severity high --ci
`);
}

function parseCLIArgs(argv) {
    const valueFlags = new Set(['--format', '--min-severity', '--min-confidence']);
    let targetPath;
    for (let i = 1; i < argv.length; i++) {
        if (valueFlags.has(argv[i])) { i++; continue; }
        if (!argv[i].startsWith('-') && targetPath === undefined) targetPath = argv[i];
    }
    const getArg = (name, def) => {
        const idx = argv.indexOf(`--${name}`);
        return idx !== -1 && argv[idx + 1] ? argv[idx + 1] : def;
    };
    const conf = parseInt(getArg('min-confidence', '50'), 10);
    return {
        command: argv[0],
        targetPath,
        options: {
            ci: argv.includes('--ci'),
            format: getArg('format', 'human'),
            minSeverity: getArg('min-severity', 'low'),
            minConfidence: Number.isNaN(conf) ? 50 : conf,
        },
    };
}

let isMain = false;
try {
    isMain = Boolean(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
} catch { }

if (isMain) {
    const { command, targetPath, options } = parseCLIArgs(process.argv.slice(2));
    switch (command) {
        case 'scan': await scanCommand(targetPath, options); break;
        case 'init': printBanner(); initCommand(); break;
        case 'baseline': printBanner(); await baselineCommand(targetPath); break;
        case 'patterns': printBanner(); patternsCommand(); break;
        case '--version': case '-v': console.log(`git0x v${VERSION}`); break;
        case '--help': case '-h': case undefined: printHelp(); break;
        default: log.error(`Unknown command: ${command}`); printHelp(); process.exit(1);
    }
}
