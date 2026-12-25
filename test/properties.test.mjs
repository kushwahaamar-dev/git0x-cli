/**
 * Property-based and regression tests for git0x-cli.
 *
 * Git history note: `git log` has 4 commits and 0 prior bug-fix commits.
 * These tests cover core domain properties plus regression tests for bugs
 * discovered and fixed during the overhaul (raw secret leakage in human/JSON
 * output, maskSecret star-collision, SARIF ruleId/banner corruption, baseline
 * inline-comment parsing, contextRequired case-sensitivity, and CLI fail-closed).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync, spawnSync } from 'node:child_process';

import { scanContent, maskSecret } from '../src/scanner/engine.js';
import { calculateEntropy, calculateNormalizedEntropy } from '../src/scanner/entropy.js';
import { buildLineOffsets, extractVariableName, getLineNumber } from '../src/scanner/context.js';
import {
    compileIgnorePatterns,
    matchesIgnorePattern,
    parseBaseline,
    hashFinding,
    buildJSONReport,
    buildSARIFReport,
} from '../bin/git0x.js';

const CLI_PATH = resolve('bin/git0x.js');

// Deterministic PRNG (mulberry32)
function mulberry32(seed) {
    let a = seed >>> 0;
    return () => {
        a |= 0;
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function randStr(rng, alphabet, len) {
    let out = '';
    for (let i = 0; i < len; i++) {
        out += alphabet[Math.floor(rng() * alphabet.length)];
    }
    return out;
}

// High-entropy non-hex-hash-colliding alphabet (includes G-Z so isHash won't count 32/40 hex chars)
const SAFE_SECRET_ALPHA = 'GHIJKLMNOPQRSTUVWXYZghijklmnopqrstuvwxyz0123456789';
const UPPER_NONHEX = 'GHIJKLMNOPQRSTUVWXYZ23456789';

function referenceEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = new Map();
    for (let i = 0; i < str.length; i++) {
        const c = str.charCodeAt(i);
        freq.set(c, (freq.get(c) || 0) + 1);
    }
    let h = 0;
    for (const f of freq.values()) {
        const p = f / str.length;
        h -= p * Math.log2(p);
    }
    return h;
}

test('Property: maskSecret never contains the full secret as a substring', () => {
    const rng = mulberry32(0xbeef0001);
    const fullAlphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789*_-[REDACTED]!/+=';

    // Adversarial regression cases (including Z3 counterexample "ADEF*GHBC")
    const adversarial = [
        '*', '**', '****', '********', '*********',
        'ADEF*GHBC',
        'AAAA****BBBB',
        '[REDACTED]',
        'AKIAIOSFODNN7EXAMPLE',
        'a', 'ab', 'abcdefgh', 'abcdefghi',
    ];
    for (const s of adversarial) {
        for (const vis of [0, 2, 4, 6]) {
            const m = maskSecret(s, vis);
            assert.equal(m.includes(s), false, `maskSecret(${JSON.stringify(s)}, ${vis}) leaked raw secret in ${JSON.stringify(m)}`);
        }
    }

    // 500 randomized secrets of lengths 1..120
    for (let i = 0; i < 500; i++) {
        const len = 1 + Math.floor(rng() * 120);
        const s = randStr(rng, fullAlphabet, len);
        const m = maskSecret(s);
        assert.equal(m.includes(s), false, `maskSecret leaked secret at trial ${i}`);
        assert.ok(m.length > 0);
    }
    assert.equal(maskSecret(''), '');
});

test('Property: Shannon entropy bounds [0, 8], uniformity max, and LUT exactness', () => {
    const rng = mulberry32(0xbeef0002);
    const asciiAlphabet = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)).join('');

    assert.equal(calculateEntropy(''), 0);
    assert.equal(calculateEntropy('x'), 0);
    assert.equal(calculateNormalizedEntropy(''), 0);
    assert.equal(calculateNormalizedEntropy('x'), 0);

    // Uniform single-char strings always have entropy 0
    for (let len = 1; len <= 600; len += 37) {
        const s = 'A'.repeat(len);
        assert.equal(calculateEntropy(s), 0);
        assert.equal(calculateNormalizedEntropy(s), 0);
    }

    // Uniform strings over K distinct symbols achieve exact log2(K)
    for (const k of [2, 4, 8, 16, 32, 64]) {
        const alphabet = asciiAlphabet.slice(0, k);
        const repeated = alphabet.repeat(4);
        const h = calculateEntropy(repeated);
        assert.ok(Math.abs(h - Math.log2(k)) < 1e-12, `Expected log2(${k}), got ${h}`);
    }

    // 500 random strings (including >512 chars to exercise both LUT and fallback paths)
    for (let i = 0; i < 500; i++) {
        const len = i < 450 ? 1 + Math.floor(rng() * 200) : 520 + Math.floor(rng() * 300);
        const s = randStr(rng, asciiAlphabet, len);
        const h = calculateEntropy(s);
        const ref = referenceEntropy(s);
        const unique = new Set(s).size;

        assert.ok(h >= 0 && h <= 8, `Entropy out of [0, 8]: ${h}`);
        assert.ok(h <= Math.log2(unique) + 1e-12, `Entropy ${h} exceeded log2(${unique})`);
        assert.ok(Math.abs(h - ref) < 1e-11, `LUT mismatch: ${h} vs ${ref}`);

        const norm = calculateNormalizedEntropy(s);
        assert.ok(norm >= 0 && norm <= 1 + 1e-12, `Normalized entropy out of [0, 1]: ${norm}`);
    }

    // Non-ASCII code units (>= 256)
    const unicode = 'αβγδεζηθικλμνξοπρστυφχψω'.repeat(3);
    assert.ok(Math.abs(calculateEntropy(unicode) - referenceEntropy(unicode)) < 1e-12);
});

test('Property: line-offset binary search matches split("\\n").length for all indices', () => {
    const rng = mulberry32(0xbeef0003);
    const chars = 'abcde\n\n   xyz012';
    for (let t = 0; t < 300; t++) {
        const len = Math.floor(rng() * 250);
        const content = randStr(rng, chars, len);
        const offsets = buildLineOffsets(content);
        const totalLines = offsets.length + 1;

        for (let k = 0; k < 10; k++) {
            const idx = Math.floor(rng() * (len + 1));
            const line = getLineNumber(offsets, idx);
            const expected = content.slice(0, idx).split('\n').length;
            assert.equal(line, expected);
            assert.ok(line >= 1 && line <= totalLines);
        }
    }
});

test('Property: secret-detection soundness across randomized provider keys and line positions', async () => {
    const rng = mulberry32(0xbeef0004);
    const generators = [
        { type: 'aws_access_key', gen: () => `AKIA${randStr(rng, UPPER_NONHEX, 16)}` },
        { type: 'github_pat', gen: () => `ghp_${randStr(rng, SAFE_SECRET_ALPHA, 36)}` },
        { type: 'stripe_live_key', gen: () => `sk_live_${randStr(rng, SAFE_SECRET_ALPHA, 28)}` },
        { type: 'openai_api_key', gen: () => `sk-${randStr(rng, SAFE_SECRET_ALPHA, 48)}` },
        { type: 'anthropic_api_key', gen: () => `sk-ant-${randStr(rng, SAFE_SECRET_ALPHA, 44)}` },
        { type: 'gitlab_pat', gen: () => `glpat-${randStr(rng, SAFE_SECRET_ALPHA, 24)}` },
        { type: 'huggingface_token', gen: () => `hf_${randStr(rng, SAFE_SECRET_ALPHA, 36)}` },
        { type: 'groq_api_key', gen: () => `gsk_${randStr(rng, SAFE_SECRET_ALPHA, 52)}` },
        { type: 'npm_token', gen: () => `npm_${randStr(rng, SAFE_SECRET_ALPHA, 36)}` },
        { type: 'sendgrid_api_key', gen: () => `SG.${randStr(rng, SAFE_SECRET_ALPHA, 22)}.${randStr(rng, SAFE_SECRET_ALPHA, 43)}` },
        { type: 'postgres_url', gen: () => `postgresql://admin:${randStr(rng, SAFE_SECRET_ALPHA, 18)}@db.prod.internal:5432/app` },
    ];

    for (const { type, gen } of generators) {
        for (let trial = 0; trial < 10; trial++) {
            const prefixLines = 1 + Math.floor(rng() * 15);
            const suffixLines = 1 + Math.floor(rng() * 10);
            const secret = gen();
            const lines = [
                ...Array.from({ length: prefixLines }, (_, i) => `const item_${i} = ${i};`),
                `const production_secret_key = "${secret}";`,
                ...Array.from({ length: suffixLines }, (_, i) => `export const val_${i} = ${i};`),
            ];
            const content = lines.join('\n');
            const findings = await scanContent(content, 'src/config.js');
            const matched = findings.find(f => f.type === type && f.match === secret);
            assert.ok(matched, `Failed to detect ${type} on trial ${trial}`);
            assert.equal(matched.line, prefixLines + 1);
            assert.ok(matched.confidence >= 0 && matched.confidence <= 100);
            assert.equal(matched.masked.includes(secret), false);
        }
    }
});

test('Property: SARIF 2.1.0 structural validity and ruleId resolution', async () => {
    const rng = mulberry32(0xbeef0005);
    const awsKey = `AKIA${randStr(rng, UPPER_NONHEX, 16)}`;
    const ghKey = `ghp_${randStr(rng, SAFE_SECRET_ALPHA, 36)}`;
    const content = `AWS_ACCESS_KEY_ID=${awsKey}\nGITHUB_TOKEN=${ghKey}\n`;
    const findings = await scanContent(content, '/repo/app.env');

    const sarif = buildSARIFReport([{ file: '/repo/app.env', findings }], '/repo');
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.$schema.includes('sarif-schema-2.1.0.json'));
    assert.equal(sarif.runs.length, 1);

    const ruleIds = new Set(sarif.runs[0].tool.driver.rules.map(r => r.id));
    assert.ok(ruleIds.has('high_entropy'));
    assert.ok(sarif.runs[0].results.length >= 2);

    for (const r of sarif.runs[0].results) {
        assert.ok(ruleIds.has(r.ruleId), `Undeclared SARIF ruleId: ${r.ruleId}`);
        assert.ok(['error', 'warning', 'note'].includes(r.level));
        const loc = r.locations[0].physicalLocation;
        assert.ok(!loc.artifactLocation.uri.includes('\\'));
        assert.ok(loc.region.startLine >= 1);
        assert.match(r.fingerprints['git0x/hash'], /^[0-9a-f]{16}$/);
        // Ensure raw secrets never appear in SARIF payload
        const serialized = JSON.stringify(r);
        assert.equal(serialized.includes(awsKey), false);
        assert.equal(serialized.includes(ghKey), false);
    }

    // JSON report also never leaks raw secrets
    const jsonReport = buildJSONReport([{ file: '/repo/app.env', findings }], '/repo');
    const jsonStr = JSON.stringify(jsonReport);
    assert.equal(jsonStr.includes(awsKey), false);
    assert.equal(jsonStr.includes(ghKey), false);
});

test('Property: ignore patterns and baseline allowlist semantics', () => {
    const compiled = compileIgnorePatterns([
        'node_modules',
        'generated/',
        '*.log',
        'tmp_*',
        '**/fixtures',
    ]);

    assert.equal(matchesIgnorePattern('/repo/node_modules', compiled), true);
    assert.equal(matchesIgnorePattern('/repo/generated/out.js', compiled), true);
    assert.equal(matchesIgnorePattern('/repo/debug.log', compiled), true);
    assert.equal(matchesIgnorePattern('/repo/tmp_secrets.env', compiled), true);
    assert.equal(matchesIgnorePattern('/repo/a/b/fixtures/key.js', compiled), true);
    assert.equal(matchesIgnorePattern('/repo/src/app.js', compiled), false);

    // Baseline parser strips inline comments generated by `git0x baseline`
    const fakeFinding = { name: 'AWS Access Key ID', match: 'AKIAZZZZZZZZZZZZZZZZ' };
    const h = hashFinding(fakeFinding);
    const baselineContent = [
        '# git0x baseline - findings to ignore',
        '',
        `${h}  # AWS Access Key ID in app.env:1`,
        'deadbeef12345678 # another entry',
    ].join('\n');
    const parsed = parseBaseline(baselineContent);
    assert.equal(parsed.has(h), true);
    assert.equal(parsed.has('deadbeef12345678'), true);
    assert.equal(parsed.size, 2);
});

test('CLI integration: fail-closed exit codes, clean JSON/SARIF/GitHub output, baseline, and binary skip', () => {
    const dir = mkdtempSync(join(tmpdir(), 'git0x-test-'));
    try {
        const rng = mulberry32(0xbeef0006);
        const secret = `ghp_${randStr(rng, SAFE_SECRET_ALPHA, 36)}`;
        writeFileSync(join(dir, 'app.js'), `const api_token = "${secret}";\n`);
        // Binary file with NUL bytes containing a secret-like pattern should be skipped cleanly
        writeFileSync(join(dir, 'blob.js'), Buffer.concat([Buffer.from([0, 1, 2, 0]), Buffer.from(`ghp_${randStr(rng, SAFE_SECRET_ALPHA, 36)}`)]));

        // 1. --ci fails closed with exit code 1 when secret found; binary file skipped
        const ciFail = spawnSync(process.execPath, [CLI_PATH, 'scan', dir, '--ci', '--format', 'json'], { encoding: 'utf8' });
        assert.equal(ciFail.status, 1);
        const parsedJson = JSON.parse(ciFail.stdout);
        assert.equal(parsedJson.summary.files, 1);
        assert.equal(parsedJson.results[0].file, 'app.js');
        assert.ok(parsedJson.summary.findings >= 1);
        assert.ok(parsedJson.results[0].findings.some(f => f.name === 'GitHub Personal Access Token'));
        assert.equal(ciFail.stdout.includes(secret), false, 'JSON output leaked raw secret');

        // 2. --format sarif produces valid parseable SARIF with no banner
        const sarifRun = spawnSync(process.execPath, [CLI_PATH, 'scan', dir, '--format', 'sarif'], { encoding: 'utf8' });
        assert.equal(sarifRun.status, 0);
        const parsedSarif = JSON.parse(sarifRun.stdout);
        assert.equal(parsedSarif.version, '2.1.0');
        assert.ok(parsedSarif.runs[0].results.some(r => r.ruleId === 'github_pat'));

        // 3. --format github produces clean annotations
        const ghRun = spawnSync(process.execPath, [CLI_PATH, 'scan', dir, '--format', 'github'], { encoding: 'utf8' });
        assert.equal(ghRun.status, 0);
        const ghLines = ghRun.stdout.trim().split('\n');
        assert.ok(ghLines.length >= 1);
        for (const line of ghLines) {
            assert.match(line, /^::(error|warning) file=app\.js,line=1::.+: Secret detected$/);
        }

        // 4. --format human never leaks raw secret
        const humanRun = spawnSync(process.execPath, [CLI_PATH, 'scan', dir], { encoding: 'utf8' });
        assert.equal(humanRun.status, 0);
        assert.equal(humanRun.stdout.includes(secret), false, 'Human output leaked raw secret');

        // 5. Invalid --min-severity fails closed with exit code 1
        const badSev = spawnSync(process.execPath, [CLI_PATH, 'scan', dir, '--min-severity', 'invalid'], { encoding: 'utf8' });
        assert.equal(badSev.status, 1);

        // 6. Baseline creation + subsequent --ci scan exits 0
        execFileSync(process.execPath, [CLI_PATH, 'baseline', dir], { encoding: 'utf8' });
        const ciAfterBaseline = spawnSync(process.execPath, [CLI_PATH, 'scan', dir, '--ci', '--format', 'json'], { encoding: 'utf8' });
        assert.equal(ciAfterBaseline.status, 0);
        assert.equal(JSON.parse(ciAfterBaseline.stdout).summary.findings, 0);

        // 7. Single-file scan works
        const singleFile = spawnSync(process.execPath, [CLI_PATH, 'scan', join(dir, 'app.js'), '--format', 'json'], { encoding: 'utf8' });
        assert.equal(singleFile.status, 0);
        assert.ok(JSON.parse(singleFile.stdout).summary.findings >= 1);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('extractVariableName matches the original patterns and stays linear on long identifier runs', () => {
    const original = [
        /(?:const|let|var|export)\s+(\w+)\s*=/,
        /(\w+)\s*[:=]\s*["'`]/,
        /"?(\w+)"?\s*:\s*["'`]/,
        /\.(\w+)\s*=\s*["'`]/,
        /\[['"](\w+)['"]\]\s*=\s*["'`]/,
    ];
    const reference = (line) => {
        for (const re of original) {
            const m = re.exec(line);
            if (m) return m[1];
        }
        return null;
    };

    const rng = mulberry32(0x7661726e);
    const atoms = ['a', 'b9', '_', 'key', 'API_KEY', ' ', '  ', ':', '=', '"', "'", '`', '.', '[', ']', 'const ', 'let ', 'export ', '-', '{', '}'];
    for (let i = 0; i < 3000; i++) {
        let line = '';
        const n = 1 + Math.floor(rng() * 14);
        for (let j = 0; j < n; j++) line += atoms[Math.floor(rng() * atoms.length)];
        assert.equal(extractVariableName(line), reference(line), JSON.stringify(line));
    }

    const hex = 'ab12cd34'.repeat(8000);
    const started = performance.now();
    assert.equal(extractVariableName(`"data": "${hex}`), 'data');
    assert.equal(extractVariableName(hex), null);
    assert.ok(performance.now() - started < 1000, 'extractVariableName took too long on a 64k identifier run');
});
