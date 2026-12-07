import { performance } from 'perf_hooks';
import { scanContent, quickScan } from '../src/scanner/engine.js';
import { calculateEntropy } from '../src/scanner/entropy.js';

// Deterministic PRNG (mulberry32) so benchmark corpus is identical across runs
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

function randChars(rng, alphabet, len) {
    let out = '';
    for (let i = 0; i < len; i++) {
        out += alphabet[Math.floor(rng() * alphabet.length)];
    }
    return out;
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const HEX = '0123456789abcdef';
const UPPER_ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function buildCorpus() {
    const rng = mulberry32(0x61707830);
    const files = [];

    // 70 clean source files (~12KB each) with typical identifiers, hashes, UUIDs, URLs
    for (let i = 0; i < 70; i++) {
        const lines = [];
        lines.push(`// Module ${i} - application service layer`);
        lines.push(`import { createHandler } from './runtime/handler_${i}.js';`);
        for (let l = 0; l < 160; l++) {
            const r = rng();
            if (r < 0.25) {
                lines.push(`export function processRecord${l}(inputPayload, options) { return inputPayload.items.map((x) => x.identifier_${randChars(rng, ALNUM, 18)}); }`);
            } else if (r < 0.45) {
                lines.push(`const checksum_${l} = "${randChars(rng, HEX, 64)}"; // sha256 digest`);
            } else if (r < 0.65) {
                lines.push(`const endpointUrl_${l} = "https://api.service.internal/v2/resources/${randChars(rng, HEX, 8)}-${randChars(rng, HEX, 4)}-4${randChars(rng, HEX, 3)}-a${randChars(rng, HEX, 3)}-${randChars(rng, HEX, 12)}";`);
            } else if (r < 0.85) {
                lines.push(`const componentClassName_${l} = "flex items-center justify-between px-4 py-2 rounded-lg bg-slate-900 text-slate-100";`);
            } else {
                lines.push(`const longIdentifier_${l} = "${randChars(rng, ALNUM, 36)}";`);
            }
        }
        files.push({ name: `src/services/module_${i}.js`, content: lines.join('\n') });
    }

    // 20 config/env-like files with secret keywords and placeholders / some real-looking secrets
    for (let i = 0; i < 20; i++) {
        const lines = [];
        lines.push(`# Configuration file ${i}`);
        lines.push(`APP_ENV=production`);
        lines.push(`API_KEY=your_api_key_placeholder_here`);
        lines.push(`DATABASE_HOST=db-${i}.internal.local`);
        for (let l = 0; l < 60; l++) {
            lines.push(`SERVICE_OPTION_${l}=${randChars(rng, ALNUM, 26)}`);
        }
        if (i % 4 === 0) {
            lines.push(`AWS_ACCESS_KEY_ID=AKIA${randChars(rng, UPPER_ALNUM, 16)}`);
            lines.push(`GITHUB_TOKEN=ghp_${randChars(rng, ALNUM, 36)}`);
        }
        if (i % 5 === 0) {
            lines.push(`STRIPE_KEY=sk_live_${randChars(rng, ALNUM, 28)}`);
            lines.push(`OPENAI_KEY=sk-${randChars(rng, ALNUM, 48)}`);
        }
        if (i % 6 === 0) {
            lines.push(`const custom_secret_token = "${randChars(rng, B64, 44)}";`);
        }
        files.push({ name: `config/service_${i}.env`, content: lines.join('\n') });
    }

    // 10 JSON/YAML files with nested data, base64 images, and occasional JWT / webhook
    for (let i = 0; i < 10; i++) {
        const lines = [];
        lines.push('{');
        lines.push(`  "name": "service-${i}",`);
        lines.push(`  "icon": "data:image/png;base64,iVBORw0KGgo${randChars(rng, B64, 240)}",`);
        for (let l = 0; l < 80; l++) {
            lines.push(`  "field_${l}": "${randChars(rng, ALNUM, 30)}",`);
        }
        if (i % 3 === 0) {
            lines.push(`  "webhook": "https://hooks.slack.com/services/T${randChars(rng, UPPER_ALNUM, 8)}/B${randChars(rng, UPPER_ALNUM, 8)}/${randChars(rng, ALNUM, 24)}",`);
        }
        lines.push(`  "version": "1.0.${i}"`);
        lines.push('}');
        files.push({ name: `data/manifest_${i}.json`, content: lines.join('\n') });
    }

    return files;
}

function buildEntropySamples() {
    const rng = mulberry32(0x12345678);
    const samples = [];
    for (let i = 0; i < 10000; i++) {
        const len = 16 + (i % 120);
        const alpha = i % 3 === 0 ? B64 : i % 3 === 1 ? ALNUM : HEX;
        samples.push(randChars(rng, alpha, len));
    }
    return samples;
}

function stats(times) {
    const sorted = [...times].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    const median = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    const min = sorted[0];
    const max = sorted[sorted.length - 1];
    const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
    return { median, min, max, p95 };
}

async function runBench(name, fn, warmup = 3, runs = 15) {
    for (let i = 0; i < warmup; i++) await fn();
    const times = [];
    let lastResult;
    for (let i = 0; i < runs; i++) {
        const t0 = performance.now();
        lastResult = await fn();
        times.push(performance.now() - t0);
    }
    const s = stats(times);
    console.log(
        `${name.padEnd(28)} median=${s.median.toFixed(2)}ms  min=${s.min.toFixed(2)}ms  p95=${s.p95.toFixed(2)}ms  max=${s.max.toFixed(2)}ms  (runs=${runs}, result=${lastResult})`
    );
    return s;
}

const corpus = buildCorpus();
const totalBytes = corpus.reduce((acc, f) => acc + f.content.length, 0);
const entropySamples = buildEntropySamples();

console.log(`Corpus: ${corpus.length} files, ${(totalBytes / 1024).toFixed(1)} KB`);

await runBench('scanContent (full corpus)', async () => {
    let total = 0;
    for (const f of corpus) {
        const res = await scanContent(f.content, f.name);
        total += res.length;
    }
    return total;
});

await runBench('quickScan (full corpus)', () => {
    let total = 0;
    for (const f of corpus) {
        total += quickScan(f.content).length;
    }
    return total;
});

await runBench('calculateEntropy (10k strs)', () => {
    let sum = 0;
    for (const s of entropySamples) {
        sum += calculateEntropy(s);
    }
    return Math.round(sum);
});
