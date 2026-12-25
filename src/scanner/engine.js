import { SECRET_PATTERNS } from './patterns.js';
import { calculateEntropy, findEntropySecrets } from './entropy.js';
import { isFalsePositive } from './filters.js';
import {
    analyzeContext,
    hasAnySecretKeyword,
    hasSecretKeywordsNearby,
    buildLineOffsets,
    getLineNumber,
} from './context.js';

export const SCANNABLE_EXTENSIONS = new Set([
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
    '.py', '.pyw', '.rb', '.php', '.java', '.go', '.rs', '.swift', '.kt', '.scala',
    '.cs', '.cpp', '.c', '.h', '.hpp',
    '.env', '.yml', '.yaml', '.json', '.xml', '.toml', '.ini', '.cfg', '.conf', '.properties',
    '.sh', '.bash', '.zsh', '.fish', '.ps1',
    '.sql', '.graphql', '.gql', '.tf', '.tfvars', '.hcl',
    '.dockerfile', 'dockerfile', '.md', '.txt',
]);

export const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };

function extractLiteralHint(regex) {
    if (regex.ignoreCase) return null;
    let src = regex.source.replace(/^\(\?<![^)]+\)/, '');
    if (src.startsWith('(') && !src.startsWith('(?')) src = src.slice(1);
    src = src.replace(/^\[[^\]]+\](?![?*+{])/, '');

    let literal = '';
    for (let i = 0; i < src.length; i++) {
        let ch = src[i];
        let next = i + 1;
        if (ch === '\\' && /[./\-+_]/.test(src[i + 1] || '')) {
            ch = src[i + 1];
            next = i + 2;
        } else if (!/[A-Za-z0-9_:=;@/-]/.test(ch)) {
            break;
        }
        const q = src[next];
        if (q === '?' || q === '*' || (q === '{' && src[next + 1] === '0')) break;
        literal += ch;
        i = next - 1;
    }
    return literal.length >= 2 ? literal : null;
}

const COMPILED_PATTERNS = Object.entries(SECRET_PATTERNS).map(([key, config]) => ({
    key,
    config,
    hint: extractLiteralHint(config.pattern),
    contextRequiredLower: config.contextRequired?.map(kw => kw.toLowerCase()) || null,
}));

export function maskSecret(secret, visibleChars = 4) {
    if (!secret) return '';
    const len = secret.length;
    const vis = Math.max(0, visibleChars | 0);
    if (len <= vis * 2) {
        const masked = '*'.repeat(len);
        return masked === secret ? '[REDACTED]' : masked;
    }
    const maskLen = Math.min(16, Math.max(4, len - vis * 2));
    const masked = `${secret.slice(0, vis)}${'*'.repeat(maskLen)}${secret.slice(len - vis)}`;
    return masked.includes(secret) ? '[REDACTED]' : masked;
}

function calculateConfidence(config, context, entropy, match) {
    let confidence = 45 + context.confidenceModifier;
    if (config.severity === 'critical') confidence += 10;
    if (config.validate && config.validate(match)) confidence += 15;
    if (entropy > 5.0) confidence += 10;
    else if (entropy > 4.0) confidence += 5;
    return Math.max(0, Math.min(100, confidence));
}

function hasContextOnLine(content, matchIndex, keywordsLower) {
    if (hasSecretKeywordsNearby(content, matchIndex)) return true;
    const lineStart = content.lastIndexOf('\n', matchIndex - 1) + 1;
    const lineEnd = content.indexOf('\n', matchIndex);
    const lowerLine = content.slice(lineStart, lineEnd === -1 ? content.length : lineEnd).toLowerCase();
    return keywordsLower.some(kw => lowerLine.includes(kw));
}

export async function scanContent(content, filename = 'unknown', options = {}) {
    const findings = [];
    const seenMatches = new Set();
    const { enablePatterns = true, enableEntropy = true, minConfidence = 40 } = options;

    let lineOffsets = null;
    const getLine = (idx) => getLineNumber((lineOffsets ||= buildLineOffsets(content)), idx);

    const hasFileSecretKw = hasAnySecretKeyword(content);
    let lowerContent = null;
    const getLower = () => (lowerContent ??= content.toLowerCase());

    if (enablePatterns) {
        for (const { key: patternKey, config, hint, contextRequiredLower } of COMPILED_PATTERNS) {
            if (hint !== null && content.indexOf(hint) === -1) continue;
            if (contextRequiredLower && !hasFileSecretKw && !contextRequiredLower.some(kw => getLower().includes(kw))) {
                continue;
            }

            config.pattern.lastIndex = 0;
            let match;
            while ((match = config.pattern.exec(content)) !== null) {
                const matchStr = config.extractGroup ? (match[config.extractGroup] || match[0]) : match[0];
                const dedupKey = `${patternKey}:${match.index}:${matchStr}`;
                if (seenMatches.has(dedupKey)) continue;
                seenMatches.add(dedupKey);

                if (isFalsePositive(matchStr)) continue;
                if (config.validate && !config.validate(matchStr)) continue;
                if (contextRequiredLower && !hasContextOnLine(content, match.index, contextRequiredLower)) continue;

                const context = analyzeContext(content, matchStr, match.index, filename);
                const entropy = calculateEntropy(matchStr);
                const confidence = calculateConfidence(config, context, entropy, matchStr);
                if (confidence < minConfidence) continue;

                const line = getLine(match.index);
                findings.push({
                    id: `${filename}:${line}:${patternKey}`,
                    type: patternKey,
                    patternKey,
                    severity: config.severity,
                    name: config.name,
                    description: config.description,
                    remediation: config.remediation,
                    file: filename,
                    line,
                    match: matchStr,
                    masked: maskSecret(matchStr),
                    context: context.line,
                    entropy: Math.round(entropy * 100) / 100,
                    confidence,
                    signals: {
                        pattern: true,
                        contextKeywords: context.hasNearbyKeywords,
                        secretVariable: context.isSecretVariable,
                        inComment: context.isInComment,
                        testFile: context.isTestFile,
                    },
                    timestamp: new Date().toISOString(),
                });
            }
        }
    }

    if (enableEntropy && hasFileSecretKw) {
        for (const ef of findEntropySecrets(content, filename, lineOffsets)) {
            if (findings.some(f => f.match === ef.match || f.match.includes(ef.match) || ef.match.includes(f.match))) {
                continue;
            }
            if (isFalsePositive(ef.match)) continue;

            const context = analyzeContext(content, ef.match, ef.index, filename);
            if (context.isTestFile || context.isInComment) continue;
            if (!context.isSecretVariable && !context.hasNearbyKeywords) continue;

            const confidence = Math.max(0, Math.min(100, ef.confidence + context.confidenceModifier));
            if (confidence < minConfidence) continue;

            findings.push({
                id: `${filename}:${ef.line}:entropy`,
                type: 'high_entropy',
                patternKey: 'high_entropy',
                severity: confidence >= 70 ? 'high' : 'medium',
                name: 'High Entropy String',
                description: 'Detected high-randomness string near secret-related keywords.',
                remediation: 'Verify if this is a secret. If so, move to environment variables.',
                file: filename,
                line: ef.line,
                match: ef.match,
                masked: maskSecret(ef.match),
                context: context.line,
                entropy: Math.round(ef.entropy * 100) / 100,
                confidence,
                signals: {
                    pattern: false,
                    entropy: true,
                    contextKeywords: context.hasNearbyKeywords,
                    secretVariable: context.isSecretVariable,
                },
                timestamp: new Date().toISOString(),
            });
        }
    }

    findings.sort((a, b) => ((SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0)) || (a.line - b.line));
    return findings;
}

export function quickScan(content) {
    const findings = [];
    let lineOffsets = null;

    for (const { key: patternKey, config, hint } of COMPILED_PATTERNS) {
        if (hint !== null && content.indexOf(hint) === -1) continue;
        config.pattern.lastIndex = 0;
        let match;
        while ((match = config.pattern.exec(content)) !== null) {
            const matchStr = config.extractGroup ? (match[config.extractGroup] || match[0]) : match[0];
            if (isFalsePositive(matchStr)) continue;
            if (config.validate && !config.validate(matchStr)) continue;
            findings.push({
                type: patternKey,
                severity: config.severity,
                name: config.name,
                line: getLineNumber((lineOffsets ||= buildLineOffsets(content)), match.index),
                match: matchStr,
            });
        }
    }
    return findings;
}
