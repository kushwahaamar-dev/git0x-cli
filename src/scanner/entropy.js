import { isFalsePositive } from './filters.js';
import { hasAnySecretKeyword, hasSecretKeywordsNearby, buildLineOffsets, getLineNumber } from './context.js';

const LUT_SIZE = 512;
const LOG2_LUT = Float64Array.from({ length: LUT_SIZE + 1 }, (_, i) => (i > 0 ? Math.log2(i) : 0));
const ASCII_FREQ = new Int32Array(256);
const ASCII_USED = new Uint8Array(256);

const EXTRACTION_PATTERNS = [
    { regex: /"([^"\n\r]{24,200})"/g, type: 'double_quoted' },
    { regex: /'([^'\n\r]{24,200})'/g, type: 'single_quoted' },
    { regex: /`([^`\n\r]{24,200})`/g, type: 'template' },
    { regex: /[=:]\s*([A-Za-z0-9+/=_-]{24,200})\s*(?:[,;\n\r]|$)/g, type: 'assignment' },
];

export function calculateEntropy(str) {
    if (!str || str.length <= 1) return 0;
    const len = str.length;
    let usedCount = 0;
    let extra = null;

    for (let i = 0; i < len; i++) {
        const code = str.charCodeAt(i);
        if (code < 256) {
            if (ASCII_FREQ[code] === 0) ASCII_USED[usedCount++] = code;
            ASCII_FREQ[code]++;
        } else {
            if (!extra) extra = new Map();
            extra.set(code, (extra.get(code) || 0) + 1);
        }
    }

    let sum = 0;
    for (let i = 0; i < usedCount; i++) {
        const b = ASCII_USED[i];
        const f = ASCII_FREQ[b];
        ASCII_FREQ[b] = 0;
        sum += f * (f <= LUT_SIZE ? LOG2_LUT[f] : Math.log2(f));
    }
    if (extra) {
        for (const f of extra.values()) {
            sum += f * (f <= LUT_SIZE ? LOG2_LUT[f] : Math.log2(f));
        }
    }

    const h = (len <= LUT_SIZE ? LOG2_LUT[len] : Math.log2(len)) - sum / len;
    return h > 0 ? h : 0;
}

export function calculateNormalizedEntropy(str) {
    if (!str || str.length <= 1) return 0;
    const maxH = str.length <= LUT_SIZE ? LOG2_LUT[str.length] : Math.log2(str.length);
    return maxH > 0 ? calculateEntropy(str) / maxH : 0;
}

export function analyzeCharacterClasses(str) {
    let lowercase = false, uppercase = false, digits = false, special = false;
    for (let i = 0; i < str.length; i++) {
        const c = str.charCodeAt(i);
        if (c >= 97 && c <= 122) lowercase = true;
        else if (c >= 65 && c <= 90) uppercase = true;
        else if (c >= 48 && c <= 57) digits = true;
        else special = true;
        if (lowercase && uppercase && digits && special) break;
    }
    const count = lowercase + uppercase + digits + special;
    return { lowercase, uppercase, digits, special, count, hasMultiple: count >= 2 };
}

function calculateEntropyConfidence(str, entropy, hasContext, charClasses) {
    let confidence = 30;
    if (entropy > 5.5) confidence += 20;
    else if (entropy > 5.0) confidence += 10;
    if (str.length >= 32) confidence += 10;
    else if (str.length >= 24) confidence += 5;
    if (hasContext) confidence += 20;
    if (charClasses.count >= 3) confidence += 10;
    return Math.min(100, confidence);
}

export function isLikelySecret(str, content = '', matchIndex = 0) {
    if (str.length < 24) return { likely: false, reason: 'too_short' };
    if (str.length > 500) return { likely: false, reason: 'too_long' };

    const entropy = calculateEntropy(str);
    if (entropy < 5.0) return { likely: false, reason: 'low_entropy', entropy };
    if (isFalsePositive(str, { entropy })) return { likely: false, reason: 'false_positive', entropy };

    const hasContext = hasSecretKeywordsNearby(content, matchIndex, 80);
    if (!hasContext) return { likely: false, reason: 'no_context', entropy };

    const charClasses = analyzeCharacterClasses(str);
    if (!charClasses.hasMultiple) return { likely: false, reason: 'single_char_class', entropy };

    return {
        likely: true,
        entropy,
        charClasses,
        confidence: calculateEntropyConfidence(str, entropy, hasContext, charClasses),
    };
}

export function findEntropySecrets(content, filename = '', lineOffsets = null) {
    if (!hasAnySecretKeyword(content)) return [];
    const findings = [];
    let offsets = lineOffsets;

    for (const { regex, type } of EXTRACTION_PATTERNS) {
        regex.lastIndex = 0;
        let match;
        while ((match = regex.exec(content)) !== null) {
            if (!hasSecretKeywordsNearby(content, match.index, 80)) continue;
            const str = match[1] || match[0];
            const analysis = isLikelySecret(str, content, match.index);
            if (analysis.likely) {
                if (!offsets) offsets = buildLineOffsets(content);
                findings.push({
                    match: str,
                    index: match.index,
                    line: getLineNumber(offsets, match.index),
                    entropy: analysis.entropy,
                    confidence: analysis.confidence,
                    type: 'high_entropy',
                    extractionMethod: type,
                });
            }
        }
    }
    return findings;
}

export default {
    calculateEntropy,
    calculateNormalizedEntropy,
    analyzeCharacterClasses,
    isLikelySecret,
    findEntropySecrets,
};
