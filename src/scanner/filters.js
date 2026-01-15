// false positive filters
// catches stuff that looks like secrets but isn't

// uuid v1-v5
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// common hashes
const HASH_PATTERNS = {
    md5: /^[a-f0-9]{32}$/i,
    sha1: /^[a-f0-9]{40}$/i,
    sha256: /^[a-f0-9]{64}$/i,
    sha512: /^[a-f0-9]{128}$/i,
};

// stuff people use in examples/docs
const PLACEHOLDER_PATTERNS = [
    /^x{3,}$/i,
    /^0{8,}$/,
    /^1{8,}$/,
    /^(abc|123|test|demo|example|sample|dummy|fake|placeholder)/i,
    /(example|sample|test|demo|dummy|fake|placeholder|your[-_]?|insert[-_]?|replace[-_]?)/i,
    /^<.*>$/,
    /^\[.*\]$/,
    /^\$\{.*\}$/,
    /^%[a-z_]+%$/i,
];

// not secrets
const FALSE_POSITIVE_PREFIXES = [
    'data:image/',
    'data:application/',
    'http://',
    'https://',
    'file://',
    'mailto:',
    'tel:',
];

// vars that usually hold non-secrets
const BENIGN_VARIABLE_NAMES = [
    'id', 'uuid', 'guid', 'hash', 'checksum', 'digest',
    'signature', 'nonce', 'salt', 'iv', 'vector',
    'session', 'transaction', 'request', 'response',
    'version', 'revision', 'commit', 'ref', 'sha',
];

export function isUUID(str) {
    return UUID_PATTERN.test(str);
}

export function isHash(str) {
    const clean = str.replace(/[^a-f0-9]/gi, '');
    return Object.values(HASH_PATTERNS).some(pattern => pattern.test(clean));
}

export function isPlaceholder(str) {
    const lower = str.toLowerCase();

    if (PLACEHOLDER_PATTERNS.some(p => p.test(str))) return true;

    // repeating chars like "aaaaaaaa"
    if (/^(.)\1{7,}$/.test(str)) return true;

    // sequential stuff
    if (/^(0123|1234|abcd|qwert)/i.test(str)) return true;

    // check if base64 decodes to obvious test data
    try {
        const decoded = atob(str);
        if (/(example|test|demo|localhost)/i.test(decoded)) return true;
    } catch { }

    return false;
}

export function hasNonSecretPrefix(str) {
    const lower = str.toLowerCase();
    return FALSE_POSITIVE_PREFIXES.some(prefix => lower.startsWith(prefix));
}

export function isBenignVariableName(variableName) {
    const lower = variableName.toLowerCase();
    return BENIGN_VARIABLE_NAMES.some(name =>
        lower === name ||
        lower.endsWith(`_${name}`) ||
        lower.endsWith(`${name}Id`) ||
        lower.startsWith(`${name}_`)
    );
}

export function isEncodedBinary(str) {
    // long base64 = probably a file, not a secret
    if (str.length > 500 && /^[A-Za-z0-9+/=]+$/.test(str)) return true;

    // image signatures
    if (str.startsWith('iVBORw0KGgo')) return true;  // png
    if (str.startsWith('/9j/')) return true;          // jpg
    if (str.startsWith('R0lGODlh')) return true;      // gif

    return false;
}

// main check - runs all filters
export function isFalsePositive(str, context = {}) {
    if (str.length < 8) return true;

    if (isUUID(str)) return true;
    if (isHash(str)) return true;
    if (isPlaceholder(str)) return true;
    if (hasNonSecretPrefix(str)) return true;
    if (isEncodedBinary(str)) return true;

    if (context.variableName && isBenignVariableName(context.variableName)) {
        if (!context.entropy || context.entropy < 5.5) return true;
    }

    return false;
}

// for debugging - tells you why something got filtered
export function getFalsePositiveReason(str) {
    if (str.length < 8) return 'too_short';
    if (isUUID(str)) return 'uuid';
    if (isHash(str)) return 'hash';
    if (isPlaceholder(str)) return 'placeholder';
    if (hasNonSecretPrefix(str)) return 'non_secret_prefix';
    if (isEncodedBinary(str)) return 'encoded_binary';
    return null;
}

export default {
    isUUID,
    isHash,
    isPlaceholder,
    hasNonSecretPrefix,
    isBenignVariableName,
    isEncodedBinary,
    isFalsePositive,
    getFalsePositiveReason,
};
