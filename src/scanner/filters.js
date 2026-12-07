// False positive filters: catches strings that look like secrets but aren't

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PLACEHOLDER_RE = /^x{3,}$|^0{8,}$|^1{8,}$|^(?:abc|123|0123|1234|abcd|qwert)|(?:example|sample|test|demo|dummy|fake|placeholder|your[-_]?|insert[-_]?|replace[-_]?)|^<.*>$|^\[.*\]$|^\$\{.*\}$|^%[a-z_]+%$|^(.)\1{7,}$/i;
const BASE64_CANDIDATE_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const DECODED_TEST_RE = /example|test|demo|localhost/i;
const NON_SECRET_PREFIX_RE = /^(?:data:image\/|data:application\/|https?:\/\/|file:\/\/|mailto:|tel:)/i;

const BENIGN_VARIABLE_NAMES = [
    'id', 'uuid', 'guid', 'hash', 'checksum', 'digest',
    'signature', 'nonce', 'salt', 'iv', 'vector',
    'session', 'transaction', 'request', 'response',
    'version', 'revision', 'commit', 'ref', 'sha',
];

export function isUUID(str) {
    return str.length === 36 && UUID_RE.test(str);
}

export function isHash(str) {
    if (str.length < 32) return false;
    let hexCount = 0;
    for (let i = 0; i < str.length; i++) {
        const c = str.charCodeAt(i);
        if ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)) {
            hexCount++;
        }
    }
    return hexCount === 32 || hexCount === 40 || hexCount === 64 || hexCount === 128;
}

export function isPlaceholder(str) {
    if (PLACEHOLDER_RE.test(str)) return true;

    // Only attempt base64 decode on valid-looking padded base64 (avoids exception overhead)
    if (str.length >= 8 && str.length <= 256 && (str.length & 3) === 0 && BASE64_CANDIDATE_RE.test(str)) {
        const decoded = Buffer.from(str, 'base64').toString('utf8');
        if (DECODED_TEST_RE.test(decoded)) return true;
    }

    return false;
}

export function hasNonSecretPrefix(str) {
    return NON_SECRET_PREFIX_RE.test(str);
}

export function isBenignVariableName(variableName) {
    const lower = variableName.toLowerCase();
    for (let i = 0; i < BENIGN_VARIABLE_NAMES.length; i++) {
        const name = BENIGN_VARIABLE_NAMES[i];
        if (
            lower === name ||
            lower.endsWith(`_${name}`) ||
            lower.endsWith(`${name}id`) ||
            lower.startsWith(`${name}_`)
        ) {
            return true;
        }
    }
    return false;
}

export function isEncodedBinary(str) {
    if (str.startsWith('iVBORw0KGgo') || str.startsWith('/9j/') || str.startsWith('R0lGODlh')) {
        return true;
    }
    return str.length > 500 && BASE64_CANDIDATE_RE.test(str);
}

export function getFalsePositiveReason(str) {
    if (str.length < 8) return 'too_short';
    if (isUUID(str)) return 'uuid';
    if (isHash(str)) return 'hash';
    if (isPlaceholder(str)) return 'placeholder';
    if (hasNonSecretPrefix(str)) return 'non_secret_prefix';
    if (isEncodedBinary(str)) return 'encoded_binary';
    return null;
}

export function isFalsePositive(str, context = {}) {
    if (getFalsePositiveReason(str) !== null) return true;
    if (context.variableName && isBenignVariableName(context.variableName)) {
        if (!context.entropy || context.entropy < 5.5) return true;
    }
    return false;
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
