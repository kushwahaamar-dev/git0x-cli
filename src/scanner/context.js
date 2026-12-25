/**
 * Context Analyzer
 * Analyzes code context to determine if a potential secret is real
 */

const SECRET_KEYWORDS = [
    'api_key', 'apikey', 'api-key',
    'secret', 'secret_key', 'secretkey',
    'password', 'passwd', 'pwd',
    'token', 'access_token', 'auth_token', 'bearer',
    'private_key', 'privatekey',
    'credential', 'credentials',
    'auth', 'authorization',
    'client_secret', 'client_id',
    'aws_access', 'aws_secret',
    'database_url', 'db_password', 'db_pass',
    'encryption_key', 'signing_key',
    'webhook_secret', 'signing_secret',
];

const SECRET_KEYWORDS_RE = new RegExp(SECRET_KEYWORDS.join('|'), 'i');
const TEST_KEYWORDS_RE = /test|spec|mock|fake|dummy|stub|fixture|sample|example|demo|placeholder|template|todo|fixme/i;
const LOGGING_RE = /console\.(?:log|info|warn|error|debug)|print\s*\(|logger?\.(?:log|info|warn|error|debug)|puts\s|echo\s/i;
const TEST_FILE_RE = /\.(?:test|spec|stories)\.[jt]sx?$|__(?:tests|mocks|fixtures)__|\/(?:tests?|fixtures?|mocks?)\/|\.example\./;
const SENSITIVE_FILE_RE = /\.env(?:$|\.)|\.(?:pem|key)$|credentials|secrets|config\.(?:prod|production)/i;

// (?<!\w) keeps these linear: without it a failed match retries from every position inside a long
// identifier or hex run, which is quadratic on single-line files such as minified JSON.
const VAR_EXTRACT_PATTERNS = [
    /(?:const|let|var|export)\s+(\w+)\s*=/,
    /(?<!\w)(\w+)\s*[:=]\s*["'`]/,
    /"?(?<!\w)(\w+)"?\s*:\s*["'`]/,
    /\.(\w+)\s*=\s*["'`]/,
    /\[['"](\w+)['"]\]\s*=\s*["'`]/,
];

export function buildLineOffsets(content) {
    const offsets = [];
    let pos = content.indexOf('\n');
    while (pos !== -1) {
        offsets.push(pos);
        pos = content.indexOf('\n', pos + 1);
    }
    return offsets;
}

export function getLineNumber(lineOffsets, index) {
    let lo = 0;
    let hi = lineOffsets.length;
    while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (lineOffsets[mid] < index) lo = mid + 1;
        else hi = mid;
    }
    return lo + 1;
}

export function extractVariableName(line) {
    for (let i = 0; i < VAR_EXTRACT_PATTERNS.length; i++) {
        const match = VAR_EXTRACT_PATTERNS[i].exec(line);
        if (match) return match[1];
    }
    return null;
}

export function isSecretVariableName(name) {
    return Boolean(name) && SECRET_KEYWORDS_RE.test(name);
}

export function hasAnySecretKeyword(content) {
    return SECRET_KEYWORDS_RE.test(content);
}

export function hasSecretKeywordsNearby(content, matchIndex, range = 50) {
    const start = matchIndex > range ? matchIndex - range : 0;
    const end = matchIndex + range < content.length ? matchIndex + range : content.length;
    return SECRET_KEYWORDS_RE.test(content.slice(start, end));
}

export function isComment(line) {
    const trimmed = line.trimStart();
    return (
        trimmed.startsWith('//') ||
        trimmed.startsWith('#') ||
        trimmed.startsWith('/*') ||
        trimmed.startsWith('*') ||
        trimmed.startsWith('"""') ||
        trimmed.startsWith("'''") ||
        trimmed.includes('<!--')
    );
}

export function isLoggingStatement(line) {
    return LOGGING_RE.test(line);
}

export function isTestFile(filePath) {
    return TEST_FILE_RE.test(filePath);
}

export function isSensitiveFile(filePath) {
    return SENSITIVE_FILE_RE.test(filePath);
}

export function hasTestIndicators(line) {
    return TEST_KEYWORDS_RE.test(line);
}

export function analyzeContext(content, match, matchIndex, filePath = '') {
    const lineStart = content.lastIndexOf('\n', matchIndex - 1) + 1;
    const lineEnd = content.indexOf('\n', matchIndex);
    const line = content.slice(lineStart, lineEnd === -1 ? content.length : lineEnd);

    const variableName = extractVariableName(line);
    const signals = {
        variableName,
        isSecretVariable: isSecretVariableName(variableName),
        hasNearbyKeywords: hasSecretKeywordsNearby(content, matchIndex),
        isInComment: isComment(line),
        isLogging: isLoggingStatement(line),
        isTestFile: isTestFile(filePath),
        isSensitiveFile: isSensitiveFile(filePath),
        hasTestIndicators: hasTestIndicators(line),
        line: line.trim(),
    };

    let modifier = 0;
    if (signals.isSecretVariable) modifier += 25;
    if (signals.hasNearbyKeywords) modifier += 15;
    if (signals.isSensitiveFile) modifier += 20;
    if (signals.isInComment) modifier -= 25;
    if (signals.isTestFile) modifier -= 30;
    if (signals.hasTestIndicators) modifier -= 35;
    if (signals.isLogging) modifier -= 10;

    return {
        ...signals,
        confidenceModifier: modifier,
    };
}

export default {
    extractVariableName,
    isSecretVariableName,
    hasAnySecretKeyword,
    hasSecretKeywordsNearby,
    isComment,
    isLoggingStatement,
    isTestFile,
    isSensitiveFile,
    hasTestIndicators,
    analyzeContext,
};
