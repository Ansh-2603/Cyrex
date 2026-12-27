// Pure client-side encoding, JWT inspection, hashing (RFC 1321 MD5 + Web Crypto SHA),
// and hash format identification utilities for Cyrex Payload Toolkit.

export type EncodingFormat =
  | 'plaintext'
  | 'base64'
  | 'url'
  | 'hex'
  | 'html'
  | 'unicode';

// ------------------------------------------------------------------
// Encoders & Decoders (UTF-8 Safe)
// ------------------------------------------------------------------
export function encodeBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64(input: string): string {
  const cleaned = input.trim().replace(/\s+/g, '');
  const normalized = cleaned.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(
    normalized.length + ((4 - (normalized.length % 4)) % 4),
    '=',
  );
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export function encodeHex(input: string): string {
  return Array.from(new TextEncoder().encode(input))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
}

export function decodeHex(input: string): string {
  const cleaned = input.replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, '');
  if (!cleaned) return '';
  if (cleaned.length % 2 !== 0) {
    throw new Error('Hex input must contain an even number of hexadecimal digits.');
  }
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    bytes[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export function encodeHtmlEntities(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function decodeHtmlEntities(input: string): string {
  const named: Record<string, string> = {
    amp: '&',
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    nbsp: '\u00a0',
  };
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (match, entity: string) => {
    if (entity.startsWith('#x') || entity.startsWith('#X')) {
      const cp = parseInt(entity.slice(2), 16);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    if (entity.startsWith('#')) {
      const cp = parseInt(entity.slice(1), 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    return named[entity] ?? match;
  });
}

export function encodeUnicode(input: string): string {
  return Array.from(input)
    .map((ch) => {
      const out: string[] = [];
      for (let i = 0; i < ch.length; i += 1) {
        out.push(`\\u${ch.charCodeAt(i).toString(16).padStart(4, '0')}`);
      }
      return out.join('');
    })
    .join('');
}

export function decodeUnicode(input: string): string {
  return input
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex: string) =>
      String.fromCodePoint(parseInt(hex, 16)),
    )
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16)),
    );
}

export function convertToPlaintext(input: string, sourceFormat: EncodingFormat): string {
  if (!input) return '';
  switch (sourceFormat) {
    case 'plaintext':
      return input;
    case 'base64':
      return decodeBase64(input);
    case 'url':
      return decodeURIComponent(input);
    case 'hex':
      return decodeHex(input);
    case 'html':
      return decodeHtmlEntities(input);
    case 'unicode':
      return decodeUnicode(input);
  }
}

export function convertFromPlaintext(plaintext: string): Record<Exclude<EncodingFormat, 'plaintext'>, string> {
  return {
    base64: plaintext ? encodeBase64(plaintext) : '',
    url: plaintext ? encodeURIComponent(plaintext) : '',
    hex: plaintext ? encodeHex(plaintext) : '',
    html: plaintext ? encodeHtmlEntities(plaintext) : '',
    unicode: plaintext ? encodeUnicode(plaintext) : '',
  };
}

// ------------------------------------------------------------------
// JWT Inspector
// ------------------------------------------------------------------
export interface JwtFinding {
  severity: 'Critical' | 'High' | 'Medium' | 'Info';
  title: string;
  detail: string;
}

export interface JwtTimestampInfo {
  key: 'iat' | 'nbf' | 'exp';
  label: string;
  raw: number;
  iso: string;
  state: 'valid' | 'expired' | 'future' | 'info';
  relative: string;
}

export interface JwtInspectionResult {
  validStructure: boolean;
  error?: string;
  headerJson: string;
  payloadJson: string;
  headerObj: Record<string, unknown> | null;
  payloadObj: Record<string, unknown> | null;
  hasSignature: boolean;
  signaturePreview: string;
  algorithm: string;
  timestamps: JwtTimestampInfo[];
  findings: JwtFinding[];
}

function formatDelta(msDiff: number): string {
  const absSec = Math.floor(Math.abs(msDiff) / 1000);
  if (absSec < 60) return msDiff >= 0 ? `in ${absSec}s` : `${absSec}s ago`;
  const mins = Math.floor(absSec / 60);
  if (mins < 60) return msDiff >= 0 ? `in ${mins}m` : `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return msDiff >= 0 ? `in ${hours}h` : `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return msDiff >= 0 ? `in ${days}d` : `${days}d ago`;
}

export function inspectJwt(rawToken: string): JwtInspectionResult {
  const token = rawToken.trim().replace(/^Bearer\s+/i, '');
  const empty: JwtInspectionResult = {
    validStructure: false,
    headerJson: '',
    payloadJson: '',
    headerObj: null,
    payloadObj: null,
    hasSignature: false,
    signaturePreview: '',
    algorithm: '',
    timestamps: [],
    findings: [],
  };

  if (!token) return empty;
  const parts = token.split('.');
  if (parts.length !== 3) {
    return {
      ...empty,
      error: `Expected 3 dot-separated JWT segments (header.payload.signature), received ${parts.length}.`,
    };
  }

  let headerObj: Record<string, unknown>;
  let payloadObj: Record<string, unknown>;
  try {
    headerObj = JSON.parse(decodeBase64(parts[0])) as Record<string, unknown>;
    payloadObj = JSON.parse(decodeBase64(parts[1])) as Record<string, unknown>;
  } catch {
    return {
      ...empty,
      error: 'Failed to Base64URL-decode or parse Header/Payload JSON.',
    };
  }

  const algRaw = typeof headerObj.alg === 'string' ? headerObj.alg : '';
  const algLower = algRaw.toLowerCase();
  const hasSignature = Boolean(parts[2] && parts[2].length > 0);
  const findings: JwtFinding[] = [];

  if (!algRaw) {
    findings.push({
      severity: 'Critical',
      title: 'Missing Algorithm (alg) Header',
      detail: 'The JWT header omits the alg field. Strict servers must reject tokens without an explicitly allowlisted algorithm.',
    });
  } else if (algLower === 'none') {
    findings.push({
      severity: 'Critical',
      title: 'Unsigned Token (alg: none)',
      detail: 'The token declares alg: none, disabling cryptographic signature verification. Ensure verifiers strictly reject unsigned JWTs.',
    });
  } else if (algLower.startsWith('hs')) {
    findings.push({
      severity: 'Info',
      title: `Symmetric Algorithm (${algRaw})`,
      detail: 'HMAC tokens share one secret for signing and verifying. Confirm the key is high-entropy (256+ bits) and never exposed client-side.',
    });
  }

  if (!hasSignature && algLower !== 'none') {
    findings.push({
      severity: 'High',
      title: 'Empty Signature Segment',
      detail: 'Token carries an algorithm header but no signature bytes.',
    });
  }

  for (const riskyHeader of ['jku', 'jwk', 'x5u']) {
    if (riskyHeader in headerObj) {
      findings.push({
        severity: 'High',
        title: `Embedded Key Reference (${riskyHeader})`,
        detail: `The "${riskyHeader}" header allows supplying key locations/objects. Verify the server strictly allowlists trusted key sources.`,
      });
    }
  }
  if ('kid' in headerObj) {
    findings.push({
      severity: 'Medium',
      title: 'Key Identifier (kid) Present',
      detail: 'Ensure the server validates kid against a strict allowlist to prevent path traversal or lookup injection.',
    });
  }

  const now = Date.now();
  const timestamps: JwtTimestampInfo[] = [];

  if (typeof payloadObj.iat === 'number') {
    const ms = payloadObj.iat * 1000;
    timestamps.push({
      key: 'iat',
      label: 'Issued At',
      raw: payloadObj.iat,
      iso: new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      state: 'info',
      relative: formatDelta(ms - now),
    });
  }

  if (typeof payloadObj.nbf === 'number') {
    const ms = payloadObj.nbf * 1000;
    const isFuture = ms > now;
    timestamps.push({
      key: 'nbf',
      label: 'Not Before',
      raw: payloadObj.nbf,
      iso: new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      state: isFuture ? 'future' : 'valid',
      relative: formatDelta(ms - now),
    });
    if (isFuture) {
      findings.push({
        severity: 'Info',
        title: 'Token Not Yet Active (nbf)',
        detail: `Token becomes valid ${formatDelta(ms - now)}.`,
      });
    }
  }

  if (typeof payloadObj.exp === 'number') {
    const ms = payloadObj.exp * 1000;
    const expired = ms < now;
    timestamps.push({
      key: 'exp',
      label: 'Expires At',
      raw: payloadObj.exp,
      iso: new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      state: expired ? 'expired' : 'valid',
      relative: formatDelta(ms - now),
    });
    if (expired) {
      findings.push({
        severity: 'Medium',
        title: 'Token Expired',
        detail: `Expiration timestamp passed ${formatDelta(ms - now)}. Confirm endpoints reject expired tokens with HTTP 401.`,
      });
    } else if (typeof payloadObj.iat === 'number' && payloadObj.exp - payloadObj.iat > 60 * 60 * 24 * 30) {
      findings.push({
        severity: 'Medium',
        title: 'Long Token Lifetime (> 30 days)',
        detail: 'Extended access token lifetimes widen the impact of token theft. Prefer short-lived access tokens with rotating refresh tokens.',
      });
    }
  } else {
    findings.push({
      severity: 'High',
      title: 'Missing Expiration Claim (exp)',
      detail: 'The payload lacks an exp timestamp, meaning this token could remain valid indefinitely unless revoked server-side.',
    });
  }

  const sensitiveKeys = Object.keys(payloadObj).filter((k) =>
    /(password|secret|apikey|api_key|private|ssn|card)/i.test(k),
  );
  if (sensitiveKeys.length > 0) {
    findings.push({
      severity: 'High',
      title: `Sensitive Claim Key(s): ${sensitiveKeys.join(', ')}`,
      detail: 'JWT payloads are Base64URL-encoded, not encrypted. Avoid storing secrets or sensitive PII in claims.',
    });
  }

  return {
    validStructure: true,
    headerJson: JSON.stringify(headerObj, null, 2),
    payloadJson: JSON.stringify(payloadObj, null, 2),
    headerObj,
    payloadObj,
    hasSignature,
    signaturePreview: parts[2] ? `${parts[2].slice(0, 48)}${parts[2].length > 48 ? '…' : ''}` : '(empty)',
    algorithm: algRaw || 'Unknown',
    timestamps,
    findings,
  };
}

// ------------------------------------------------------------------
// MD5 (RFC 1321 pure TypeScript) + Web Crypto SHA-1 / 256 / 512
// ------------------------------------------------------------------
function safeAdd(x: number, y: number): number {
  const lsw = (x & 0xffff) + (y & 0xffff);
  const msw = (x >> 16) + (y >> 16) + (lsw >> 16);
  return (msw << 16) | (lsw & 0xffff);
}

function bitRotateLeft(num: number, cnt: number): number {
  return (num << cnt) | (num >>> (32 - cnt));
}

function md5cmn(q: number, a: number, b: number, x: number, s: number, t: number): number {
  return safeAdd(bitRotateLeft(safeAdd(safeAdd(a, q), safeAdd(x, t)), s), b);
}
function md5ff(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return md5cmn((b & c) | (~b & d), a, b, x, s, t);
}
function md5gg(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return md5cmn((b & d) | (c & ~d), a, b, x, s, t);
}
function md5hh(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return md5cmn(b ^ c ^ d, a, b, x, s, t);
}
function md5ii(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
  return md5cmn(c ^ (b | ~d), a, b, x, s, t);
}

export function md5Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const nBytes = bytes.length;
  const words: number[] = [];
  for (let i = 0; i < nBytes; i += 1) {
    words[i >> 2] = (words[i >> 2] || 0) | (bytes[i] << ((i % 4) * 8));
  }
  words[nBytes >> 2] = (words[nBytes >> 2] || 0) | (0x80 << ((nBytes % 4) * 8));
  const totalWords = (((nBytes + 8) >> 6) + 1) * 16;
  while (words.length < totalWords) words.push(0);
  words[totalWords - 2] = (nBytes * 8) >>> 0;
  words[totalWords - 1] = Math.floor((nBytes * 8) / 0x100000000);

  let a = 1732584193;
  let b = -271733879;
  let c = -1732584194;
  let d = 271733878;

  for (let i = 0; i < words.length; i += 16) {
    const olda = a;
    const oldb = b;
    const oldc = c;
    const oldd = d;

    a = md5ff(a, b, c, d, words[i], 7, -680876936);
    d = md5ff(d, a, b, c, words[i + 1], 12, -389564586);
    c = md5ff(c, d, a, b, words[i + 2], 17, 606105819);
    b = md5ff(b, c, d, a, words[i + 3], 22, -1044525330);
    a = md5ff(a, b, c, d, words[i + 4], 7, -176418897);
    d = md5ff(d, a, b, c, words[i + 5], 12, 1200080426);
    c = md5ff(c, d, a, b, words[i + 6], 17, -1473231341);
    b = md5ff(b, c, d, a, words[i + 7], 22, -45705983);
    a = md5ff(a, b, c, d, words[i + 8], 7, 1770035416);
    d = md5ff(d, a, b, c, words[i + 9], 12, -1958414417);
    c = md5ff(c, d, a, b, words[i + 10], 17, -42063);
    b = md5ff(b, c, d, a, words[i + 11], 22, -1990404162);
    a = md5ff(a, b, c, d, words[i + 12], 7, 1804603682);
    d = md5ff(d, a, b, c, words[i + 13], 12, -40341101);
    c = md5ff(c, d, a, b, words[i + 14], 17, -1502002290);
    b = md5ff(b, c, d, a, words[i + 15], 22, 1236535329);

    a = md5gg(a, b, c, d, words[i + 1], 5, -165796510);
    d = md5gg(d, a, b, c, words[i + 6], 9, -1069501632);
    c = md5gg(c, d, a, b, words[i + 11], 14, 643717713);
    b = md5gg(b, c, d, a, words[i], 20, -373897302);
    a = md5gg(a, b, c, d, words[i + 5], 5, -701558691);
    d = md5gg(d, a, b, c, words[i + 10], 9, 38016083);
    c = md5gg(c, d, a, b, words[i + 15], 14, -660478335);
    b = md5gg(b, c, d, a, words[i + 4], 20, -405537848);
    a = md5gg(a, b, c, d, words[i + 9], 5, 568446438);
    d = md5gg(d, a, b, c, words[i + 14], 9, -1019803690);
    c = md5gg(c, d, a, b, words[i + 3], 14, -187363961);
    b = md5gg(b, c, d, a, words[i + 8], 20, 1163531501);
    a = md5gg(a, b, c, d, words[i + 13], 5, -1444681467);
    d = md5gg(d, a, b, c, words[i + 2], 9, -51403784);
    c = md5gg(c, d, a, b, words[i + 7], 14, 1735328473);
    b = md5gg(b, c, d, a, words[i + 12], 20, -1926607734);

    a = md5hh(a, b, c, d, words[i + 5], 4, -378558);
    d = md5hh(d, a, b, c, words[i + 8], 11, -2022574463);
    c = md5hh(c, d, a, b, words[i + 11], 16, 1839030562);
    b = md5hh(b, c, d, a, words[i + 14], 23, -35309556);
    a = md5hh(a, b, c, d, words[i + 1], 4, -1530992060);
    d = md5hh(d, a, b, c, words[i + 4], 11, 1272893353);
    c = md5hh(c, d, a, b, words[i + 7], 16, -155497632);
    b = md5hh(b, c, d, a, words[i + 10], 23, -1094730640);
    a = md5hh(a, b, c, d, words[i + 13], 4, 681279174);
    d = md5hh(d, a, b, c, words[i], 11, -358537222);
    c = md5hh(c, d, a, b, words[i + 3], 16, -722521979);
    b = md5hh(b, c, d, a, words[i + 6], 23, 76029189);
    a = md5hh(a, b, c, d, words[i + 9], 4, -640364487);
    d = md5hh(d, a, b, c, words[i + 12], 11, -421815835);
    c = md5hh(c, d, a, b, words[i + 15], 16, 530742520);
    b = md5hh(b, c, d, a, words[i + 2], 23, -995338651);

    a = md5ii(a, b, c, d, words[i], 6, -198630844);
    d = md5ii(d, a, b, c, words[i + 7], 10, 1126891415);
    c = md5ii(c, d, a, b, words[i + 14], 15, -1416354905);
    b = md5ii(b, c, d, a, words[i + 5], 21, -57434055);
    a = md5ii(a, b, c, d, words[i + 12], 6, 1700485571);
    d = md5ii(d, a, b, c, words[i + 3], 10, -1894986606);
    c = md5ii(c, d, a, b, words[i + 10], 15, -1051523);
    b = md5ii(b, c, d, a, words[i + 1], 21, -2054922799);
    a = md5ii(a, b, c, d, words[i + 8], 6, 1873313359);
    d = md5ii(d, a, b, c, words[i + 15], 10, -30611744);
    c = md5ii(c, d, a, b, words[i + 6], 15, -1560198380);
    b = md5ii(b, c, d, a, words[i + 13], 21, 1309151649);
    a = md5ii(a, b, c, d, words[i + 4], 6, -145523070);
    d = md5ii(d, a, b, c, words[i + 11], 10, -1120210379);
    c = md5ii(c, d, a, b, words[i + 2], 15, 718787259);
    b = md5ii(b, c, d, a, words[i + 9], 21, -343485551);

    a = safeAdd(a, olda);
    b = safeAdd(b, oldb);
    c = safeAdd(c, oldc);
    d = safeAdd(d, oldd);
  }

  return [a, b, c, d]
    .map((word) => {
      let hex = '';
      for (let j = 0; j < 4; j += 1) {
        hex += ((word >> (j * 8)) & 0xff).toString(16).padStart(2, '0');
      }
      return hex;
    })
    .join('');
}

export async function generateAllHashes(input: string): Promise<{
  md5: string;
  sha1: string;
  sha256: string;
  sha512: string;
}> {
  const bytes = new TextEncoder().encode(input);
  const toHex = (buf: ArrayBuffer) =>
    Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

  const [sha1Buf, sha256Buf, sha512Buf] = await Promise.all([
    crypto.subtle.digest('SHA-1', bytes),
    crypto.subtle.digest('SHA-256', bytes),
    crypto.subtle.digest('SHA-512', bytes),
  ]);

  return {
    md5: md5Hex(input),
    sha1: toHex(sha1Buf),
    sha256: toHex(sha256Buf),
    sha512: toHex(sha512Buf),
  };
}

export interface HashMatch {
  name: string;
  confidence: 'High' | 'Likely' | 'Possible';
  posture: 'Strong' | 'Legacy' | 'Weak';
  note: string;
}

export function identifyHashFormat(raw: string): {
  length: number;
  charset: string;
  matches: HashMatch[];
} {
  const s = raw.trim();
  if (!s) return { length: 0, charset: 'Empty', matches: [] };

  const isHex = /^[0-9a-fA-F]+$/.test(s);
  const isBase64 = /^[A-Za-z0-9+/=_-]+$/.test(s);
  const charset = isHex
    ? 'Hexadecimal [0-9a-f]'
    : isBase64
      ? 'Base64 / URL-safe'
      : 'Modular / ASCII';

  const matches: HashMatch[] = [];

  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s)) {
    matches.push({
      name: 'bcrypt',
      confidence: 'High',
      posture: 'Strong',
      note: 'Adaptive Blowfish-based password hash with embedded salt and cost factor.',
    });
  } else if (/^\$argon2(id|i|d)\$/.test(s)) {
    matches.push({
      name: 'Argon2',
      confidence: 'High',
      posture: 'Strong',
      note: 'Modern memory-hard password hashing standard (RFC 9106).',
    });
  } else if (/^\$6\$/.test(s)) {
    matches.push({
      name: 'SHA-512 crypt ($6$)',
      confidence: 'High',
      posture: 'Strong',
      note: 'Unix/Linux shadow password hash using iterated SHA-512 with salt.',
    });
  } else if (/^\$5\$/.test(s)) {
    matches.push({
      name: 'SHA-256 crypt ($5$)',
      confidence: 'High',
      posture: 'Legacy',
      note: 'Unix/Linux salted SHA-256 password hash.',
    });
  } else if (/^\$1\$/.test(s)) {
    matches.push({
      name: 'MD5 crypt ($1$)',
      confidence: 'High',
      posture: 'Weak',
      note: 'Deprecated Unix MD5 password hash. Migrate to yescrypt/Argon2id/bcrypt.',
    });
  } else if (/^pbkdf2_sha256\$/i.test(s)) {
    matches.push({
      name: 'Django PBKDF2-SHA256',
      confidence: 'High',
      posture: 'Strong',
      note: 'Salted iterative key derivation format used by Django.',
    });
  } else if (/^\$P\$/.test(s)) {
    matches.push({
      name: 'phpass / WordPress MD5',
      confidence: 'High',
      posture: 'Weak',
      note: 'Legacy portable PHP password hash; upgrade to bcrypt/Argon2id where supported.',
    });
  } else if (isHex) {
    if (s.length === 8) {
      matches.push({
        name: 'CRC32',
        confidence: 'Likely',
        posture: 'Weak',
        note: 'Non-cryptographic checksum used for integrity error detection only.',
      });
    } else if (s.length === 32) {
      matches.push(
        {
          name: 'MD5',
          confidence: 'Likely',
          posture: 'Weak',
          note: '128-bit digest. Collision-broken; do not use for passwords or signatures.',
        },
        {
          name: 'NTLM',
          confidence: 'Possible',
          posture: 'Weak',
          note: 'Windows MD4-based password hash without salt.',
        },
      );
    } else if (s.length === 40) {
      matches.push(
        {
          name: 'SHA-1',
          confidence: 'Likely',
          posture: 'Weak',
          note: '160-bit digest. Deprecated for collision resistance and password storage.',
        },
        {
          name: 'RIPEMD-160 / MySQL 5',
          confidence: 'Possible',
          posture: 'Weak',
          note: 'Matches 40-char hexadecimal digest layout.',
        },
      );
    } else if (s.length === 56) {
      matches.push({
        name: 'SHA-224 / SHA3-224',
        confidence: 'Likely',
        posture: 'Legacy',
        note: '224-bit cryptographic digest (truncated SHA-2 / SHA-3 family).',
      });
    } else if (s.length === 64) {
      matches.push(
        {
          name: 'SHA-256',
          confidence: 'Likely',
          posture: 'Strong',
          note: '256-bit digest. Safe for integrity checks; use Argon2id/bcrypt for passwords.',
        },
        {
          name: 'SHA3-256 / BLAKE2s',
          confidence: 'Possible',
          posture: 'Strong',
          note: '256-bit hex digest family.',
        },
      );
    } else if (s.length === 96) {
      matches.push({
        name: 'SHA-384 / SHA3-384',
        confidence: 'Likely',
        posture: 'Strong',
        note: '384-bit cryptographic digest.',
      });
    } else if (s.length === 128) {
      matches.push(
        {
          name: 'SHA-512',
          confidence: 'Likely',
          posture: 'Strong',
          note: '512-bit digest. Suitable for checksums and HMAC; salt+stretch for passwords.',
        },
        {
          name: 'SHA3-512 / Whirlpool',
          confidence: 'Possible',
          posture: 'Strong',
          note: '512-bit hex digest family.',
        },
      );
    }
  } else if (/^sha256:[A-Za-z0-9+/=]{43,44}$/i.test(s)) {
    matches.push({
      name: 'Prefixed Base64 SHA-256',
      confidence: 'High',
      posture: 'Strong',
      note: '256-bit SHA-256 digest encoded in Base64.',
    });
  } else if (/^[A-Za-z0-9+/]{22}==$/.test(s)) {
    matches.push({
      name: 'Base64-encoded 128-bit digest (e.g., MD5)',
      confidence: 'Possible',
      posture: 'Weak',
      note: '16-byte raw digest in Base64.',
    });
  } else if (/^[A-Za-z0-9+/]{43}=$/.test(s)) {
    matches.push({
      name: 'Base64-encoded 256-bit digest (e.g., SHA-256)',
      confidence: 'Possible',
      posture: 'Strong',
      note: '32-byte raw digest in Base64.',
    });
  }

  return { length: s.length, charset, matches };
}
