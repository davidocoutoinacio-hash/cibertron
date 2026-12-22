import { createHash } from 'node:crypto';

/** Entropia de Shannon em bits por caractere. Texto aleatório: ~4 a 6; palavras: ~2,5 a 3,5. */
export function entropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

const PLACEHOLDER =
  /example|exemplo|xxxx|your[_-]?(?:api|key|token|secret|pass)|seu[_-]|sua[_-]|placeholder|changeme|change[_-]me|dummy|redacted|replace[_-]?me|insira|coloque|<[^<>]*>|\$\{|\{\{|%s|\*{3}|\.{3}|…/i;

/** Valor de exemplo, modelo ou mascarado (não é segredo real). */
export function isPlaceholder(value: string): boolean {
  if (PLACEHOLDER.test(value)) return true;
  if (/(.)\1{7}/.test(value)) return true; // aaaaaaaa, 00000000
  if (value.length >= 16 && new Set(value).size < 6) return true;
  return /0123456789|abcdefghij|1234567890/i.test(value);
}

/** Leitura de variável de ambiente ou de configuração, não um valor literal. */
export function isReference(value: string): boolean {
  return /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|getenv|env\(|ENV\[|\$|%[A-Z_]+%|config\.|settings\.|secrets\.)/i
    .test(value.trim());
}

// ---- Base58Check (chaves Bitcoin e derivadas)

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest();

export function base58Decode(text: string): Uint8Array | undefined {
  let n = 0n;
  for (const ch of text) {
    const v = B58.indexOf(ch);
    if (v < 0) return undefined;
    n = n * 58n + BigInt(v);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n % 256n));
    n /= 256n;
  }
  for (const ch of text) {
    if (ch !== '1') break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

export function base58Encode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = '';
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}

/** Decodifica e confere o checksum (4 bytes de sha256(sha256(payload))). Devolve o payload. */
export function base58Check(text: string): Uint8Array | undefined {
  const raw = base58Decode(text);
  if (!raw || raw.length < 5) return undefined;
  const payload = raw.subarray(0, -4);
  const check = sha256(sha256(payload)).subarray(0, 4);
  return check.every((b, i) => b === raw[raw.length - 4 + i]) ? payload : undefined;
}

export function base58CheckEncode(payload: Uint8Array): string {
  const check = sha256(sha256(payload)).subarray(0, 4);
  return base58Encode(Uint8Array.from([...payload, ...check]));
}

// ---- JWT e base64

export function decodeBase64(text: string): string | undefined {
  try {
    const out = Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return out.includes('\uFFFD') ? undefined : out;
  } catch {
    return undefined;
  }
}

export function decodeJson(text: string): Record<string, unknown> | undefined {
  const raw = decodeBase64(text);
  if (!raw) return undefined;
  try {
    const value = JSON.parse(raw);
    return value && typeof value === 'object' ? value : undefined;
  } catch {
    return undefined;
  }
}
