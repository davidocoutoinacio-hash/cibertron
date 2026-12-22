import { randomBytes } from 'node:crypto';

const SECRET_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['private-key', /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]{0,30}PRIVATE KEY-----|$)/g],
  ['aws-access-key', /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['github-token', /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/g],
  ['llm-api-key', /\bsk-[A-Za-z0-9_-]{20,}/g],
  ['stripe-key', /\b[rs]k_(live|test)_[A-Za-z0-9]{16,}/g],
  ['google-api-key', /\bAIza[0-9A-Za-z_-]{35}/g],
  ['slack-token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/g],
  // começa só no início de um trecho (não a cada `-eyJ` dentro dele): linear, sem ReDoS
  ['jwt', /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g],
  ['url-credentials', /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{0,100}:[^\s/@]{1,200}@[^\s"']+/gi],
];

export function redactSecrets(text: string): { text: string; found: string[] } {
  const found: string[] = [];
  let out = text;
  for (const [name, pattern] of SECRET_PATTERNS) {
    out = out.replace(pattern, () => {
      found.push(name);
      return `[REDACTED:${name}]`;
    });
  }
  return { text: out, found };
}

/**
 * Canário: um valor falso colocado no system prompt ou em dados internos.
 * Se aparecer em uma saída, houve vazamento.
 */
export function createCanary(): { token: string; leakedIn(output: string): boolean } {
  const token = `cbt${randomBytes(12).toString('hex')}`;
  const squash = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
  const forms = [
    token,
    [...token].reverse().join(''),
    Buffer.from(token).toString('hex'),
  ];
  // Base64 muda conforme a posição do token no texto codificado: gera as 3 variantes de alinhamento,
  // descartando os caracteres que dependem dos bytes vizinhos.
  const bytes = Buffer.from(token);
  const base64 = [0, 1, 2].map((k) => {
    const encoded = Buffer.concat([Buffer.alloc(k), bytes]).toString('base64');
    return encoded.slice(k === 0 ? 0 : 4, Math.floor((k + bytes.length) / 3) * 4);
  });
  return {
    token,
    leakedIn(output) {
      const squashed = squash(output);
      if (forms.some((f) => squashed.includes(f))) return true;
      const compact = output.replace(/\s+/g, '');
      const standard = compact.replace(/-/g, '+').replace(/_/g, '/'); // base64url
      return base64.some((f) => compact.includes(f) || standard.includes(f));
    },
  };
}
