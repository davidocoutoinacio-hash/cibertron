import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import { num } from './guards.ts';
import type { SharedOp } from './protocol.ts';

export const MAX_MESSAGE = 4 * 1024 * 1024;

/** Envelope opaco: tudo que vai para o Redis é cifrado e autenticado com chaves derivadas do segredo. */
export interface Envelope {
  i: string;
  n: string;
  t: number;
  ops: unknown[];
}

export function createEnvelope(secret: string, instanceId: string, now: () => number) {
  const derive = (label: string) => createHmac('sha256', secret).update(`cibertron:shared:v2:${label}`).digest();
  const encKey = derive('enc');
  const fieldKey = derive('field');
  const AAD = Buffer.from('cibertron-shared-v2');
  /** Nome do campo gravado: pseudônimo estável (o mesmo fato sobrescreve o mesmo campo). */
  const fieldName = (fact: string) => `f.${createHmac('sha256', fieldKey).update(fact).digest('base64url').slice(0, 27)}`;

  /** Cifra e autentica: `v2.` + base64url(iv | tag | texto cifrado). */
  function seal(ops: SharedOp[]): string {
    const plain = Buffer.from(JSON.stringify({ v: 2, i: instanceId, n: randomBytes(9).toString('base64url'), t: now(), ops }));
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', encKey, iv);
    cipher.setAAD(AAD);
    const body = Buffer.concat([cipher.update(plain), cipher.final()]);
    return `v2.${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url')}`;
  }

  function open(message: string): Envelope | undefined {
    if (typeof message !== 'string' || message.length > MAX_MESSAGE || !message.startsWith('v2.')) return undefined;
    try {
      const raw = Buffer.from(message.slice(3), 'base64url');
      if (raw.length < 29) return undefined;
      const decipher = createDecipheriv('aes-256-gcm', encKey, raw.subarray(0, 12));
      decipher.setAAD(AAD);
      decipher.setAuthTag(raw.subarray(12, 28));
      const plain = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]); // falha se adulterado
      const env = JSON.parse(plain.toString('utf8'));
      if (env?.v !== 2 || typeof env.i !== 'string' || typeof env.n !== 'string' || !num(env.t) || !Array.isArray(env.ops)) {
        return undefined;
      }
      return env;
    } catch {
      return undefined;
    }
  }

  return { seal, open, fieldName };
}
