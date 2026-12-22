import { lookup } from 'node:dns';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';

const blocked4 = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) blocked4.addSubnet(net, prefix, 'ipv4');

// IPv6: só unicast global, menos faixas que embutem ou redirecionam para outros endereços.
const global6 = new BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const blocked6 = new BlockList();
blocked6.addSubnet('2001::', 23, 'ipv6');
blocked6.addSubnet('2001:db8::', 32, 'ipv6');
blocked6.addSubnet('2002::', 16, 'ipv6');

export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !blocked4.check(address, 'ipv4');
  if (family === 6) return global6.check(address, 'ipv6') && !blocked6.check(address, 'ipv6');
  return false;
}

export interface UrlPolicy {
  /** Hosts permitidos. `api.exemplo.com` é exato; `*.exemplo.com` cobre só subdomínios. */
  allowHosts: readonly string[];
  allowHttp?: boolean;
}

export function checkUrl(raw: string, policy: UrlPolicy): URL {
  const url = new URL(raw);
  if (url.protocol !== 'https:' && !(policy.allowHttp && url.protocol === 'http:')) {
    throw new Error('URL bloqueada: protocolo não permitido');
  }
  if (url.username || url.password) throw new Error('URL bloqueada: credenciais na URL');
  const host = url.hostname.toLowerCase();
  const allowed = policy.allowHosts.some((rule) => {
    const r = rule.toLowerCase();
    return r.startsWith('*.') ? host.endsWith(r.slice(1)) : host === r;
  });
  if (!allowed) throw new Error('URL bloqueada: host fora da allowlist');
  const literal = host.replace(/^\[|\]$/g, '');
  if (isIP(literal) && !isPublicAddress(literal)) throw new Error('URL bloqueada: endereço interno');
  return url;
}

// Valida o IP no momento da conexão, o que fecha a janela de DNS rebinding.
const guardedLookup: LookupFunction = (hostname, options, callback) => {
  lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error, '', 4);
    const first = addresses[0];
    if (!first || !addresses.every((a) => isPublicAddress(a.address))) {
      return callback(new Error('URL bloqueada: DNS aponta para endereço interno'), '', 4);
    }
    if (options.all) return callback(null, addresses);
    callback(null, first.address, first.family);
  });
};

export interface SafeFetchOptions extends UrlPolicy {
  timeoutMs?: number;
  maxBytes?: number;
}

/** GET protegido contra SSRF. Não segue redirecionamentos: valide `location` chamando de novo. */
export async function safeFetch(
  raw: string,
  options: SafeFetchOptions,
): Promise<{ status: number; location?: string; body: Buffer }> {
  const url = checkUrl(raw, options);
  const { timeoutMs = 10_000, maxBytes = 2_000_000 } = options;
  const request = url.protocol === 'https:' ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const req = request(
      url,
      { lookup: guardedLookup, agent: false, signal: AbortSignal.timeout(timeoutMs) },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) req.destroy(new Error('resposta grande demais'));
          else chunks.push(chunk);
        });
        res.on('error', reject);
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, location: res.headers.location, body: Buffer.concat(chunks) }),
        );
      },
    );
    req.on('error', reject);
    req.end();
  });
}
