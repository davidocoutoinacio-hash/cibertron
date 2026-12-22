import { createHash } from 'node:crypto';
import type { Fingerprint } from '../detectors/fingerprint.ts';
import { subnetKey } from './network.ts';
import type { RequestMeta } from './types.ts';

/** Texto vindo do cliente, seguro para log: só ASCII imprimível, tamanho limitado. */
export const clean = (v: string | undefined, max = 200) => (v ?? '').replace(/[^\x20-\x7e]/g, '?').slice(0, max);

/** Evidências da requisição que acompanham cada alerta. */
export const evidence = (meta: RequestMeta, now: number) => ({
  ip: meta.ip,
  port: meta.port ?? 0,
  method: clean(meta.method, 16),
  path: clean(meta.url),
  userAgent: clean(meta.header('user-agent')),
  forwardedFor: clean(meta.header('x-forwarded-for')),
  tls: clean(meta.tlsFingerprint, 80),
  time: new Date(now).toISOString(),
});

/**
 * A requisição foi disparada por OUTRO site (imagem, formulário ou link numa página de terceiro)?
 * Sem isso, um <img src="/.env"> na página do atacante incriminaria visitantes inocentes.
 * O cabeçalho pode ser forjado; por isso a quarentena de quem "vem de outro site" vale só para
 * as requisições também marcadas assim: o atacante que forja continua preso, e o inocente
 * navega normalmente, porque a navegação dele no seu site não vem marcada.
 */
export function forcedByOtherSite(meta: RequestMeta): boolean {
  const site = meta.header('sec-fetch-site');
  if (site === 'cross-site' || site === 'same-site') return true;
  const referer = meta.header('referer');
  const host = meta.header('host');
  if (!referer || !host) return false;
  try {
    return new URL(referer).host.toLowerCase() !== host.toLowerCase();
  } catch {
    return false;
  }
}

/** Lugares que outro site NÃO consegue forçar o navegador da vítima a preencher. */
export function headerFields(meta: RequestMeta): string {
  const fields = [
    meta.header('authorization'), meta.header('proxy-authorization'), meta.header('cookie'),
    meta.header('x-api-key'), meta.header('x-auth-token'), meta.header('x-access-token'),
    meta.header('x-service-token'),
  ];
  let text = fields.filter(Boolean).join('\n');
  const basic = /^\s*basic\s+([A-Za-z0-9+/=]+)/i.exec(meta.header('authorization') ?? '');
  if (basic) text += `\n${Buffer.from(basic[1]!, 'base64').toString('utf8')}`;
  return text;
}

export function urlField(meta: RequestMeta): string {
  try {
    return `${meta.url}\n${decodeURIComponent(meta.url)}`;
  } catch {
    return meta.url;
  }
}

/** Grupos do cliente: rede vizinha e, para quem não é navegador, a pilha HTTP/TLS. */
export function groupsOf(meta: RequestMeta, fp: Fingerprint): string[] {
  const groups = [`net:${subnetKey(meta.ip)}`];
  // Clientes que não são navegador (ou com TLS conhecido) e trocam de IP mantêm a mesma pilha HTTP.
  if (meta.tlsFingerprint || fp.kind !== 'browser') {
    const stack = [meta.tlsFingerprint ?? '', meta.header('user-agent') ?? '', (meta.headerNames ?? []).join(',')].join('|');
    groups.push(`fp:${createHash('sha256').update(stack).digest('hex').slice(0, 16)}`);
  }
  return groups;
}
