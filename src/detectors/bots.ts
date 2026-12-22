import { createAllowList } from '../core/network.ts';

/**
 * Verificação de robôs: confere se quem diz ser Googlebot (ou Bingbot...) É mesmo.
 *
 * O User-Agent é texto que o cliente escolhe. A prova está no endereço: os buscadores publicam
 * o domínio do DNS reverso dos seus robôs, e só eles controlam o DNS reverso dos próprios IPs.
 * O método (DNS reverso confirmado, FCrDNS) é o que Google e Bing documentam:
 *   1. IP → nome (DNS reverso). O nome precisa terminar no domínio do buscador.
 *   2. nome → IPs (DNS direto). A lista precisa conter o IP original.
 * O passo 2 é o que impede a fraude: qualquer um configura o DNS reverso do próprio IP para
 * `crawl-1.googlebot.com`, mas não consegue fazer `crawl-1.googlebot.com` apontar para ele.
 */

export interface BotProvider {
  name: string;
  /** Reconhece o robô pelo User-Agent (o que ele DIZ ser). */
  userAgent: RegExp;
  /** Domínios do DNS reverso dos robôs verdadeiros. */
  domains?: readonly string[];
  /** Faixas de IP publicadas (CIDR), para quem não usa DNS reverso (ex.: GPTBot, DuckDuckBot). */
  ranges?: readonly string[];
}

/**
 * Buscadores com DNS reverso documentado. Fica de fora `googleusercontent.com` de propósito:
 * é onde rodam as máquinas dos CLIENTES do Google Cloud, qualquer um consegue um nome ali.
 */
export const SEARCH_BOT_PROVIDERS: readonly BotProvider[] = [
  {
    name: 'Google',
    userAgent: /\b(?:Googlebot(?:-Image|-News|-Video)?|Storebot-Google|Google-InspectionTool|GoogleOther(?:-Image|-Video)?|AdsBot-Google(?:-Mobile)?|Mediapartners-Google|APIs-Google|FeedFetcher-Google)\b/i,
    domains: ['googlebot.com', 'google.com'],
  },
  { name: 'Bing', userAgent: /\b(?:bingbot|msnbot|BingPreview|adidxbot)\b/i, domains: ['search.msn.com'] },
  { name: 'Apple', userAgent: /\bApplebot\b/i, domains: ['applebot.apple.com'] },
  { name: 'Yandex', userAgent: /\bYandex(?:Bot|Images|Video|Mobile\w*|Accessibility\w*|Renderer\w*)\b/i, domains: ['yandex.ru', 'yandex.net', 'yandex.com'] },
  { name: 'Baidu', userAgent: /\bBaiduspider\b/i, domains: ['baidu.com', 'baidu.jp'] },
];

export interface BotResolver {
  /** DNS reverso: nomes do IP. */
  reverse(ip: string): Promise<string[]>;
  /** DNS direto: endereços do nome, da mesma família do IP (4 ou 6). */
  resolve(host: string, family: 4 | 6): Promise<string[]>;
}

export interface BotVerdict {
  /** verified: confirmado. spoofed: diz ser e não é. unknown: não deu para saber (DNS fora, tempo esgotado). */
  status: 'verified' | 'spoofed' | 'unknown';
  provider: string;
  /** Nome confirmado no DNS reverso. */
  host?: string;
  reason?: string;
}

/** Erros que provam que o nome não existe (diferente de "o DNS não respondeu"). */
const DEFINITIVE = new Set(['ENOTFOUND', 'ENODATA', 'NXDOMAIN', 'ENONAME']);

/** Forma canônica do IP: IPv4 mapeado em IPv6 vira IPv4; IPv6 vai para a forma curta. */
export function canonicalIp(ip: string): string {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped) return mapped[1]!;
  if (!ip.includes(':')) return ip;
  try {
    return new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  } catch {
    return ip.toLowerCase();
  }
}

/** Resolvedor padrão: `node:dns`, carregado só quando usado (runtimes sem ele só perdem este recurso). */
function defaultResolver(): BotResolver {
  let dns: Promise<typeof import('node:dns/promises')> | undefined;
  const load = () => (dns ??= import('node:dns/promises'));
  return {
    reverse: async (ip) => (await load()).reverse(ip),
    // resolve4/6 usam o c-ares (não bloqueiam o pool de threads como dns.lookup)
    resolve: async (host, family) => {
      const d = await load();
      return family === 6 ? d.resolve6(host) : d.resolve4(host);
    },
  };
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    // sem unref(): a promessa precisa sempre terminar. Com unref(), no Node 22 um script que só
    // espera esta verificação sairia antes do tempo-limite, sem resposta. Custo: o desligamento
    // pode esperar até `timeoutMs` (3 s) por uma verificação em andamento.
    timer = setTimeout(() => reject(Object.assign(new Error('timeout'), { code: 'ETIMEOUT' })), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

const codeOf = (e: unknown) => String((e as { code?: unknown })?.code ?? '');

/** Robô que o User-Agent diz ser, se for um dos verificáveis. */
export function claimedBot(userAgent: string | undefined, providers: readonly BotProvider[] = SEARCH_BOT_PROVIDERS): BotProvider | undefined {
  if (!userAgent) return undefined;
  return providers.find((p) => p.userAgent.test(userAgent));
}

/** Verifica um IP contra um provedor. Nunca lança: erro de DNS vira `unknown`. */
export async function verifyBot(
  ip: string,
  provider: BotProvider,
  options: { resolver?: BotResolver; timeoutMs?: number } = {},
): Promise<BotVerdict> {
  const { resolver = defaultResolver(), timeoutMs = 3000 } = options;
  const address = canonicalIp(ip);
  const base = { provider: provider.name };
  if (provider.ranges?.length && createAllowList(provider.ranges)(address)) {
    return { ...base, status: 'verified', reason: 'faixa publicada' };
  }
  if (!provider.domains?.length) {
    return provider.ranges?.length
      ? { ...base, status: 'spoofed', reason: 'fora das faixas publicadas' }
      : { ...base, status: 'unknown', reason: 'provedor sem domínio nem faixas' };
  }
  const family = address.includes(':') ? 6 : 4;
  let names: string[];
  try {
    names = await withTimeout(resolver.reverse(address), timeoutMs);
  } catch (e) {
    return DEFINITIVE.has(codeOf(e))
      ? { ...base, status: 'spoofed', reason: 'IP sem DNS reverso' }
      : { ...base, status: 'unknown', reason: `DNS reverso falhou (${codeOf(e) || 'erro'})` };
  }
  const domains = provider.domains.map((d) => d.toLowerCase());
  const matching = names
    .map((n) => n.toLowerCase().replace(/\.$/, ''))
    .filter((n) => domains.some((d) => n === d || n.endsWith(`.${d}`)));
  if (matching.length === 0) return { ...base, status: 'spoofed', reason: 'DNS reverso fora do domínio do buscador' };

  let transient = false;
  for (const host of matching.slice(0, 3)) {
    try {
      const addresses = await withTimeout(resolver.resolve(host, family), timeoutMs);
      if (addresses.some((a) => canonicalIp(a) === address)) return { ...base, status: 'verified', host };
    } catch (e) {
      if (!DEFINITIVE.has(codeOf(e))) transient = true;
    }
  }
  return transient
    ? { ...base, status: 'unknown', reason: 'DNS direto falhou' }
    : { ...base, status: 'spoofed', reason: 'DNS direto não confirma o IP' };
}

export interface BotVerifierOptions {
  providers?: readonly BotProvider[];
  resolver?: BotResolver;
  /** Validade de um resultado confirmado ou de fraude. Padrão 24 h. */
  ttlMs?: number;
  /** Validade de um resultado inconclusivo, antes de tentar de novo. Padrão 5 min. */
  unknownTtlMs?: number;
  /** Verificações simultâneas. Acima disso o cliente segue sem verificação (tratado normalmente). Padrão 32. */
  maxPending?: number;
  /** Resultados guardados. Padrão 10.000. */
  maxCached?: number;
  timeoutMs?: number;
  now?: () => number;
  /** Chamado uma vez por resultado novo (não a cada requisição). */
  onVerdict?: (ip: string, verdict: BotVerdict) => void;
}

/**
 * Verificação com cache para usar no caminho da requisição, que é síncrono: a primeira
 * requisição dispara a verificação em segundo plano e segue como um cliente qualquer (sem
 * privilégio e sem punição); as seguintes usam o resultado.
 */
export function createBotVerifier(options: BotVerifierOptions = {}) {
  const {
    providers = SEARCH_BOT_PROVIDERS, resolver = defaultResolver(), ttlMs = 24 * 60 * 60_000, unknownTtlMs = 5 * 60_000,
    maxPending = 32, maxCached = 10_000, timeoutMs = 3000, now = Date.now, onVerdict,
  } = options;
  const cache = new Map<string, { verdict: BotVerdict; until: number }>();
  const pending = new Map<string, Promise<void>>();

  function start(key: string, ip: string, provider: BotProvider) {
    const job = verifyBot(ip, provider, { resolver, timeoutMs }).then((verdict) => {
      cache.delete(key);
      cache.set(key, { verdict, until: now() + (verdict.status === 'unknown' ? unknownTtlMs : ttlMs) });
      if (cache.size > maxCached) cache.delete(cache.keys().next().value!);
      try {
        onVerdict?.(ip, verdict);
      } catch {
        // falha no chamador não pode travar a verificação
      }
    }).finally(() => pending.delete(key));
    pending.set(key, job);
  }

  /**
   * Resultado já conhecido para este IP e User-Agent. `undefined`: não diz ser um robô
   * verificável. `{ verdict: undefined }`: diz ser, ainda sem resultado (verificação disparada).
   */
  function check(ip: string, userAgent: string | undefined): { provider: string; verdict?: BotVerdict } | undefined {
    const provider = claimedBot(userAgent, providers);
    if (!provider) return undefined;
    const address = canonicalIp(ip);
    const key = `${provider.name}|${address}`;
    const hit = cache.get(key);
    if (hit && hit.until > now()) return { provider: provider.name, verdict: hit.verdict };
    if (!pending.has(key) && pending.size < maxPending) start(key, address, provider);
    return { provider: provider.name };
  }

  /** Espera as verificações em andamento (testes, desligamento). */
  async function settled(): Promise<void> {
    while (pending.size) await Promise.all([...pending.values()]);
  }

  return { check, settled };
}

export type BotVerifier = ReturnType<typeof createBotVerifier>;
