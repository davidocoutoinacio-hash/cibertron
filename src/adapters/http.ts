import type { IncomingMessage, ServerResponse } from 'node:http';
import { Readable } from 'node:stream';
import type { ReadableStream as NodeReadableStream } from 'node:stream/web';
import type { TLSSocket } from 'node:tls';
import { isPublicAddress } from '../core/network.ts';
import { emit } from '../core/events.ts';
import {
  createShieldEngine, forwardedClientIp, type ClientInfo, type Decision, type RequestMeta, type ShieldOptions,
} from '../core/engine.ts';

export interface HttpShieldOptions extends ShieldOptions {
  /**
   * IP do cliente. Atrás de proxy, CDN ou load balancer use `clientIpBehindProxy(n)`,
   * senão todos os usuários viram um só cliente (e um atacante coloca todos em quarentena).
   */
  clientIp?: (req: IncomingMessage) => string;
  /** A requisição original era HTTPS. Atrás de proxy que termina TLS, informe aqui. */
  secure?: (req: IncomingMessage) => boolean;
  /** Diz se a resposta significa "não existe". Padrão: 404 ou 410. Em SPA que responde 200 para tudo, informe aqui. */
  isMiss?: (req: IncomingMessage, res: ServerResponse) => boolean;
  /**
   * Impressão digital TLS fornecida pela sua CDN/proxy, ex.: `(req) => req.headers['cf-ja4']`.
   * Liga atacantes que trocam de IP mas mantêm a mesma ferramenta. Só use cabeçalho que o SEU proxy define.
   */
  tlsFingerprint?: (req: IncomingMessage) => string | undefined;
  /**
   * A requisição tem sessão válida de conta real? Ex.: `(req) => verificarCookieAssinado(req)`.
   * Precisa ser síncrona e barata. Sem isso, um usuário logado pego por engano pela heurística
   * veria o mundo falso.
   */
  authenticated?: (req: IncomingMessage) => boolean;
  /** Identidade da conta (ex.: id do usuário), para detectar enumeração de IDs por conta. */
  identity?: (req: IncomingMessage) => string | undefined;
  /**
   * Responde 401/403 a anônimos com o 404 real do site: quem enumera não descobre quais rotas
   * protegidas existem. Clientes que mandam cookie ou Authorization recebem o status original.
   */
  hideForbidden?: boolean;
}

const headerOf = (req: IncomingMessage, name: string): string | undefined => {
  const v = req.headers[name.toLowerCase()];
  return Array.isArray(v) ? v.join(', ') : v;
};

/** Lê o IP real atrás de `hops` proxies SEUS (ex.: CDN + load balancer = 2). */
export function clientIpBehindProxy(hops: number) {
  forwardedClientIp(undefined, hops, ''); // valida hops já na configuração
  return (req: IncomingMessage): string =>
    forwardedClientIp(headerOf(req, 'x-forwarded-for'), hops, req.socket.remoteAddress ?? 'desconhecido');
}

const decisions = new WeakMap<IncomingMessage, Decision>();

/** Classificação do cliente desta requisição (tipo, IA confirmada, pontuação), para a sua aplicação usar. */
export function shieldInfo(req: IncomingMessage): ClientInfo | undefined {
  return decisions.get(req)?.client;
}

/** Escudo para Node `http`, Express, Connect, Fastify (via middie) e similares. */
export function createHttpShield(options: HttpShieldOptions = {}) {
  const engine = createShieldEngine(options);
  const { clientIp, isMiss, onEvent, tlsFingerprint } = options;
  const secure = options.secure ?? ((req: IncomingMessage) => Boolean((req.socket as TLSSocket).encrypted));
  let warned = false;

  const toMeta = (req: IncomingMessage): RequestMeta => ({
    ip: clientIp?.(req) ?? req.socket.remoteAddress ?? 'desconhecido',
    method: req.method ?? 'GET',
    url: req.url ?? '/',
    header: (name) => headerOf(req, name),
    secure: secure(req),
    port: req.socket.remotePort,
    headerNames: req.rawHeaders.filter((_, i) => i % 2 === 0).map((n) => n.toLowerCase()).slice(0, 40),
    tlsFingerprint: tlsFingerprint?.(req),
    authenticated: options.authenticated?.(req) ?? false,
    identity: options.identity?.(req),
  });

  /** Conta os bytes do corpo efetivamente enviados (mais confiável que o Content-Length declarado). */
  function countBytes(res: ServerResponse): () => number {
    let total = 0;
    const add = (chunk: unknown, encoding?: unknown) => {
      if (chunk == null || typeof chunk === 'function') return;
      total += typeof chunk === 'string'
        ? Buffer.byteLength(chunk, typeof encoding === 'string' ? (encoding as BufferEncoding) : 'utf8')
        : (chunk as Uint8Array).byteLength ?? 0;
    };
    const write = res.write;
    const end = res.end;
    res.write = function (this: ServerResponse, chunk: unknown, ...rest: unknown[]) {
      add(chunk, rest[0]);
      return (write as (...a: unknown[]) => boolean).call(this, chunk, ...rest);
    } as typeof res.write;
    res.end = function (this: ServerResponse, chunk?: unknown, ...rest: unknown[]) {
      add(chunk, rest[0]);
      return (end as (...a: unknown[]) => ServerResponse).call(this, chunk, ...rest);
    } as typeof res.end;
    return () => total;
  }

  /** Troca 401/403 por 404 real para anônimos (sem pista de que a rota existe). */
  function hideForbidden(req: IncomingMessage, res: ServerResponse) {
    if (!options.hideForbidden || req.headers.cookie || req.headers.authorization) return;
    let swapped: { body: string; contentType: string } | undefined;
    const writeHead = res.writeHead;
    const write = res.write;
    const end = res.end;
    res.writeHead = function (this: ServerResponse, statusCode: number, ...rest: unknown[]) {
      const page = (statusCode === 401 || statusCode === 403) ? engine.notFoundPage() : undefined;
      if (!page) return (writeHead as (...a: unknown[]) => ServerResponse).call(this, statusCode, ...rest);
      swapped = page;
      for (const name of ['content-length', 'content-type', 'content-encoding', 'www-authenticate', 'etag', 'last-modified']) {
        this.removeHeader(name);
      }
      return writeHead.call(this, 404, {
        'content-type': page.contentType,
        'content-length': String(Buffer.byteLength(page.body)),
      });
    } as typeof res.writeHead;
    res.write = function (this: ServerResponse, ...args: unknown[]) {
      if (swapped) return true; // descarta o corpo original
      return (write as (...a: unknown[]) => boolean).apply(this, args);
    } as typeof res.write;
    res.end = function (this: ServerResponse, ...args: unknown[]) {
      if (!this.headersSent && (this.statusCode === 401 || this.statusCode === 403) && engine.notFoundPage()) {
        this.writeHead(this.statusCode);
      }
      if (swapped) return (end as (...a: unknown[]) => ServerResponse).call(this, swapped.body);
      return (end as (...a: unknown[]) => ServerResponse).apply(this, args);
    } as typeof res.end;
  }

  /** Guarda a página 404 real do site, para o mundo falso responder igual a um IP limpo. */
  function captureNotFound(req: IncomingMessage, res: ServerResponse) {
    if (req.headers.cookie || req.headers.authorization || !engine.wantsNotFoundPage()) return;
    const chunks: Buffer[] = [];
    let size = 0;
    const collect = (chunk: unknown, encoding?: unknown) => {
      if (res.statusCode !== 404 || chunk == null || typeof chunk === 'function' || size > 65_536) return;
      const buffer = Buffer.isBuffer(chunk)
        ? chunk
        : Buffer.from(String(chunk), typeof encoding === 'string' ? (encoding as BufferEncoding) : 'utf8');
      size += buffer.length;
      chunks.push(buffer);
    };
    const write = res.write;
    const end = res.end;
    res.write = function (this: ServerResponse, chunk: unknown, ...rest: unknown[]) {
      collect(chunk, rest[0]);
      return (write as (...a: unknown[]) => boolean).call(this, chunk, ...rest);
    } as typeof res.write;
    res.end = function (this: ServerResponse, chunk?: unknown, ...rest: unknown[]) {
      collect(chunk, rest[0]);
      return (end as (...a: unknown[]) => ServerResponse).call(this, chunk, ...rest);
    } as typeof res.end;
    res.once('finish', () => {
      if (res.statusCode === 404 && chunks.length > 0 && size <= 65_536) {
        engine.setNotFoundPage(Buffer.concat(chunks).toString('utf8'), String(res.getHeader('content-type') ?? 'text/html'));
      }
    });
  }

  function send(res: ServerResponse, d: Exclude<Decision, { action: 'allow' }>) {
    res.writeHead(d.status, d.headers);
    if (typeof d.body === 'string') {
      res.end(d.body);
      return;
    }
    const stream = Readable.fromWeb(d.body as unknown as NodeReadableStream<Uint8Array>);
    stream.pipe(res);
    // cliente desistiu: libera a vaga do tarpit
    res.once('close', () => stream.destroy());
  }

  /** Devolve `true` se a requisição pode seguir para a aplicação. */
  function check(req: IncomingMessage, res: ServerResponse): boolean {
    if (!clientIp && !warned && !isPublicAddress(req.socket.remoteAddress ?? '')) {
      warned = true;
      emit(onEvent, 'http.config-warning', {
        reason: 'cliente com IP privado: se houver proxy, configure clientIp: clientIpBehindProxy(n)',
      });
    }
    const meta = toMeta(req);
    const decision = engine.before(meta);
    decisions.set(req, decision);
    if (decision.action !== 'allow') {
      send(res, decision);
      return false;
    }
    // termos (com `policy`): a aplicação ainda pode sobrescrever qualquer um deles
    for (const [name, value] of Object.entries(engine.policyHeaders())) {
      if (!res.hasHeader(name)) res.setHeader(name, value);
    }
    captureNotFound(req, res);
    hideForbidden(req, res);
    const sent = countBytes(res);
    const received = Number(req.headers['content-length']) || 0;
    res.once('finish', () => engine.after(meta, res.statusCode, isMiss?.(req, res), { out: sent(), in: received }));
    return true;
  }

  return {
    ...engine,
    check,
    /** Assinatura Express/Connect. */
    middleware(req: IncomingMessage, res: ServerResponse, next: () => void) {
      if (check(req, res)) next();
    },
    /** HTML invisível com armadilhas para inserir nas suas páginas. */
    trapHtml: (req: IncomingMessage, origin?: string) => engine.trapHtml(toMeta(req), origin),
    /** Confere senha/token recebido no corpo; true se for isca (o atacante entra em quarentena). */
    inspectCredential: (req: IncomingMessage, value: string) => engine.inspectCredential(toMeta(req), value),
  };
}
