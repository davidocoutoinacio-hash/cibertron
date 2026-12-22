import { createShieldEngine, type RequestMeta, type ShieldOptions } from '../core/engine.ts';

export interface FetchShieldOptions extends ShieldOptions {
  /**
   * IP do cliente. Não há padrão seguro: depende de onde o app roda. Exemplos:
   * - Vercel / atrás de 1 proxy: `(req) => forwardedClientIp(req.headers.get('x-forwarded-for'), 1, '')`
   * - Cloudflare: `(req) => req.headers.get('cf-connecting-ip') ?? ''`
   * - Bun.serve: use `server.requestIP(req)?.address` e passe pelo `handle` com o IP já resolvido.
   */
  clientIp: (request: Request) => string;
  /** Diz se a resposta significa "não existe". Padrão: 404 ou 410. */
  isMiss?: (request: Request, response: Response) => boolean;
  /** Impressão digital TLS da sua CDN, ex.: `(req) => req.headers.get('cf-ja4') ?? undefined`. */
  tlsFingerprint?: (request: Request) => string | undefined;
  /** A requisição tem sessão válida de conta real? Síncrona e barata. */
  authenticated?: (request: Request) => boolean;
  /** Identidade da conta (ex.: id do usuário), para detectar enumeração de IDs por conta. */
  identity?: (request: Request) => string | undefined;
  /** Responde 401/403 a anônimos com o 404 real do site (sem pista de que a rota existe). */
  hideForbidden?: boolean;
}

/**
 * Escudo para a Fetch API padrão: Next.js (route handlers e middleware), Hono, Bun,
 * Deno, Cloudflare Workers, Remix, SvelteKit, Astro.
 *
 * Observação: o runtime já normaliza a URL (`/a/../b` vira `/b`) antes de chegar aqui,
 * então parte das assinaturas de travessia de diretório só é vista no adaptador Node.
 */
export function createFetchShield(options: FetchShieldOptions) {
  const engine = createShieldEngine(options);

  const toMeta = (request: Request): RequestMeta => {
    const url = new URL(request.url);
    return {
      ip: options.clientIp(request) || 'desconhecido',
      method: request.method,
      url: url.pathname + url.search,
      header: (name) => request.headers.get(name) ?? undefined,
      secure: url.protocol === 'https:',
      // a Fetch API não preserva a ordem dos cabeçalhos: só o conjunto
      headerNames: [...request.headers.keys()].slice(0, 40),
      tlsFingerprint: options.tlsFingerprint?.(request),
      authenticated: options.authenticated?.(request) ?? false,
      identity: options.identity?.(request),
    };
  };

  async function captureNotFound(request: Request, response: Response) {
    if (response.status !== 404 || request.headers.has('cookie') || request.headers.has('authorization')) return;
    if (!engine.wantsNotFoundPage()) return;
    try {
      const body = await response.clone().text();
      engine.setNotFoundPage(body, response.headers.get('content-type') ?? 'text/html');
    } catch {
      // corpo já consumido ou stream: segue sem capturar
    }
  }

  /** Acrescenta os cabeçalhos dos termos (com `policy`) que a aplicação não definiu. */
  function withPolicyHeaders(response: Response): Response {
    const missing = Object.entries(engine.policyHeaders()).filter(([name]) => !response.headers.has(name));
    if (missing.length === 0) return response;
    try {
      for (const [name, value] of missing) response.headers.set(name, value);
      return response;
    } catch {
      // cabeçalhos imutáveis (ex.: resposta de fetch() ou Response.redirect): copia
      const copy = new Response(response.body, response);
      for (const [name, value] of missing) copy.headers.set(name, value);
      return copy;
    }
  }

  /** Passa a requisição pelo escudo e, se liberada, pela sua aplicação. */
  async function handle(request: Request, next: (request: Request) => Response | Promise<Response>): Promise<Response> {
    const meta = toMeta(request);
    const decision = engine.before(meta);
    if (decision.action !== 'allow') {
      return new Response(decision.body, { status: decision.status, headers: decision.headers });
    }
    const response = withPolicyHeaders(await next(request));
    // a Fetch API só informa o tamanho declarado (Content-Length); respostas em streaming não são medidas
    engine.after(meta, response.status, options.isMiss?.(request, response), {
      out: Number(response.headers.get('content-length')) || 0,
      in: Number(request.headers.get('content-length')) || 0,
    });
    void captureNotFound(request, response); // não segura a resposta
    const anonymous = !request.headers.has('cookie') && !request.headers.has('authorization');
    const page = engine.notFoundPage();
    if (options.hideForbidden && anonymous && page && (response.status === 401 || response.status === 403)) {
      return new Response(page.body, { status: 404, headers: { 'content-type': page.contentType } });
    }
    return response;
  }

  return {
    ...engine,
    handle,
    /** Envolve um handler `(request, ...extras) => Response`. */
    wrap<E extends unknown[]>(handler: (request: Request, ...extra: E) => Response | Promise<Response>) {
      return (request: Request, ...extra: E) => handle(request, (r) => handler(r, ...extra));
    },
    /**
     * Só a decisão, sem executar a aplicação. Para middleware que não vê o status final
     * (ex.: Next.js middleware): devolva a resposta se `action !== 'allow'`. Nesse modo, informe
     * os 404 chamando `after` onde puder, senão a detecção de varredura fica cega.
     */
    decide: (request: Request) => {
      const decision = engine.before(toMeta(request));
      return decision.action === 'allow'
        ? { ...decision, response: undefined }
        : { ...decision, response: new Response(decision.body, { status: decision.status, headers: decision.headers }) };
    },
    after: (request: Request, status: number, miss?: boolean, bytes?: { out?: number; in?: number }) =>
      engine.after(toMeta(request), status, miss, bytes),
    trapHtml: (request: Request, origin?: string) => engine.trapHtml(toMeta(request), origin),
    inspectCredential: (request: Request, value: string) => engine.inspectCredential(toMeta(request), value),
  };
}
