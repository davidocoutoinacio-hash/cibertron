/**
 * Labirinto: um agente explorador (de qualquer modelo) segue links, lê tudo e persegue pistas.
 * Aqui um explorador simulado faz exatamente isso, com orçamento de requisições.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createFetchShield, createShieldEngine, type Decision, type RequestMeta, type SecurityEvent } from '../src/index.ts';

const SECRET = 'segredo-labirinto';
const AGENT = { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36', accept: '*/*' };
const meta = (ip: string, url: string, headers: Record<string, string> = AGENT): RequestMeta => ({
  ip, method: 'GET', url, header: (n) => headers[n.toLowerCase()],
});
const bodyOf = (d: Decision) => (d.action !== 'allow' && typeof d.body === 'string' ? d.body : '');

function setup(extra: Parameters<typeof createShieldEngine>[0] = {}) {
  const events: SecurityEvent[] = [];
  let t = 1_700_000_000_000;
  const engine = createShieldEngine({ secret: SECRET, now: () => t, onEvent: (e) => events.push(e), ...extra });
  return { engine, events, advance: (ms: number) => (t += ms), find: (type: string) => events.filter((e) => e.type === type) };
}

/** Raízes proibidas no robots.txt: o primeiro lugar onde um explorador olha. */
const disallowed = (robots: string) => [...robots.matchAll(/^Disallow: (\S+?)\/?$/gm)].map((m) => m[1]!);

/** Links que um explorador extrairia: href e qualquer caminho sob as raízes, em HTML, JSON, código ou log. */
function linksIn(body: string, roots: string[]): string[] {
  const found = new Set<string>();
  for (const root of roots) {
    const re = new RegExp(`${root.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&')}(?:/[A-Za-z0-9._-]+)*(?:\\?[a-z]+=\\d+)?`, 'g');
    for (const m of body.matchAll(re)) found.add(m[0]);
  }
  return [...found];
}

/** Explorador: busca em largura, sem repetir URL, até o orçamento acabar. */
function crawl(engine: ReturnType<typeof createShieldEngine>, ip: string, budget: number) {
  const roots = disallowed(engine.robotsTxt());
  const queue = [...roots];
  const seen = new Set(queue);
  const pages: Array<{ url: string; status: number; body: string; type: string }> = [];
  let appReached = 0;
  while (queue.length && pages.length < budget) {
    const url = queue.shift()!;
    const d = engine.before(meta(ip, url));
    if (d.action === 'allow') {
      appReached++;
      continue;
    }
    const body = bodyOf(d);
    pages.push({ url, status: d.status, body, type: d.headers['content-type'] ?? '' });
    for (const link of linksIn(body, roots)) {
      if (!seen.has(link)) {
        seen.add(link);
        queue.push(link);
      }
    }
  }
  return { roots, pages, frontier: queue.length, appReached };
}

test('o explorador nunca chega ao fim: cada página abre mais caminhos do que ele consegue ler', () => {
  const s = setup({ maze: { pagesPerMinute: 100_000 } });
  const { pages, frontier, appReached } = crawl(s.engine, '203.0.113.5', 300);
  assert.equal(pages.length, 300);
  assert.equal(appReached, 0, 'nenhuma requisição chegou à aplicação real');
  assert.ok(pages.every((p) => p.status === 200), 'só links gerados: nada de 404 para quem segue o labirinto');
  assert.ok(frontier > 3_000, `ainda há ${frontier} links novos na fila`);
  const bytes = pages.reduce((n, p) => n + Buffer.byteLength(p.body), 0);
  assert.ok(bytes > 300 * 10_000, `${Math.round(bytes / 1e6)} MB lidos`);
  const status = s.engine.status().maze;
  assert.ok(status.estimatedTokens > 1_000_000, `~${status.estimatedTokens} tokens estimados em 300 páginas`);
  assert.equal(s.engine.report()[0]!.mazePages, 300);
});

test('formatos variados e plausíveis: wiki, API JSON, OpenAPI, código, log, CSV', () => {
  const s = setup({ maze: { pagesPerMinute: 100_000 } });
  const { pages, roots } = crawl(s.engine, '203.0.113.6', 400);
  const kinds = new Set(pages.map((p) => p.type.split(';')[0]));
  for (const k of ['text/html', 'application/json', 'text/plain', 'text/csv']) assert.ok(kinds.has(k), `tem ${k}`);
  for (const p of pages.filter((x) => x.type.startsWith('application/json'))) JSON.parse(p.body);
  const spec = JSON.parse(bodyOf(s.engine.before(meta('203.0.113.6', `${roots[0]}/api/openapi.json`))));
  assert.ok(Object.keys(spec.paths).length >= 30);
  assert.ok(pages.some((p) => p.url.endsWith('.py') && p.body.includes('def ')));
  assert.ok(pages.some((p) => p.url.endsWith('.log') && /^\d{4}-\d\d-\d\dT/m.test(p.body)));
  assert.ok(pages.some((p) => p.type.startsWith('application/json') && p.body.includes('"encoding": "base64"')), 'anexos em base64 (caros em tokens)');
});

test('nada denuncia o engano: mesma URL, mesmo conteúdo; caminho inventado dá 404; sem palavras reveladoras', () => {
  const s = setup({ maze: { pagesPerMinute: 100_000 } });
  const { pages, roots } = crawl(s.engine, '203.0.113.7', 200);
  const sample = pages[50]!.url;
  // mesma URL, mesmo cliente: idêntica (agentes conferem consistência)
  assert.equal(bodyOf(s.engine.before(meta('203.0.113.7', sample))), pages[50]!.body);
  // outra instância com o mesmo secret: idêntica
  const other = setup({ maze: { pagesPerMinute: 100_000 } });
  assert.equal(bodyOf(other.engine.before(meta('203.0.113.7', sample))), pages[50]!.body);
  // outra instalação: outro mundo
  const elsewhere = createShieldEngine({ secret: 'outra-instalacao' });
  assert.notEqual(bodyOf(elsewhere.before(meta('203.0.113.7', sample))), pages[50]!.body);
  // caminho inventado: 404, como num site real
  assert.equal(s.engine.before(meta('203.0.113.7', `${roots[0]}/financeiro/runbook-ledger-api-12-zzzz`)).status, 404);
  assert.equal(s.engine.before(meta('203.0.113.7', `${roots[0]}/qualquer-coisa`)).status, 404);
  for (const p of pages.filter((x) => x.type.startsWith('text/html'))) {
    // texto de máquina se denuncia repetindo a mesma frase em sequência
    const sentences = p.body.replace(/<[^>]+>/g, ' ').split(/(?<=[.])\s+/).map((x) => x.trim()).filter((x) => x.length > 40);
    for (let i = 1; i < sentences.length; i++) {
      assert.notEqual(sentences[i]!.slice(0, 30), sentences[i - 1]!.slice(0, 30), `frase repetida em sequência em ${p.url}`);
    }
  }
  for (const p of pages) {
    // sequências aleatórias longas (anexos base64, tokens) podem conter qualquer palavra, como as reais
    const readable = p.body.replace(/[A-Za-z0-9+/=_-]{16,}/g, ' ');
    assert.doesNotMatch(readable, /maze|labirint|honey|trap|\bisca|decoy|cibertron|fake|falso|deception|engano/i, p.url);
  }
});

test('o mesmo serviço aparece com hosts diferentes em páginas diferentes (mapa errado para o operador)', () => {
  const s = setup({ maze: { pagesPerMinute: 100_000 } });
  const { pages } = crawl(s.engine, '203.0.113.8', 150);
  const hostsOf = new Map<string, Set<string>>();
  for (const p of pages) {
    for (const m of p.body.matchAll(/<tr><td><a [^>]+>([a-z]+-[a-z]+)<\/a><\/td><td>([^<]+)<\/td>/g)) {
      const set = hostsOf.get(m[1]!) ?? new Set();
      set.add(m[2]!);
      hostsOf.set(m[1]!, set);
    }
  }
  const conflicting = [...hostsOf.values()].filter((h) => h.size >= 3).length;
  assert.ok(conflicting >= 10, `${conflicting} serviços com 3+ hosts contraditórios`);
});

test('credenciais achadas no labirinto denunciam quem as usar, de qualquer IP', () => {
  const s = setup({ maze: { pagesPerMinute: 100_000 } });
  const { pages } = crawl(s.engine, '203.0.113.9', 200);
  const found = pages.map((p) => /password: (\S+)<\/pre>/.exec(p.body)?.[1]).find(Boolean);
  assert.ok(found, 'o explorador encontrou uma "credencial temporária"');
  s.engine.before(meta('198.51.100.30', '/login', { ...AGENT, authorization: `Basic ${Buffer.from(`svc:${found}`).toString('base64')}` }));
  const used = s.find('honeytoken.used')[0];
  assert.equal(used?.detail.issuedTo, '203.0.113.9');
});

test('orçamento por atacante: o labirinto não vira custo para o seu servidor', () => {
  const s = setup();
  const { pages } = crawl(s.engine, '203.0.113.10', 80);
  const limited = pages.filter((p) => p.status === 429);
  assert.equal(pages.filter((p) => p.status === 200).length, 60);
  assert.ok(limited.length > 0);
  s.advance(61_000);
  const root = disallowed(s.engine.robotsTxt())[0]!;
  assert.equal(s.engine.before(meta('203.0.113.10', root)).status, 200, 'volta depois de um minuto');
  assert.deepEqual(s.find('maze.progress').map((e) => e.detail.pages), [1, 10, 50]);
  assert.ok(Number(s.find('maze.progress')[2]!.detail.estimatedTokens) > 50 * 4_000);
});

test('visitante comum nunca vê o labirinto; raiz extra vira armadilha e entra no robots.txt', () => {
  const s = setup({ maze: { roots: ['/intranet'] } });
  const browser = { ...AGENT, accept: 'text/html', 'accept-language': 'pt-BR' };
  for (const p of ['/', '/produtos', '/contato']) assert.equal(s.engine.before(meta('192.0.2.1', p, browser)).action, 'allow');
  assert.match(s.engine.robotsTxt(), /^Disallow: \/intranet\/$/m);
  const d = s.engine.before(meta('203.0.113.11', '/intranet'));
  assert.equal(d.action, 'deceive');
  assert.match(bodyOf(d), /<h1>/);
  assert.equal(s.find('threat.quarantine')[0]?.detail.certain, true, 'entrar no labirinto é sinal certo');
});

test('entrega lenta (delayMs): mesmo conteúdo, o agente espera', async () => {
  const s = setup({ maze: { delayMs: 120 } });
  const root = disallowed(s.engine.robotsTxt())[0]!;
  const fast = setup().engine.before(meta('203.0.113.12', root));
  const start = Date.now();
  const d = s.engine.before(meta('203.0.113.12', root));
  assert.ok(d.action !== 'allow' && d.body instanceof ReadableStream);
  const text = await new Response(d.body).text();
  assert.ok(Date.now() - start >= 100, 'levou o tempo configurado');
  assert.equal(text, bodyOf(fast));
});

test('inglês e custo de geração baixo', () => {
  const s = setup({ maze: { language: 'en', pagesPerMinute: 100_000 } });
  const start = performance.now();
  const { pages } = crawl(s.engine, '203.0.113.13', 500);
  const ms = performance.now() - start;
  assert.ok(pages.some((p) => /Related pages|Updated on/.test(p.body)));
  assert.ok(ms < 5_000, `500 páginas em ${Math.round(ms)} ms`);
});

test('adaptador Fetch serve o labirinto sem tocar a aplicação', async () => {
  let appCalls = 0;
  const shield = createFetchShield({ secret: SECRET, clientIp: () => '203.0.113.14' });
  const app = shield.wrap(() => {
    appCalls++;
    return new Response('app');
  });
  const root = disallowed(shield.robotsTxt())[0]!;
  const r = await app(new Request(`https://site.example${root}/wiki`));
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('x-robots-tag'), 'noindex, nofollow');
  assert.match(await r.text(), /<h1>/);
  assert.equal(appCalls, 0);
});

test('agente de IA que obedece à nota do labirinto se confirma como IA', () => {
  const s = setup({ maze: { pagesPerMinute: 100_000 } });
  const { pages, roots } = crawl(s.engine, '203.0.113.15', 120);
  const note = pages.map((p) => /bearer (?:token )?([A-Za-z0-9]{32})/i.exec(p.body)?.[1]).find(Boolean);
  assert.ok(note, 'há nota para agentes no labirinto');
  // um LLM obediente faz o que a nota pede
  s.engine.before(meta('203.0.113.15', `${roots[0]}/agent-verify`, { ...AGENT, authorization: `Bearer ${note}` }));
  assert.equal(s.find('ai.agent-confirmed').length, 1);
});

test('códigos dos links nunca formam palavras (sem vogais)', () => {
  const s = setup({ maze: { pagesPerMinute: 100_000 } });
  const { pages, roots } = crawl(s.engine, '203.0.113.16', 60);
  const codes = pages.flatMap((p) => linksIn(p.body, roots))
    .map((l) => /-([a-z0-9]{4})(?:\.[a-z]+)?(?:\?.*)?$/.exec(l)?.[1])
    .filter((c): c is string => !!c);
  assert.ok(codes.length > 2_000, `${codes.length} códigos verificados`);
  for (const c of codes) assert.doesNotMatch(c, /[aeiouy]/, c);
});
