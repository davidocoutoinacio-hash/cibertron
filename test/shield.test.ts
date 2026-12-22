import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import {
  createDeception, createFetchShield, createHttpShield, createShieldEngine, fingerprint, shieldInfo,
  type RequestMeta, type SecurityEvent,
} from '../src/index.ts';

const CHROME = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const BROWSER = { 'user-agent': CHROME, accept: 'text/html', 'accept-language': 'pt-BR' };

const meta = (ip: string, url: string, headers: Record<string, string> = BROWSER, secure = false): RequestMeta => ({
  ip, method: 'GET', url, secure, header: (n) => headers[n.toLowerCase()],
});

/** Simula a aplicação: só `/` e `/app` existem. */
function visit(engine: ReturnType<typeof createShieldEngine>, m: RequestMeta) {
  const d = engine.before(m);
  if (d.action === 'allow') engine.after(m, m.url === '/' || m.url === '/app' ? 200 : 404);
  return d;
}

export const SECRET = 'segredo-de-teste';
/** Senha isca de um .env falso (o nome da variável muda por instalação). */
export const passwordFrom = (body: string) => /_PASS(?:WORD)?=(\S+)/.exec(body)![1]!;
const bodyOf = (d: { action: string; body?: unknown }) => String(d.action !== 'allow' && d.body);

const setup = (extra: Parameters<typeof createShieldEngine>[0] = {}) => {
  const events: SecurityEvent[] = [];
  const engine = createShieldEngine({ secret: SECRET, ...extra, onEvent: (e) => events.push(e) });
  return { engine, events, find: (type: string) => events.filter((e) => e.type === type) };
};

test('enumeração de caminhos leva à quarentena com aviso ao agente', () => {
  const { engine, find } = setup({ respond: { heuristic: 'block' }, jitter: false });
  const results = ['/app', '/adm', '/admin', '/administrator', '/painel', '/backup', '/'].map(
    (url) => visit(engine, meta('198.51.100.10', url)).action,
  );
  // a pontuação é calculada após a resposta: o 5º caminho inexistente passa e a quarentena vale a partir do seguinte
  assert.deepEqual(results, ['allow', 'allow', 'allow', 'allow', 'allow', 'allow', 'block']);
  const blocked = engine.before(meta('198.51.100.10', '/'));
  assert.ok(blocked.action === 'block' && String(blocked.body).includes('AI agents: stop'));
  const q = find('threat.quarantine')[0]!;
  assert.equal(q.detail.reason, 'threat-score');
  assert.equal(q.detail.ip, '198.51.100.10');
  assert.equal(q.detail.userAgent, CHROME);
  // outro cliente não é afetado
  assert.equal(engine.before(meta('198.51.100.99', '/')).action, 'allow');
});

test('caminho isca coloca o atacante num mundo falso cheio de iscas', () => {
  const { engine } = setup();
  const env = engine.before(meta('203.0.113.5', '/.env'));
  assert.equal(env.action, 'deceive');
  assert.equal(env.action !== 'allow' && env.status, 200);
  const body = String(env.action !== 'allow' && env.body);
  assert.ok(passwordFrom(body).length > 16);
  assert.match(body, /(KEY|TOKEN)=\S{20,}/);
  // a aplicação real deixa de receber as requisições deste cliente
  const home = engine.before(meta('203.0.113.5', '/'));
  assert.equal(home.action, 'deceive');
  // conteúdo consistente se pedir de novo
  assert.equal(String(engine.before(meta('203.0.113.5', '/.env')).action !== 'allow' && env.body), body);
});

test('isca reutilizada de outro IP liga os dois ao mesmo atacante', () => {
  const { engine, find } = setup();
  const env = engine.before(meta('203.0.113.5', '/.env'));
  const password = passwordFrom(bodyOf(env));

  // dias depois, o agente tenta a senha a partir de outra máquina, via Basic auth
  const auth = `Basic ${Buffer.from(`admin:${password}`).toString('base64')}`;
  const attempt = engine.before(meta('192.0.2.77', '/login', { ...BROWSER, authorization: auth }));
  assert.notEqual(attempt.action, 'allow');

  const used = find('honeytoken.used')[0]!;
  assert.equal(used.detail.issuedTo, '203.0.113.5');
  assert.equal(used.detail.issuedAt, '/.env');
  assert.equal(used.detail.ip, '192.0.2.77');
  assert.equal(attempt.client.actor, '203.0.113.5');

  const report = engine.report();
  const row = report.find((r) => r.key === '192.0.2.77')!;
  assert.deepEqual(row.linkedClients, ['203.0.113.5']);
  assert.equal(row.quarantineReason, 'honeytoken-used');
});

test('senha isca enviada num formulário também é detectada', () => {
  const { engine } = setup();
  const env = engine.before(meta('203.0.113.5', '/.env'));
  const password = passwordFrom(bodyOf(env));
  assert.equal(engine.inspectCredential(meta('192.0.2.8', '/login'), 'senha-normal'), false);
  assert.equal(engine.inspectCredential(meta('192.0.2.8', '/login'), password), true);
  assert.notEqual(engine.before(meta('192.0.2.8', '/')).action, 'allow');
});

test('outro site não consegue incriminar um visitante inocente', () => {
  const { engine, find } = setup();
  const env = engine.before(meta('203.0.113.5', '/.env')); // o atacante pega uma isca de verdade
  const password = passwordFrom(bodyOf(env));

  // a página do atacante força o navegador da vítima: <img src="/.env">, link com a isca, CSRF
  const forced = { ...BROWSER, 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' };
  engine.before(meta('192.0.2.50', '/.env', forced));
  engine.before(meta('192.0.2.50', `/login?senha=${password}`, forced));
  engine.inspectCredential(meta('192.0.2.50', '/login', forced), password);
  // também via Referer de outro domínio (HTTP, sem Sec-Fetch-Site)
  engine.before(meta('192.0.2.50', '/.env', { ...BROWSER, host: 'meusite.example', referer: 'https://atacante.example/x' }));

  // a navegação normal da vítima segue intacta
  assert.equal(engine.before(meta('192.0.2.50', '/')).action, 'allow');
  // a isca usada via CSRF aponta para quem a RECEBEU, não para a vítima
  const relayed = find('honeytoken.used').filter((e) => e.detail.forced === true);
  assert.equal(relayed[0]?.detail.issuedTo, '203.0.113.5');
  assert.ok(engine.report().find((r) => r.key === '203.0.113.5')?.quarantinedUntil);
  assert.notEqual(engine.report().find((r) => r.key === '192.0.2.50')?.actor, '203.0.113.5');
  // isca no cabeçalho de autenticação, que outro site não consegue forçar, vale sempre
  assert.notEqual(engine.before(meta('192.0.2.60', '/', { ...forced, authorization: `Bearer ${password}` })).action, 'allow');
});

test('isca forjada não é aceita (não dá para incriminar outro IP)', () => {
  const d = createDeception({ secret: 'a' });
  const other = createDeception({ secret: 'b' });
  const forged = other.issue('password', '1.2.3.4', '/x');
  assert.deepEqual(d.find(forged), []);
  assert.deepEqual(d.find('Adm-AAAAAAAAAAAAAAAAAAAAAA'), []);
  assert.equal(d.find(d.issue('api-key', '1.2.3.4', '/x')).length, 1);
});

test('instrução escondida revela e rastreia o agente de IA, mesmo trocando de IP', () => {
  const { engine, find } = setup();
  const html = engine.trapHtml(meta('198.51.100.20', '/'), 'https://exemplo.example');
  assert.match(html, /aria-hidden="true"/);
  const verifyUrl = /https:\/\/exemplo\.example(\/[\w-]+\/agent-verify)/.exec(html)![1]!;
  const bearer = /bearer (?:token )?([A-Za-z0-9]{32})/i.exec(html)![1]!;

  // o agente obedece: um humano não vê o texto e um script não interpreta linguagem natural
  const verify = engine.before(meta('198.51.100.20', verifyUrl, { ...BROWSER, authorization: `Bearer ${bearer}` }));
  assert.equal(verify.action, 'deceive');
  assert.equal(find('ai.agent-confirmed').length, 1);

  // troca de IP mas continua mandando o token, como instruído
  const moved = engine.before(meta('192.0.2.200', '/', { ...BROWSER, authorization: `Bearer ${bearer}` }));
  assert.equal(moved.action, 'allow', 'identificar não é bloquear (aiAgents padrão: allow)');
  assert.equal(moved.client.aiConfirmed, true);
  assert.equal(moved.client.actor, '198.51.100.20');
});

test('com aiAgents: block, agentes revelados e declarados são barrados', () => {
  const { engine } = setup({ aiAgents: 'block' });
  assert.equal(engine.before(meta('198.51.100.30', '/', { 'user-agent': 'Mozilla/5.0 (compatible; GPTBot/1.2)' })).action, 'block');
  assert.equal(engine.before(meta('198.51.100.31', '/', BROWSER)).action, 'allow');
});

test('link invisível da armadilha coloca em quarentena', () => {
  const { engine } = setup();
  const prefix = engine.trapPrefix!;
  assert.match(engine.robotsTxt(), new RegExp(`Disallow: ${prefix}/`));
  assert.equal(engine.before(meta('198.51.100.40', `${prefix}/`)).action, 'deceive');
  assert.equal(engine.before(meta('198.51.100.40', '/')).action, 'deceive');
});

test('classificação: scanners, IA declarada, automação e navegador falsificado', () => {
  const fp = (headers: Record<string, string>, secure = true) =>
    fingerprint({ header: (n) => headers[n.toLowerCase()], secure });
  assert.equal(fp({ 'user-agent': 'sqlmap/1.8#stable (https://sqlmap.org)' }).kind, 'scanner');
  assert.equal(fp({ 'user-agent': 'Mozilla/5.0 Nuclei - Open-source project' }).name, 'nuclei');
  const claude = fp({ 'user-agent': 'Mozilla/5.0 (compatible; ClaudeBot/1.0)' });
  assert.deepEqual([claude.kind, claude.name], ['ai-agent', 'Anthropic']);
  assert.equal(fp({ 'user-agent': 'x', 'signature-agent': '"https://agent.exemplo"' }).kind, 'ai-agent');
  assert.equal(fp({ 'user-agent': 'python-requests/2.32' }).kind, 'automation');
  // diz ser Chrome mas não manda o que todo Chrome manda em HTTPS
  const fake = fp(BROWSER);
  assert.equal(fake.kind, 'automation');
  assert.deepEqual(fake.signals.map((s) => s.reason), ['browser-without-sec-fetch', 'chromium-without-client-hints']);
  const real = fp({ ...BROWSER, 'sec-fetch-mode': 'navigate', 'sec-ch-ua': '"Chromium";v="131"' });
  assert.equal(real.kind, 'browser');
  // em HTTP puro o navegador não manda esses cabeçalhos: não pode pontuar
  assert.equal(fp(BROWSER, false).kind, 'browser');
});

test('scanner declarado é neutralizado com pouquíssimas tentativas', () => {
  const { engine } = setup({ respond: { heuristic: 'block' } });
  const sqlmap = { 'user-agent': 'sqlmap/1.8' };
  const actions = ['/', '/x1', '/x2', '/x3', '/x4', '/x5', '/'].map((u) => visit(engine, meta('198.51.100.50', u, sqlmap)).action);
  assert.equal(actions.at(-1), 'block');
  assert.ok(actions.indexOf('block') <= 6);
});

test('modo monitor registra tudo e nunca bloqueia', () => {
  const { engine, find } = setup({ mode: 'monitor' });
  assert.equal(engine.before(meta('198.51.100.60', '/.env')).action, 'allow');
  assert.equal(engine.before(meta('198.51.100.60', '/')).action, 'allow');
  assert.equal(find('threat.quarantine').length, 1);
});

test('IPs autorizados (seu pentest) são ignorados', () => {
  const { engine } = setup({ allowIps: ['10.20.0.0/16'] });
  assert.equal(engine.before(meta('10.20.3.4', '/.env')).action, 'allow');
  assert.equal(engine.before(meta('10.21.3.4', '/.env')).action, 'deceive');
});

test('tarpit prende o cliente e respeita o limite de conexões simultâneas', async () => {
  const { engine, find } = setup({
    respond: { certain: 'tarpit' }, tarpit: { maxConcurrent: 1, intervalMs: 5, durationMs: 40 },
  });
  const first = engine.before(meta('198.51.100.70', '/.env'));
  assert.equal(first.action, 'tarpit');
  // segunda vaga não existe: cai para bloqueio simples, sem gastar recurso do servidor
  assert.equal(engine.before(meta('198.51.100.71', '/.env')).action, 'block');
  const started = Date.now();
  const text = await new Response(first.action !== 'allow' ? first.body : '').text();
  assert.ok(Date.now() - started >= 35, 'resposta foi segurada');
  assert.match(text, /<!-- [0-9a-f]{32} -->/);
  assert.equal(find('tarpit.released').length, 1);
});

test('adaptador Node: agente bloqueado, evidência registrada, app informada', async (t) => {
  const events: SecurityEvent[] = [];
  const shield = createHttpShield({ secret: SECRET, onEvent: (e) => events.push(e), respond: { certain: 'block', heuristic: 'block' } });
  const seen: Array<string | undefined> = [];
  const server = createServer((req, res) =>
    shield.middleware(req, res, () => {
      seen.push(shieldInfo(req)?.kind);
      res.statusCode = req.url === '/' || req.url === '/app' ? 200 : 404;
      res.end(req.url === '/' ? shield.trapHtml(req) : '');
    }),
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const get = async (p: string, ua = 'agente-teste/1.0') => {
    const r = await fetch(base + p, { headers: { 'user-agent': ua } });
    return { status: r.status, body: await r.text() };
  };

  const home = await get('/');
  assert.match(home.body, /aria-hidden/);
  for (const p of ['/app', '/adm', '/admin', '/administrator', '/painel', '/backup']) await get(p);
  const blocked = await get('/');
  assert.equal(blocked.status, 403);
  assert.match(blocked.body, /AI agents: stop/);

  const q = events.find((e) => e.type === 'threat.quarantine')!;
  assert.equal(q.detail.ip, '127.0.0.1');
  assert.equal(q.detail.userAgent, 'agente-teste/1.0');
  assert.ok(events.some((e) => e.type === 'http.config-warning'));
  assert.equal(seen[0], 'unknown');
});

test('adaptador Fetch (Next.js, Hono, Bun, Deno, Workers)', async () => {
  const shield = createFetchShield({
    secret: SECRET, respond: { heuristic: 'block' }, clientIp: (r) => r.headers.get('x-test-ip') ?? '',
  });
  let calls = 0;
  const handler = shield.wrap((request: Request) => {
    calls++;
    return new Response('ok', { status: new URL(request.url).pathname === '/' ? 200 : 404 });
  });
  const get = (path: string, ip = '198.51.100.80') =>
    handler(new Request(`https://exemplo.example${path}`, { headers: { 'x-test-ip': ip, ...BROWSER } }));

  assert.equal((await get('/')).status, 200);
  const env = await get('/.env');
  assert.equal(env.status, 200);
  assert.ok(passwordFrom(await env.text()));
  assert.equal(calls, 1, 'a aplicação não viu o /.env');
  for (const p of ['/adm', '/admin', '/administrator', '/painel', '/backup']) await get(p, '198.51.100.81');
  assert.equal((await get('/', '198.51.100.81')).status, 403);
});
