/**
 * Atacante CUIDADOSO: navegador real (cabeçalhos perfeitos), IP novo a cada requisição,
 * só caminhos sem nome sensível. Cada requisição isolada é indistinguível de um visitante.
 * As defesas aqui olham a população, cobram custo/identidade e vigiam a fase de exploração.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import {
  createFetchShield, createHttpShield, createShieldEngine, type Decision, type RequestMeta, type SecurityEvent,
} from '../src/index.ts';

const SECRET = 'segredo-cuidadoso';
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
// navegador real em HTTPS: todos os cabeçalhos que um Chrome manda
const REAL_BROWSER = {
  'user-agent': CHROME, accept: 'text/html,application/xhtml+xml', 'accept-language': 'pt-BR,pt;q=0.9',
  'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-site': 'none',
  'sec-ch-ua': '"Chromium";v="131", "Google Chrome";v="131"',
};
const ROUTES = new Set(['/', '/produtos', '/contato', '/relatorio-interno', '/arquivos']);
/** A aplicação: rotas fixas e pedidos por ID (com o IDOR: devolve o pedido de qualquer um). */
const exists = (url: string) => {
  const path = url.split('?')[0]!;
  return ROUTES.has(path) || /^\/api\/pedidos\/\d+$/.test(path);
};

const meta = (ip: string, url: string, headers: Record<string, string> = REAL_BROWSER, extra: Partial<RequestMeta> = {}): RequestMeta => ({
  ip, method: 'GET', url, secure: true, header: (n) => headers[n.toLowerCase()], ...extra,
});

function setup(extra: Parameters<typeof createShieldEngine>[0] = {}) {
  const events: SecurityEvent[] = [];
  let t = 1_700_000_000_000;
  const engine = createShieldEngine({
    secret: SECRET, now: () => t, challenge: { difficulty: 10 }, ...extra, onEvent: (e) => events.push(e),
  });
  const visit = (m: RequestMeta) => {
    const d = engine.before(m);
    if (d.action === 'allow') engine.after(m, exists(m.url) ? 200 : 404);
    return d;
  };
  return {
    engine, events, visit,
    advance: (ms: number) => (t += ms),
    find: (type: string) => events.filter((e) => e.type === type),
  };
}

/** Tráfego normal do site por `windows` janelas de 10 min: alguns links quebrados novos por janela. */
function normalTraffic(s: ReturnType<typeof setup>, windows: number) {
  for (let w = 0; w < windows; w++) {
    for (let u = 0; u < 20; u++) {
      const ip = `192.0.2.${(w * 20 + u) % 250}`;
      s.visit(meta(ip, u % 2 ? '/' : '/produtos'));
      if (u < 3) s.visit(meta(ip, `/blog/post-removido-${w}-${u}`));
      // links quebrados antigos: a maior parte dos 404 reais, sempre os mesmos
      s.visit(meta(ip, `/link-quebrado-antigo-${u % 4}`));
      if (u % 2) s.visit(meta(ip, '/favicon-antigo.png'));
    }
    s.advance(10 * 60_000);
  }
}

/** Resolve a prova de trabalho como um atacante faria (com o Node, mais rápido que um navegador). */
function solve(d: Decision): string {
  assert.equal(d.action, 'challenge');
  const { challenge, difficulty, verify } = JSON.parse(String(d.action !== 'allow' && d.body));
  let n = 0;
  while (Math.clz32(createHash('sha256').update(`${challenge}:${n}`).digest().readUInt32BE(0)) < difficulty) n++;
  return verify.replace('{nonce}', String(n));
}
const API = { ...REAL_BROWSER, accept: 'application/json', 'sec-fetch-dest': 'empty' };
const cookieOf = (d: Decision) => (d.action !== 'allow' ? d.headers['set-cookie']!.split(';')[0]! : '');

test('varredura cuidadosa, um IP por requisição, é vista pela anomalia da população', () => {
  const s = setup();
  normalTraffic(s, 7);
  assert.equal(s.engine.status().anomaly?.learning, false);
  assert.equal(s.find('threat.anomaly').length, 0, 'tráfego normal não alerta');

  // 60 IPs, navegador perfeito, um caminho comum cada: nenhum indivíduo chega a suspeito
  for (let i = 0; i < 60; i++) {
    const d = s.visit(meta(`10.${i}.${i}.1`, `/pagina-${i}`));
    if (i < 25) assert.equal(d.action, 'allow');
  }
  assert.equal(s.find('threat.anomaly').length, 1);
  assert.equal(s.engine.status().challenge, 'active');
});

test('com a prova ligada, quem não paga não descobre o que existe', () => {
  const s = setup({ challenge: { mode: 'always', difficulty: 10 }, publicPaths: ['/', '/produtos'] });

  // visitante novo em página pública: sem prova, sem atrito
  assert.equal(s.visit(meta('10.1.1.1', '/produtos')).action, 'allow');
  // rota real ainda não pública e rota inexistente respondem igual
  const real = s.engine.before(meta('10.2.2.2', '/relatorio-interno', API));
  const fake = s.engine.before(meta('10.2.2.2', '/nao-existe-mesmo', API));
  assert.equal(real.action, 'challenge');
  assert.equal(fake.action, 'challenge');
  const shape = (d: Decision) => d.action !== 'allow' && Object.keys(JSON.parse(String(d.body))).join();
  assert.equal(shape(real), shape(fake));
});

test('trocar de IP levando o passe: os IPs ficam ligados e a pontuação é somada', () => {
  const s = setup({ challenge: { mode: 'always', difficulty: 10 }, jitter: false, publicPaths: ['/'] });
  let cookie = '';
  let quarantinedAt = -1;
  for (let i = 0; i < 12 && quarantinedAt < 0; i++) {
    const ip = `10.${i}.0.${i + 1}`;
    const headers = cookie ? { ...API, cookie } : API;
    let d = s.engine.before(meta(ip, `/pagina-${i}`, headers));
    if (d.action === 'challenge') {
      // paga a prova neste IP e repete a requisição
      const pass = s.engine.before(meta(ip, solve(d), headers));
      cookie = cookieOf(pass);
      d = s.visit(meta(ip, `/pagina-${i}`, { ...API, cookie }));
    } else if (d.action === 'allow') {
      s.engine.after(meta(ip, `/pagina-${i}`, headers), 404);
    }
    s.visit(meta(ip, `/outra-${i}`, { ...API, cookie }));
    if (s.engine.before(meta(ip, '/qualquer', { ...API, cookie })).action === 'deceive') quarantinedAt = i;
  }
  assert.ok(s.find('challenge.ip-changed').length >= 2);
  assert.ok(quarantinedAt > 0 && quarantinedAt <= 8, `quarentena no IP ${quarantinedAt}`);
  const row = s.engine.report().find((r) => r.quarantinedUntil);
  assert.ok(row && row.linkedClients.length >= 2);
});

test('trocar de IP sem levar o passe: cada IP paga a prova de novo', () => {
  const s = setup({ challenge: { mode: 'always', difficulty: 10 } });
  let solves = 0;
  for (let i = 0; i < 10; i++) {
    const ip = `10.50.${i}.1`;
    const d = s.engine.before(meta(ip, `/pagina-${i}`, API));
    assert.equal(d.action, 'challenge', 'IP novo sem passe sempre recebe a prova');
    s.engine.before(meta(ip, solve(d), API));
    solves++;
  }
  assert.equal(solves, 10);
});

test('passe e prova não se transferem: amarrados à rede, assinados, sem redirecionamento aberto', () => {
  const s = setup({ challenge: { mode: 'always', difficulty: 10 } });
  const d = s.engine.before(meta('10.7.7.7', '/x', API));
  const verifyUrl = solve(d);
  // a solução de um IP não vale em outro
  const stolen = s.engine.before(meta('10.8.8.8', verifyUrl, API));
  assert.notEqual(stolen.status, 302);
  assert.equal(stolen.action !== 'allow' && stolen.headers['set-cookie'], undefined);
  // nem um passe adulterado
  const ok = s.engine.before(meta('10.7.7.7', verifyUrl, API));
  const cookie = cookieOf(ok);
  const tampered = cookie.slice(0, -3) + (cookie.endsWith('AAA') ? 'BBB' : 'AAA');
  assert.equal(s.engine.before(meta('10.7.7.7', '/x', { ...API, cookie: tampered })).action, 'challenge');
  assert.equal(s.engine.before(meta('10.7.7.7', '/x', { ...API, cookie })).action, 'allow');
  // retorno só para o próprio site
  const evil = s.engine.before(meta('10.7.7.7', solve(s.engine.before(meta('10.7.7.7', '/y', API))).replace(/&r=[^&]*/, '&r=%2F%2Fatacante.example'), API));
  assert.equal(evil.action !== 'allow' && evil.headers.location, '/');
});

test('a página de prova funciona num navegador de verdade (script executado)', () => {
  const s = setup({ challenge: { mode: 'always', difficulty: 10 } });
  const page = s.engine.before(meta('10.9.9.9', '/relatorio-interno'));
  assert.equal(page.action, 'challenge');
  const html = String(page.action !== 'allow' && page.body);
  assert.match(page.action !== 'allow' ? page.headers['content-security-policy']! : '', /script-src 'nonce-/);
  const script = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(html)![1]!;
  let target = '';
  new Function('location', 'setTimeout', script)({ replace: (u: string) => (target = u) }, (f: () => void) => f());
  const pass = s.engine.before(meta('10.9.9.9', target));
  assert.equal(pass.status, 302);
  assert.equal(pass.action !== 'allow' && pass.headers.location, '/relatorio-interno');
  assert.equal(s.engine.before(meta('10.9.9.9', '/relatorio-interno', { ...REAL_BROWSER, cookie: cookieOf(pass) })).action, 'allow');
});

test('fase de exploração: conta percorrendo IDs de outros é detectada mesmo logada', () => {
  const s = setup({ idEnumeration: { respond: 'quarantine' } });
  const user = (url: string) =>
    meta('203.0.113.40', url, { ...API, cookie: 'sid=1' }, { authenticated: true, identity: 'usuario-123' });
  // uso normal: os próprios pedidos
  for (const id of [5001, 5007, 5019]) s.visit(user(`/api/pedidos/${id}`));
  assert.equal(s.find('threat.id-enumeration').length, 0);
  // achou um IDOR e começa a extrair: 1001, 1002, 1003...
  for (let id = 1001; id <= 1020; id++) s.visit(user(`/api/pedidos/${id}`));
  const alert = s.find('threat.id-enumeration')[0]!;
  assert.equal(alert.detail.identity, 'usuario-123');
  assert.equal(alert.detail.template, '/api/pedidos/:id');
  // cortado, mesmo autenticado
  assert.notEqual(s.engine.before(user('/api/pedidos/1021')).action, 'allow');
});

test('enumeração de IDs fora de sequência (UUIDs, aleatórios) também é detectada', () => {
  const s = setup();
  for (let i = 0; i < 45; i++) {
    const id = createHash('md5').update(String(i)).digest('hex');
    s.visit(meta('203.0.113.41', `/arquivos?doc=${id}`, API));
  }
  assert.equal(s.find('threat.id-enumeration')[0]?.detail.template, '/arquivos?doc=:id');
});

test('quem cria conta para varrer não escapa por estar logado', () => {
  const s = setup();
  const account = (url: string) => meta('203.0.113.50', url, { ...API, cookie: 'sid=2' }, { authenticated: true });
  s.visit(account('/produtos'));
  for (const p of ['/admin', '/backup', '/config', '/painel', '/db', '/dev']) s.visit(account(p));
  assert.equal(s.engine.before(account('/admin/usuarios')).action, 'block');
  assert.equal(s.find('threat.authenticated-scan').length, 1);
  assert.equal(s.engine.before(account('/produtos')).action, 'allow', 'rotas conhecidas seguem');
});

test('rota protegida não se revela a anônimos (hideForbidden, adaptador Fetch)', async () => {
  const shield = createFetchShield({ secret: SECRET, hideForbidden: true, clientIp: () => '192.0.2.9' });
  const notFound = '<h1>Página não encontrada</h1>';
  const app = shield.wrap((request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === '/api/admin') return new Response('{"error":"unauthorized"}', { status: 401 });
    return new Response(notFound, { status: 404, headers: { 'content-type': 'text/html' } });
  });
  const get = async (path: string, headers: Record<string, string> = {}) => {
    const r = await app(new Request(`https://loja.example${path}`, { headers }));
    return `${r.status} ${await r.text()}`;
  };
  await get('/sumiu'); // o escudo aprende o 404 real
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(await get('/api/admin'), await get('/nao-existe'));
  // cliente com sessão (ex.: token expirado) recebe o 401 de verdade
  assert.match(await get('/api/admin', { authorization: 'Bearer expirado' }), /^401/);
});

test('rota protegida não se revela a anônimos (hideForbidden, adaptador Node)', async (t) => {
  const shield = createHttpShield({ secret: SECRET, hideForbidden: true });
  const server = createServer((req, res) =>
    shield.middleware(req, res, () => {
      if (req.url === '/api/admin') {
        res.statusCode = 401;
        res.setHeader('www-authenticate', 'Bearer');
        res.end('{"error":"unauthorized"}');
      } else {
        res.writeHead(404, { 'content-type': 'text/html' });
        res.end('<h1>Página não encontrada</h1>');
      }
    }),
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const get = async (p: string, headers: Record<string, string> = {}) => {
    const r = await fetch(base + p, { headers });
    return { line: `${r.status} ${await r.text()}`, auth: r.headers.get('www-authenticate') };
  };
  await get('/sumiu');
  const hidden = await get('/api/admin');
  assert.equal(hidden.line, (await get('/nao-existe')).line);
  assert.equal(hidden.auth, null, 'sem cabeçalho que denuncie a rota');
  assert.match((await get('/api/admin', { cookie: 'sid=1' })).line, /^401/);
});

// ---------------------------------------------------------------------------------------------
// Limites conhecidos do atacante cuidadoso.

test('LIMITE: cuidadoso abaixo do ritmo normal do site passa (ao custo de tempo)', () => {
  const s = setup();
  normalTraffic(s, 7);
  // 5 caminhos novos por janela, como o próprio site: a 10 mil caminhos, ~2 semanas de varredura
  for (let w = 0; w < 6; w++) {
    for (let i = 0; i < 5; i++) s.visit(meta(`10.${w}.${i}.9`, `/lento-${w}-${i}`));
    s.advance(10 * 60_000);
  }
  assert.equal(s.find('threat.anomaly').length, 0);
});

test('LIMITE: durante o aprendizado inicial a anomalia não alerta', () => {
  const s = setup();
  for (let i = 0; i < 100; i++) s.visit(meta(`10.${i}.0.1`, `/pagina-${i}`));
  assert.equal(s.find('threat.anomaly').length, 0);
});
