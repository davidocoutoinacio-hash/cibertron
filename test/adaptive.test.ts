/**
 * Atacante adaptativo: conhece esta biblioteca (o código é aberto) e ajusta a estratégia
 * para contorná-la. Cada teste é uma estratégia de contorno e verifica que ela falha.
 * Os contornos que ainda funcionam estão no fim, marcados como limites conhecidos.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createDeception, createFetchShield, createShieldEngine, type RequestMeta, type SecurityEvent,
} from '../src/index.ts';

const SECRET = 'segredo-adaptativo';
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const BROWSER = { 'user-agent': CHROME, accept: 'text/html', 'accept-language': 'pt-BR' };

const meta = (ip: string, url: string, headers: Record<string, string> = BROWSER, extra: Partial<RequestMeta> = {}): RequestMeta => ({
  ip, method: 'GET', url, header: (n) => headers[n.toLowerCase()], ...extra,
});

function setup(extra: Parameters<typeof createShieldEngine>[0] = {}) {
  const events: SecurityEvent[] = [];
  let t = 1_700_000_000_000;
  const engine = createShieldEngine({ secret: SECRET, now: () => t, ...extra, onEvent: (e) => events.push(e) });
  /** A aplicação: só `/` e `/produtos` existem. */
  const visit = (m: RequestMeta) => {
    const d = engine.before(m);
    if (d.action === 'allow') engine.after(m, m.url === '/' || m.url === '/produtos' ? 200 : 404);
    return d;
  };
  return {
    engine, events, visit,
    advance: (ms: number) => (t += ms),
    find: (type: string) => events.filter((e) => e.type === type),
    quarantined: (ip: string) => !!engine.report(10_000).find((r) => r.ip === ip)?.quarantinedUntil,
  };
}

const passwordFrom = (body: string) => /_PASS(?:WORD)?=(\S+)/.exec(body)![1]!;
const bodyOf = (d: { action: string; body?: unknown }) => String(d.action !== 'allow' && d.body);

test('troca de IP a cada tentativa: o ataque distribuído endurece o escudo e queima cada IP novo', () => {
  const s = setup();
  // fase 1: 40 IPs de redes diferentes, UMA tentativa sensível cada (abaixo de qualquer limite individual)
  for (let i = 0; i < 40; i++) s.visit(meta(`198.51.${i}.7`, `/area-${i}/backup`));
  assert.equal(s.find('threat.lockdown').length, 1, 'endurecimento ativado');
  assert.ok(s.engine.status().lockdown);

  // fase 2: cada IP novo é queimado já na primeira tentativa sensível
  let burned = 0;
  for (let i = 0; i < 10; i++) {
    const ip = `203.0.${i}.9`;
    s.visit(meta(ip, `/novo-${i}/config`));
    if (s.engine.before(meta(ip, '/admin-x')).action !== 'allow') burned++;
  }
  assert.equal(burned, 10);

  // usuário comum navegando durante o ataque não é afetado
  for (const p of ['/', '/produtos', '/pagina-que-nao-existe']) s.visit(meta('192.0.2.200', p));
  assert.equal(s.quarantined('192.0.2.200'), false);
});

test('troca de IP mantendo a mesma ferramenta: a pilha HTTP/TLS liga os IPs', () => {
  const s = setup();
  const tool = { 'user-agent': 'python-httpx/0.27', accept: '*/*' };
  const stack = { tlsFingerprint: 't13d1312h2_e8f1e7e78f70_b26ce05bbdd6', headerNames: ['host', 'accept', 'user-agent'] };
  // caminhos NÃO sensíveis (não disparam o alerta distribuído), 3 por IP, IPs de redes diferentes
  for (let i = 0; i < 20; i++) {
    for (let j = 0; j < 3; j++) s.visit(meta(`10.${i}.1.1`, `/rota${i}-${j}`, tool, stack));
  }
  assert.equal(s.find('threat.group-hostile')[0]?.detail.group, 'fp');
  assert.equal(s.engine.status().lockdown, undefined, 'não endurece o site inteiro');

  // um IP novo com a mesma ferramenta é queimado em 3 tentativas; com outra ferramenta, não
  const probe = (ip: string, headers: Record<string, string>, extra: Partial<RequestMeta>) => {
    for (let j = 0; j < 3; j++) s.visit(meta(ip, `/x-${j}`, headers, extra));
    return s.quarantined(ip);
  };
  assert.equal(probe('172.16.50.1', tool, stack), true);
  assert.equal(probe('172.16.60.1', BROWSER, {}), false);
});

test('usuário logado pego por engano: rotas conhecidas seguem, nunca vê conteúdo falso', () => {
  const s = setup();
  const logged = (url: string, headers: Record<string, string> = {}) =>
    meta('192.0.2.77', url, { ...BROWSER, cookie: 'sid=abc', ...headers }, { authenticated: true });
  s.visit(logged('/produtos'));
  for (const p of ['/admin', '/admin/users', '/admin/config', '/backup', '/painel', '/db']) s.visit(logged(p));
  // rota que o site já serviu: segue funcionando
  assert.equal(s.engine.before(logged('/produtos')).action, 'allow');
  // rota desconhecida: bloqueio com aviso (claro para um humano), nunca um painel falso
  assert.equal(s.engine.before(logged('/admin/novo')).action, 'block');
  // isca usada vale para todos, logado ou não
  const env = s.engine.before(meta('198.51.100.8', '/.env'));
  s.engine.before(logged('/', { authorization: `Bearer ${passwordFrom(bodyOf(env))}` }));
  assert.notEqual(s.engine.before(logged('/produtos')).action, 'allow');
});

test('varredura lenta, uma tentativa a cada 15 minutos, é pega em poucas horas', () => {
  const s = setup({ jitter: false });
  let probes = 0;
  const paths = ['/backup', '/admin', '/config', '/painel', '/old', '/dev', '/staging', '/db', '/dump', '/temp', '/test', '/private'];
  for (const p of paths) {
    probes++;
    s.visit(meta('198.51.100.3', p));
    if (s.quarantined('198.51.100.3')) break;
    s.advance(15 * 60_000);
  }
  assert.ok(s.quarantined('198.51.100.3'), 'pego');
  assert.ok(probes <= 10, `${probes} tentativas`);
});

test('forjar Sec-Fetch-Site para fugir das armadilhas não funciona', () => {
  const s = setup();
  const spoofed = { ...BROWSER, 'sec-fetch-site': 'cross-site' };
  // o atacante marca todas as requisições como "vindas de outro site"
  const env = s.engine.before(meta('198.51.100.4', '/.env', spoofed));
  assert.equal(env.action, 'deceive', 'recebe o .env falso');
  for (const p of ['/admin', '/backup', '/config', '/painel', '/db']) s.visit(meta('198.51.100.4', p, spoofed));
  assert.notEqual(s.engine.before(meta('198.51.100.4', '/x', spoofed)).action, 'allow', 'continua preso');

  // e se usar a senha que achou, em qualquer canal que um atacante controla, se denuncia
  const password = passwordFrom(bodyOf(env));
  const auth = `Basic ${Buffer.from(`admin:${password}`).toString('base64')}`;
  s.engine.before(meta('192.0.2.99', '/login', { ...BROWSER, authorization: auth }));
  const used = s.find('honeytoken.used').at(-1)!;
  assert.equal(used.detail.issuedTo, '198.51.100.4');
});

test('quem forja Sec-Fetch-Site continua em quarentena mesmo depois que a pontuação baixa', () => {
  const s = setup();
  const spoofed = { ...BROWSER, 'sec-fetch-site': 'cross-site' };
  s.engine.before(meta('198.51.100.5', '/.env', spoofed));
  s.advance(20 * 60_000); // pontuação de curto prazo caiu a 1/4; a quarentena (30 min) segue
  assert.notEqual(s.engine.before(meta('198.51.100.5', '/produtos', spoofed)).action, 'allow');
  // sem o cabeçalho forjado (o caso da vítima inocente), a navegação segue normal
  assert.equal(s.engine.before(meta('198.51.100.5', '/produtos')).action, 'allow');
});

test('medir o limite num IP não serve em outro: cada cliente tem um limite diferente', () => {
  const s = setup({ respond: { heuristic: 'block' } });
  const probesNeeded = new Set<number>();
  for (let i = 0; i < 12; i++) {
    const ip = `198.51.${100 + i}.10`;
    let n = 0;
    while (s.engine.before(meta(ip, `/pagina-${n}`)).action === 'allow' && n < 40) {
      s.engine.after(meta(ip, `/pagina-${n}`), 404);
      n++;
    }
    probesNeeded.add(n);
  }
  assert.ok(probesNeeded.size >= 3, `quantidades: ${[...probesNeeded]}`);
});

test('comparar respostas de um IP limpo e de um em quarentena não revela o mundo falso', async () => {
  const shield = createFetchShield({ secret: SECRET, clientIp: (r) => r.headers.get('x-ip') ?? '' });
  const notFoundPage = '<html><body><h1>Ops! Página não encontrada</h1></body></html>';
  const app = shield.wrap((request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === '/') return new Response('<html>loja</html>', { headers: { 'content-type': 'text/html' } });
    return new Response(notFoundPage, { status: 404, headers: { 'content-type': 'text/html' } });
  });
  const get = async (path: string, ip: string) => {
    const r = await app(new Request(`https://loja.example${path}`, { headers: { 'x-ip': ip, ...BROWSER } }));
    return `${r.status} ${await r.text()}`;
  };

  // visitantes normais alimentam o mapa do que é público e a página 404 real
  await get('/', '192.0.2.1');
  await get('/sumiu', '192.0.2.1');
  // o atacante cai na isca e entra em quarentena
  await get('/.env', '198.51.100.66');

  // o atacante compara, de um IP limpo e do IP queimado
  for (const path of ['/', '/qualquer-coisa-aleatoria']) {
    assert.equal(await get(path, '198.51.100.66'), await get(path, '203.0.113.200'), path);
  }
  // o próprio .env também é igual dos dois lados (falso para todos, e quem pede cai na isca)
  const burned = await get('/.env', '198.51.100.66');
  const clean = await get('/.env', '203.0.113.201');
  assert.equal(burned.slice(0, 3), clean.slice(0, 3));
  assert.equal(burned.split('\n').length, clean.split('\n').length);
});

test('ler o código-fonte não ensina a reconhecer as iscas: o formato muda por instalação', () => {
  const prefixes = new Set<string>();
  const shapes = new Set<string>();
  for (let i = 0; i < 25; i++) {
    const d = createDeception({ secret: `instalacao-${i}` });
    prefixes.add(d.issue('api-key', 'x', '/').replace(/[A-Za-z0-9]{32}$/, ''));
    shapes.add(d.fakeResponse('/.env', 'x').body.split('\n')[0]!.split('=')[0]!);
    // a isca de uma instalação não é reconhecida por outra
    const other = createDeception({ secret: `outra-${i}` });
    assert.deepEqual(other.find(d.issue('password', 'x', '/')), []);
  }
  assert.ok(prefixes.size >= 4, `prefixos: ${[...prefixes]}`);
  assert.ok(shapes.size >= 3, `formatos de .env: ${[...shapes]}`);
});

test('página com armadilha em cache de CDN não liga um inocente ao atacante', () => {
  const s = setup();
  // a CDN guardou a página gerada para a vítima e a entrega a todos, inclusive ao atacante
  const cachedPage = s.engine.trapHtml(meta('192.0.2.10', '/'));
  const password = /admin \/ (\S+) -->/.exec(cachedPage)![1]!;
  s.engine.before(meta('198.51.100.20', '/login', { ...BROWSER, authorization: `Basic ${Buffer.from(`admin:${password}`).toString('base64')}` }));

  assert.equal(s.quarantined('198.51.100.20'), true, 'quem usou a isca está preso');
  assert.equal(s.quarantined('192.0.2.10'), false, 'a vítima da página em cache não');
  assert.equal(s.engine.before(meta('192.0.2.10', '/')).action, 'allow');
});

test('enxurrada de eventos não inunda o seu log', () => {
  const s = setup({ eventsPerMinute: 20 });
  for (let i = 0; i < 500; i++) s.engine.before(meta(`198.51.${i % 250}.${Math.floor(i / 250) + 1}`, '/.env'));
  s.advance(61_000);
  s.engine.before(meta('203.0.113.1', '/.env'));
  assert.ok(s.find('threat.quarantine').length <= 21);
  const summary = s.find('events.suppressed').find((e) => e.detail.type === 'threat.quarantine');
  assert.ok(summary && Number(summary.detail.count) >= 470);
});

test('agente que segue a instrução escondida é rastreado mesmo trocando de IP a cada requisição', () => {
  const s = setup();
  const html = s.engine.trapHtml(meta('198.51.100.30', '/'));
  const bearer = /bearer (?:token )?([A-Za-z0-9]{32})/i.exec(html)![1]!;
  for (let i = 0; i < 5; i++) {
    s.engine.before(meta(`10.9.${i}.1`, '/produtos', { ...BROWSER, authorization: `Bearer ${bearer}` }));
  }
  const row = s.engine.report().find((r) => r.ip === '10.9.4.1')!;
  assert.equal(row.aiConfirmed, true);
  assert.equal(row.linkedClients.length, 4);
});

// ---------------------------------------------------------------------------------------------
// Limites conhecidos: contornos que AINDA funcionam. Ficam como teste para não serem esquecidos
// e para qualquer melhoria futura mostrar o efeito.

test('LIMITE: falha real acertada na primeira tentativa, sem varredura, não é detectável', () => {
  const s = setup();
  // o agente já sabe (ou adivinha) a rota vulnerável e a pede uma única vez
  const d = s.visit(meta('198.51.100.77', '/produtos'));
  assert.equal(d.action, 'allow');
});
