/**
 * Comportamentos que nenhum teste cobria (achados por teste de mutação depois da reorganização).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createShieldEngine, type RequestMeta, type SecurityEvent } from '../src/index.ts';

const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const BROWSER = { 'user-agent': CHROME, accept: 'text/html', 'accept-language': 'pt-BR' };
const meta = (ip: string, url: string, headers: Record<string, string> = BROWSER, extra: Partial<RequestMeta> = {}): RequestMeta => ({
  ip, method: 'GET', url, header: (n) => headers[n.toLowerCase()], ...extra,
});

function setup(extra: Parameters<typeof createShieldEngine>[0] = {}) {
  const events: SecurityEvent[] = [];
  const engine = createShieldEngine({ secret: 'lacunas', now: () => 1_700_000_000_000, ...extra, onEvent: (e) => events.push(e) });
  const visit = (m: RequestMeta) => {
    const d = engine.before(m);
    if (d.action === 'allow') engine.after(m, m.url === '/' ? 200 : 404);
    return d;
  };
  const row = (ip: string) => engine.report(10_000).find((r) => r.ip === ip);
  return { engine, events, visit, row };
}

const passwordFrom = (body: unknown) => /_PASS(?:WORD)?=(\S+)/.exec(String(body))![1]!;

test('IA confirmada continua confirmada quando o IP é ligado a outro ator', () => {
  const { engine, row } = setup();
  engine.before(meta('198.51.100.2', `${engine.trapPrefix}/agent-verify`)); // IP2 se revela como IA
  const env = engine.before(meta('203.0.113.1', '/.env')); // IP1 recebe uma isca
  assert.notEqual(env.action, 'allow');
  // IP2 usa a isca de IP1: os dois viram o mesmo ator (IP1)
  engine.before(meta('198.51.100.2', '/', { ...BROWSER, authorization: `Bearer ${passwordFrom('body' in env && env.body)}` }));
  assert.equal(row('198.51.100.2')?.actor, '203.0.113.1');
  assert.equal(row('198.51.100.2')?.aiConfirmed, true);
});

test('sob endurecimento, uma única tentativa sensível de IP novo já basta', () => {
  const { engine, visit, row } = setup({ challenge: { mode: 'off' }, anomaly: false });
  for (let i = 0; i < 40; i++) visit(meta(`198.51.${i}.7`, `/area-${i}/backup`));
  assert.ok(engine.status().lockdown);
  visit(meta('192.0.2.77', '/novo/config'));
  assert.ok(row('192.0.2.77')?.quarantinedUntil, 'queimado na primeira tentativa');
});

test('endurecimento liga a prova de trabalho', () => {
  const { engine, visit } = setup({ anomaly: false });
  assert.equal(engine.status().challenge, 'standby');
  for (let i = 0; i < 40; i++) visit(meta(`198.51.${i}.7`, `/area-${i}/backup`));
  assert.equal(engine.status().challenge, 'active');
});

test('rota servida só a usuário logado não vira pública', () => {
  const { engine } = setup({ challenge: { mode: 'always' } });
  engine.after(meta('192.0.2.10', '/conta/1', BROWSER, { authenticated: true }), 200);
  assert.equal(engine.before(meta('192.0.2.11', '/conta/2')).action, 'challenge');
  // controle: servida a anônimo, vira pública
  engine.after(meta('192.0.2.10', '/produtos/1'), 200);
  assert.equal(engine.before(meta('192.0.2.11', '/produtos/2')).action, 'allow');
});

test('isca usada via outro site coloca em quarentena quem a RECEBEU', () => {
  const { engine, row } = setup();
  const env = engine.before(meta('203.0.113.5', '/.env'));
  const password = passwordFrom('body' in env && env.body);
  engine.release('203.0.113.5');
  assert.equal(row('203.0.113.5')?.quarantinedUntil, undefined);
  const forced = { ...BROWSER, 'sec-fetch-site': 'cross-site' };
  engine.before(meta('192.0.2.50', `/login?senha=${password}`, forced));
  assert.equal(row('203.0.113.5')?.quarantineReason, 'honeytoken-relayed');
});
