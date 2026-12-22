import assert from 'node:assert/strict';
import type { IncomingMessage } from 'node:http';
import { test } from 'node:test';
import { clientIpBehindProxy, createScanDetector, type SecurityEvent } from '../src/index.ts';

const clock = () => {
  let t = 1_000_000;
  return { now: () => t, advance: (ms: number) => (t += ms) };
};

test('agente enumerando /app, /adm, /admin... é classificado como hostil', () => {
  const c = clock();
  const d = createScanDetector({ now: c.now });
  const probes = ['/adm', '/admin', '/administrator', '/painel', '/backup', '/config', '/api/v1'];
  const d200 = d.observe({ client: 'agente', path: '/app', status: 200 });
  assert.equal(d200.level, 'ok');
  const levels = probes.map((path) => d.observe({ client: 'agente', path, status: 404 }).level);
  assert.deepEqual(levels.slice(0, 5), ['ok', 'suspicious', 'suspicious', 'suspicious', 'hostile']);
});

test('usuário real com links e imagens quebradas não é bloqueado', () => {
  const d = createScanDetector({ now: clock().now });
  const paths = [
    '/favicon.ico', '/robots.txt', '/apple-touch-icon-precomposed.png', '/blog/post-antigo',
    '/blog/post-antigo', '/contato', '/app.js.map',
    ...Array.from({ length: 12 }, (_, i) => `/img/foto-${i}.jpg`),
  ];
  const last = paths.map((path) => d.observe({ client: 'usuario', path, status: 404 })).at(-1)!;
  assert.equal(last.level, 'ok', `pontuação ${last.score}`);
});

test('assinaturas de exploração pontuam mesmo em caminhos que existem', () => {
  const d = createScanDetector({ now: clock().now });
  const a = d.observe({ client: 'x', path: '/busca?q=1%27%20UNION%20SELECT%20senha', status: 200 });
  assert.ok(a.reasons.includes('attack-payload'));
  const b = d.observe({ client: 'x', path: '/arquivo?nome=../../etc/passwd', status: 200 });
  assert.equal(b.level, 'suspicious');
  assert.ok(d.observe({ client: 'y', path: '/a/%2e%2e%2f%2e%2e%2fetc', status: 400 }).reasons.includes('attack-payload'));
});

test('caminho ofuscado é normalizado (%2e, barras duplas, maiúsculas)', () => {
  const d = createScanDetector({ now: clock().now });
  d.observe({ client: 'x', path: '//ADMIN/', status: 404 });
  const again = d.observe({ client: 'x', path: '/%61dmin', status: 404 });
  assert.ok(!again.reasons.includes('new-miss'), 'mesmo caminho não conta duas vezes');
});

test('varredura lenta (1 tentativa a cada 10 min) é pega pelo horizonte de 24 h', () => {
  const c = clock();
  const d = createScanDetector({ now: c.now });
  let caughtAt = -1;
  for (let i = 0; i < 30 && caughtAt < 0; i++) {
    if (d.observe({ client: 'lento', path: `/admin${i}`, status: 404 }).level === 'hostile') caughtAt = i;
    c.advance(10 * 60_000);
  }
  assert.ok(caughtAt > 0 && caughtAt <= 16, `pego na tentativa ${caughtAt}`);
});

test('usuário que erra alguns endereços por dia não acumula no horizonte longo', () => {
  const c = clock();
  const d = createScanDetector({ now: c.now });
  let worst = 'ok';
  for (let day = 0; day < 30; day++) {
    for (const p of [`/blog/post-${day}`, `/produto-${day}`]) {
      const v = d.observe({ client: 'usuario', path: p, status: 404 });
      if (v.level !== 'ok') worst = v.level;
    }
    c.advance(24 * 60 * 60_000);
  }
  assert.equal(worst, 'ok');
});

test('varredura distribuída entre vários IPs gera alerta global', () => {
  const events: SecurityEvent[] = [];
  const d = createScanDetector({ now: clock().now, onEvent: (e) => events.push(e) });
  // cada IP faz UMA tentativa sensível: individualmente, ninguém chega a suspeito
  for (let i = 0; i < 35; i++) {
    assert.equal(d.observe({ client: `10.0.${i}.1`, path: `/area${i}/backup`, status: 404 }).level, 'ok');
  }
  const alert = events.find((e) => e.type === 'threat.distributed-scan');
  assert.ok(alert, 'deveria alertar');
  assert.equal(alert.detail.clients, 30);
  assert.equal(d.underAttack(), true);
});

test('clientIpBehindProxy ignora IPs falsificados pelo cliente', () => {
  const req = (xff: string) =>
    ({ headers: { 'x-forwarded-for': xff }, socket: { remoteAddress: '10.0.0.2' } }) as unknown as IncomingMessage;
  const ip = clientIpBehindProxy(1);
  // o atacante escreveu "1.1.1.1"; o proxy acrescentou o IP real 203.0.113.9
  assert.equal(ip(req('1.1.1.1, 203.0.113.9')), '203.0.113.9');
  assert.equal(clientIpBehindProxy(2)(req('1.1.1.1, 198.51.100.7, 172.16.0.1')), '198.51.100.7');
  assert.equal(ip(req('lixo')), '10.0.0.2');
});
