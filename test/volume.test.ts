/** Volume anômalo de dados saindo (vazamento, raspagem) e entrando (upload de web shell, abuso). */
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { createHttpShield, createShieldEngine, createVolumeDetector, type RequestMeta, type SecurityEvent } from '../src/index.ts';

const MB = 1e6;
const H = { 'user-agent': 'Mozilla/5.0', accept: 'application/json', cookie: 'sid=1' };
const meta = (identity: string, url = '/api/relatorio'): RequestMeta => ({
  ip: '203.0.113.9', method: 'GET', url, header: (n) => (H as Record<string, string>)[n], authenticated: true, identity,
});

function clock() {
  let t = 1_700_000_000_000;
  return { now: () => t, advance: (ms: number) => (t += ms) };
}

/** 30 usuários normais por janela, cada um baixando ~1–3 MB. */
function normalUsage(record: (id: string, out: number, inp: number) => void, advance: (ms: number) => void, windows: number) {
  for (let w = 0; w < windows; w++) {
    for (let u = 0; u < 30; u++) record(`user-${u}`, (1 + (u % 3)) * MB, 0.01 * MB);
    advance(10 * 60_000);
  }
}

test('conta que de repente baixa 100× o normal (vazamento) é detectada', () => {
  const c = clock();
  const events: SecurityEvent[] = [];
  const v = createVolumeDetector({ now: c.now, onEvent: (e) => events.push(e) });
  normalUsage(v.record, c.advance, 4);
  assert.equal(events.length, 0, 'uso normal não alerta');
  for (let i = 0; i < 300; i++) v.record('user-7', 1 * MB, 0);
  assert.equal(events.length, 1);
  assert.equal(events[0]!.detail.direction, 'out');
  assert.equal(events[0]!.detail.identity, 'user-7');
});

test('envio anômalo (upload) também é detectado', () => {
  const c = clock();
  const events: SecurityEvent[] = [];
  const v = createVolumeDetector({ now: c.now, onEvent: (e) => events.push(e) });
  normalUsage(v.record, c.advance, 4);
  v.record('user-3', 0, 60 * MB);
  assert.equal(events[0]?.detail.direction, 'in');
});

test('quem sempre transfere muito (ex.: equipe de BI) não alerta pelo próprio padrão', () => {
  const c = clock();
  const events: SecurityEvent[] = [];
  const v = createVolumeDetector({ now: c.now, onEvent: (e) => events.push(e) });
  for (let w = 0; w < 5; w++) {
    for (let u = 0; u < 30; u++) v.record(`user-${u}`, 2 * MB, 0);
    v.record('bi', 200 * MB, 0); // fora do normal da população, mas é o normal dele
    c.advance(10 * 60_000);
  }
  // já durante o aprendizado não alertou; depois, o próprio histórico o protege
  for (let i = 0; i < 5; i++) {
    v.record('bi', 200 * MB, 0);
    c.advance(10 * 60_000);
    for (let u = 0; u < 30; u++) v.record(`user-${u}`, 2 * MB, 0);
  }
  assert.equal(events.length, 0);
});

test('engine: respond quarantine corta a conta que vaza dados, mesmo logada', () => {
  const c = clock();
  const events: SecurityEvent[] = [];
  const engine = createShieldEngine({
    secret: 'v', now: c.now, volume: { respond: 'quarantine' }, onEvent: (e) => events.push(e),
  });
  const rec = (id: string, out: number, inp: number) => engine.after(meta(id), 200, false, { out, in: inp });
  normalUsage(rec, c.advance, 4);
  for (let i = 0; i < 300; i++) engine.after(meta('user-5'), 200, false, { out: 1 * MB });
  assert.equal(events.filter((e) => e.type === 'threat.volume').length, 1);
  assert.notEqual(engine.before(meta('user-5')).action, 'allow');
  assert.equal(engine.before(meta('user-6')).action, 'allow', 'os outros seguem');
});

test('adaptador Node mede os bytes realmente escritos (resposta em streaming, sem Content-Length)', async (t) => {
  const c = clock();
  const events: SecurityEvent[] = [];
  const shield = createHttpShield({
    secret: 'v', now: c.now, volume: { minBytesOut: 1 * MB, warmupWindows: 0 },
    identity: (req) => String(req.headers['x-user']), onEvent: (e) => events.push(e),
  });
  const chunk = Buffer.alloc(256 * 1024, 120);
  const server = createServer((req, res) =>
    shield.middleware(req, res, () => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' }); // chunked: tamanho não declarado
      for (let i = 0; i < 4; i++) res.write(chunk);
      res.end(chunk); // 1,25 MB
    }),
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const port = (server.address() as AddressInfo).port;
  await fetch(`http://127.0.0.1:${port}/dump`, { headers: { 'x-user': 'conta-9' } }).then((r) => r.arrayBuffer()).catch(() => {});
  await new Promise((r) => setTimeout(r, 50));
  const alert = events.find((e) => e.type === 'threat.volume');
  assert.ok(alert, 'volume real foi contado');
  assert.equal(alert.detail.identity, 'conta-9');
});
