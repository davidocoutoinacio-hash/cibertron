/**
 * Várias instâncias atrás de um balanceador. Sem estado compartilhado, o atacante que cai em
 * instâncias diferentes divide a própria pontuação por N. Com ele, as instâncias somam o que veem.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createMemoryHub, createShieldEngine, redisAclCommand, redisSecurityIssues, redisStore,
  type RequestMeta, type SecurityEvent, type SharedStore,
} from '../src/index.ts';

const SECRET = 'segredo-compartilhado';
const BROWSER = {
  'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36',
  accept: 'text/html', 'accept-language': 'pt-BR',
};
const meta = (ip: string, url: string, headers: Record<string, string> = BROWSER, extra: Partial<RequestMeta> = {}): RequestMeta => ({
  ip, method: 'GET', url, header: (n) => headers[n.toLowerCase()], ...extra,
});

type Engine = ReturnType<typeof createShieldEngine>;

function cluster(n: number, extra: Parameters<typeof createShieldEngine>[0] = {}, opts: { shared?: boolean } = {}) {
  const hub = createMemoryHub();
  let t = 1_700_000_000_000;
  const events: SecurityEvent[] = [];
  const make = (secret = SECRET, store: SharedStore = hub.store()) =>
    createShieldEngine({
      secret, now: () => t, jitter: false, ...extra,
      ...(opts.shared === false ? {} : { shared: store, sharedOptions: { flushMs: 60_000 } }),
      onEvent: (e) => events.push(e),
    });
  const engines: Engine[] = Array.from({ length: n }, () => make());
  let next = 0;
  /** Sincroniza: cada instância envia o pendente e o hub entrega. */
  const sync = async () => {
    await Promise.all(engines.map((e) => e.shared?.flush()));
    await hub.drain();
  };
  /** Requisição pelo "balanceador" (rodízio), com a aplicação respondendo `status`. */
  const visit = async (m: RequestMeta, status = 404, bytes?: { out?: number; in?: number }) => {
    const engine = engines[next++ % engines.length]!;
    const d = engine.before(m);
    if (d.action === 'allow') engine.after(m, status, undefined, bytes);
    await sync();
    return d;
  };
  return {
    hub, engines, events, make, sync, visit,
    advance: (ms: number) => (t += ms),
    find: (type: string) => events.filter((e) => e.type === type),
    close: () => Promise.all(engines.map((e) => e.shared?.close())),
  };
}

const PROBES = ['/adm', '/admin', '/administrator', '/painel', '/backup', '/old', '/dev', '/config', '/db', '/sistema', '/private', '/root'];

async function probesUntilCaught(c: ReturnType<typeof cluster>, ip: string): Promise<number> {
  for (let i = 0; i < PROBES.length; i++) {
    const d = await c.visit(meta(ip, PROBES[i]!));
    if (d.action !== 'allow') return i;
  }
  return Infinity;
}

test('varredura em rodízio por 3 instâncias: pega tão rápido quanto uma instância só', async () => {
  const single = cluster(1, {}, { shared: false });
  const alone = await probesUntilCaught(single, '203.0.113.10');

  const split = cluster(3, {}, { shared: false });
  const withoutSharing = await probesUntilCaught(split, '203.0.113.10');

  // uma instância com replicação não pode contar duas vezes o que ela mesma publicou
  const echo = cluster(1);
  assert.equal(await probesUntilCaught(echo, '203.0.113.10'), alone, 'sem eco: nem mais cedo, nem mais tarde');
  await echo.close();

  const shared = cluster(3);
  const withSharing = await probesUntilCaught(shared, '203.0.113.10');
  await shared.close();

  assert.ok(withoutSharing > alone, `sem compartilhar, demora mais (${withoutSharing} > ${alone})`);
  assert.ok(withSharing <= alone + 1, `compartilhando, ${withSharing} ≈ ${alone}`);
  // depois de pego, todas as instâncias respondem com o mundo falso
  for (const e of shared.engines) assert.notEqual(e.before(meta('203.0.113.10', '/qualquer')).action, 'allow');
});

test('quarentena e liberação valem em todas as instâncias', async () => {
  const c = cluster(3);
  const [a, b, d] = c.engines as [Engine, Engine, Engine];
  a.block('198.51.100.7', 'manual');
  await c.sync();
  assert.notEqual(b.before(meta('198.51.100.7', '/')).action, 'allow');
  assert.notEqual(d.before(meta('198.51.100.7', '/')).action, 'allow');
  b.release('198.51.100.7');
  await c.sync();
  assert.equal(a.before(meta('198.51.100.7', '/')).action, 'allow');
  assert.equal(d.before(meta('198.51.100.7', '/')).action, 'allow');
  await c.close();
});

test('isca entregue por uma instância e usada em outra liga ao atacante que a recebeu', async () => {
  const c = cluster(3);
  const [a, b, d] = c.engines as [Engine, Engine, Engine];
  const env = a.before(meta('203.0.113.20', '/.env'));
  const password = /_PASS(?:WORD)?=(\S+)/.exec(String(env.action !== 'allow' && env.body))![1]!;
  await c.sync();
  // mesmo cliente, outra instância: o mesmo .env (sem pista de que é falso)
  const again = b.before(meta('203.0.113.20', '/.env'));
  assert.equal(String(again.action !== 'allow' && again.body), String(env.action !== 'allow' && env.body));
  // outro IP usa a senha em outra instância
  b.before(meta('192.0.2.99', '/login', { ...BROWSER, authorization: `Basic ${Buffer.from(`admin:${password}`).toString('base64')}` }));
  const used = c.find('honeytoken.used')[0]!;
  assert.equal(used.detail.issuedTo, '203.0.113.20');
  await c.sync();
  assert.notEqual(d.before(meta('192.0.2.99', '/')).action, 'allow', 'quem usou está em quarentena em todas');
  const row = d.report().find((r) => r.ip === '192.0.2.99' || r.linkedClients.includes('192.0.2.99'));
  assert.ok(!row || row.quarantinedUntil);
  await c.close();
});

test('instância nova ou reiniciada carrega o estado gravado; o expirado é apagado', async () => {
  const c = cluster(1);
  c.engines[0]!.block('198.51.100.8', 'manual', 60 * 60_000);
  c.engines[0]!.block('198.51.100.9', 'manual', 60_000);
  c.engines[0]!.block('198.51.100.10', 'manual', 60 * 60_000);
  c.advance(1_000);
  c.engines[0]!.release('198.51.100.10'); // liberado depois: a ordem importa
  await c.sync();
  c.advance(2 * 60_000);
  const fresh = c.make();
  await fresh.shared!.ready;
  assert.notEqual(fresh.before(meta('198.51.100.8', '/')).action, 'allow');
  assert.equal(fresh.before(meta('198.51.100.9', '/')).action, 'allow');
  assert.equal(fresh.before(meta('198.51.100.10', '/')).action, 'allow', 'liberação aplicada depois da quarentena');
  assert.ok(![...c.hub.state.keys()].some((k) => k.includes('198.51.100.9')), 'expirado removido do Redis');
  await fresh.shared!.close();
  await c.close();
});

test('mensagem forjada, adulterada ou repetida não tem efeito', async () => {
  const c = cluster(2);
  const [a, b] = c.engines as [Engine, Engine];
  // instância com outro segredo (quem escreve no Redis sem conhecer o segredo)
  const intruder = c.make('outro-segredo');
  intruder.block('192.0.2.50', 'forjado');
  await intruder.shared!.flush();
  await c.hub.drain();
  assert.equal(a.before(meta('192.0.2.50', '/')).action, 'allow');

  // captura uma mensagem legítima
  const captured: string[] = [];
  const spy = c.hub.store();
  await spy.subscribe((m) => captured.push(m));
  a.block('192.0.2.51', 'manual');
  await c.sync();
  const legit = captured.at(-1)!;
  // adulterada: troca um caractere do corpo
  c.hub.inject(legit.slice(0, 10) + (legit[10] === 'A' ? 'B' : 'A') + legit.slice(11));
  // repetida depois da liberação: ignorada (já vista)
  b.release('192.0.2.51');
  await c.sync();
  c.hub.inject(legit);
  assert.equal(b.before(meta('192.0.2.51', '/')).action, 'allow');
  assert.equal(a.before(meta('192.0.2.51', '/')).action, 'allow');
  // antiga demais, para quem nunca a viu
  c.advance(10 * 60_000);
  const late = c.make();
  await late.shared!.ready;
  late.release('192.0.2.51');
  c.hub.inject(legit);
  assert.equal(late.before(meta('192.0.2.51', '/')).action, 'allow');
  await Promise.all([intruder.shared!.close(), late.shared!.close(), spy.close?.()]);
  await c.close();
});

test('atacante cuidadoso espalhado por instâncias: a anomalia soma tudo', async () => {
  const opts = { anomaly: { baseline: 2 } };
  const run = async (shared: boolean) => {
    const c = cluster(3, opts, { shared });
    // para no primeiro alerta: as outras instâncias ainda não viram nada local depois dele
    for (let i = 0; i < 60 && c.find('threat.anomaly').length === 0; i++) {
      await c.visit(meta(`10.${i}.0.1`, `/pagina-${i}`));
    }
    const result = {
      alerts: c.find('threat.anomaly').length,
      challengeEverywhere: c.engines.every((e) => e.status().challenge === 'active'),
    };
    await c.close();
    return result;
  };
  const without = await run(false);
  assert.equal(without.alerts, 0, 'sem compartilhar: 20 por instância, abaixo do mínimo');
  const withShared = await run(true);
  assert.ok(withShared.alerts >= 1);
  assert.ok(withShared.challengeEverywhere, 'prova de trabalho ligada em todas as instâncias');
});

test('vazamento por uma conta espalhado por instâncias: o volume é somado e a conta cortada em todas', async () => {
  const c = cluster(3, { volume: { warmupWindows: 0, minBytesOut: 10e6, respond: 'quarantine' } });
  const user = (ip: string) =>
    meta(ip, '/api/export', { ...BROWSER, cookie: 'sid=1' }, { authenticated: true, identity: 'conta-42' });
  let cut = -1;
  for (let i = 0; i < 9 && cut < 0; i++) {
    const d = await c.visit(user('203.0.113.60'), 200, { out: 4e6 });
    if (d.action !== 'allow') cut = i;
  }
  assert.ok(cut >= 0 && cut <= 4, `cortada na requisição ${cut} (sem compartilhar, só depois da 9ª)`);
  for (const e of c.engines) assert.equal(e.before(user('198.51.100.1')).action, 'block');
  // outra conta, mesmo IP: segue
  assert.equal(c.engines[0]!.before(meta('203.0.113.60', '/api/export', { ...BROWSER, cookie: 'sid=2' }, { authenticated: true, identity: 'conta-7' })).action, 'allow');
  await c.close();
});

test('Redis fora do ar: o escudo segue decidindo em memória e avisa', async () => {
  const c = cluster(2);
  c.hub.setDown(true);
  const caught = await probesUntilCaught(c, '203.0.113.70');
  assert.ok(Number.isFinite(caught), 'continua pegando, só que por instância');
  assert.ok(c.find('shared.error').length >= 1);
  c.hub.setDown(false);
  c.engines[0]!.block('203.0.113.71');
  await c.sync();
  assert.notEqual(c.engines[1]!.before(meta('203.0.113.71', '/')).action, 'allow', 'volta a replicar');
  await c.close();
});

test('exige secret explícito com shared', () => {
  assert.throws(() => createShieldEngine({ shared: createMemoryHub().store() }), /secret/);
});

test('redisStore fala com node-redis e com ioredis', async () => {
  const calls: string[] = [];
  const nodeRedis = {
    publish: async (ch: string, m: string) => calls.push(`publish ${ch} ${m}`),
    subscribe: async (ch: string, fn: (m: string) => void) => { calls.push(`subscribe ${ch}`); fn('msg'); },
    hSet: async (k: string, f: string, v: string) => calls.push(`hSet ${k} ${f} ${v}`),
    hGetAll: async (k: string) => { calls.push(`hGetAll ${k}`); return { a: '1' }; },
    hDel: async (k: string, f: string[]) => calls.push(`hDel ${k} ${f.join(',')}`),
  };
  const got: string[] = [];
  const s1 = redisStore({ client: nodeRedis, subscriber: nodeRedis, namespace: 'loja' });
  await s1.publish('x');
  await s1.subscribe((m) => got.push(m));
  await s1.save('q:1', 'v');
  assert.deepEqual(await s1.load(), [['a', '1']]);
  await s1.remove(['q:1', 'q:2']);
  assert.deepEqual(calls, ['publish loja:events x', 'subscribe loja:events', 'hSet loja:state q:1 v', 'hGetAll loja:state', 'hDel loja:state q:1,q:2']);

  calls.length = 0;
  let handler: ((ch: string, m: string) => void) | undefined;
  const io = {
    publish: async (ch: string, m: string) => calls.push(`publish ${ch} ${m}`),
    subscribe: async (ch: string) => calls.push(`subscribe ${ch}`),
    on: (ev: string, fn: (ch: string, m: string) => void) => { if (ev === 'message') handler = fn; },
    hset: async (k: string, f: string, v: string) => calls.push(`hset ${k} ${f} ${v}`),
    hgetall: async () => ({ b: '2' }),
    hdel: async (k: string, ...f: string[]) => calls.push(`hdel ${k} ${f.join(',')}`),
  };
  const s2 = redisStore({ client: io, subscriber: io });
  await s2.subscribe((m) => got.push(m));
  handler!('outro-canal', 'ignorar');
  handler!('cibertron:events', 'ok');
  await s2.save('f', 'v');
  await s2.remove(['f']);
  assert.deepEqual(await s2.load(), [['b', '2']]);
  assert.deepEqual(got, ['msg', 'ok']);
  assert.deepEqual(calls, ['subscribe cibertron:events', 'hset cibertron:state f v', 'hdel cibertron:state f']);
});

test('quem lê o Redis (ou escuta o canal) não vê IPs, contas, iscas nem motivos', async () => {
  const c = cluster(2, { volume: { warmupWindows: 0 }, idEnumeration: {} });
  const heard: string[] = [];
  const spy = c.hub.store();
  await spy.subscribe((m) => heard.push(m));
  const [a] = c.engines as [Engine];
  const env = a.before(meta('203.0.113.80', '/.env'));
  const password = /_PASS(?:WORD)?=(\S+)/.exec(String(env.action !== 'allow' && env.body))![1]!;
  a.block('198.51.100.81', 'motivo-secreto');
  const user = meta('198.51.100.82', '/api/pedidos/1001', { ...BROWSER, cookie: 's=1' }, { authenticated: true, identity: 'maria@empresa.example' });
  a.after(user, 200, false, { out: 1_000 });
  await c.sync();
  const raw = [...c.hub.state.keys(), ...c.hub.state.values(), ...heard];
  // o espião também decodifica (base64 não é proteção)
  const decoded = raw.map((x) => Buffer.from(x.replace(/^(v2|f)\./, ''), 'base64url').toString('latin1'));
  const everything = [...raw, ...decoded].join('\n');
  assert.ok(heard.length > 0 && c.hub.state.size > 0);
  for (const secret of ['203.0.113.80', '198.51.100.81', '198.51.100.82', 'maria@empresa.example', password, 'motivo-secreto', '/api/pedidos']) {
    assert.ok(!everything.includes(secret), `"${secret}" não pode aparecer`);
  }
  await spy.close?.();
  await c.close();
});

test('registros que não decifram (outro segredo, adulterados) são apagados e avisados', async () => {
  const c = cluster(1);
  c.engines[0]!.block('198.51.100.90');
  await c.sync();
  c.hub.state.set('f.lixo', 'v2.AAAA');
  c.hub.state.set('q:203.0.113.1', '{"k":"q"}'); // texto puro de quem escreve no Redis sem o segredo
  const outsider = c.make('outro-segredo');
  await outsider.shared!.ready;
  assert.equal(outsider.before(meta('198.51.100.90', '/')).action, 'allow', 'sem o segredo, não lê nada');
  assert.ok(c.find('shared.invalid').length >= 1);
  assert.equal(c.hub.state.size, 0, 'tudo que não decifrava com o segredo dele foi apagado');
  await outsider.shared!.close();
  await c.close();
});

test('conexão Redis insegura é apontada; requireSecure recusa', () => {
  const node = (url: string, extra: object = {}) => ({ options: { url, socket: { host: new URL(url).hostname, tls: url.startsWith('rediss:') }, ...extra }, hSet() {} });
  const io = (o: object) => ({ options: o, hset() {} });
  assert.deepEqual(redisSecurityIssues(node('rediss://u:p@redis.prod.internal:6380', { password: 'p' })), []);
  assert.deepEqual(redisSecurityIssues(node('redis://127.0.0.1:6379', { password: 'p' })), [], 'local sem TLS é aceitável');
  assert.deepEqual(redisSecurityIssues(io({ host: 'redis.prod', tls: {}, password: 'p' })), []);
  const plain = redisSecurityIssues(node('redis://redis.prod.internal:6379'));
  assert.equal(plain.length, 2);
  assert.match(plain.join(), /sem-senha/);
  assert.match(plain.join(), /sem-tls/);
  assert.match(redisSecurityIssues(io({ host: '127.0.0.1', password: null })).join(), /sem-senha/);

  const insecure = node('redis://redis.prod.internal:6379');
  assert.throws(() => redisStore({ client: insecure, subscriber: insecure, requireSecure: true }), /insegura.*sem-senha.*sem-tls/);
  const events: SecurityEvent[] = [];
  createShieldEngine({ secret: 's', shared: redisStore({ client: insecure, subscriber: insecure }), onEvent: (e) => events.push(e) })
    .shared!.close();
  assert.match(String(events.find((e) => e.type === 'shared.insecure')?.detail.issues), /sem-senha/);
});

test('ACL recomendada: só as chaves e o canal do namespace, sem comandos perigosos', () => {
  const acl = redisAclCommand('loja-prod', 'escudo', 'S3nh@');
  assert.match(acl, /^ACL SETUSER escudo reset on >S3nh@ ~loja-prod:\* resetchannels &loja-prod:events -@all /);
  for (const dangerous of ['+@all', '+keys', '+get', '+set', '+del', '+flushall', '+config', '+eval', '+info', 'allkeys', 'allchannels']) {
    assert.ok(!acl.split(' ').includes(dangerous), `sem ${dangerous}`);
  }
});

test('adulteração precisa (bit-flipping no texto cifrado) é rejeitada pela autenticação', async () => {
  const hub = createMemoryHub();
  const make = (instanceId: string) => createShieldEngine({ secret: SECRET, shared: hub.store(), sharedOptions: { instanceId, flushMs: 60_000 } });
  const a = make('inst-a');
  const b = make('inst-b');
  const heard: string[] = [];
  const spy = hub.store();
  await spy.subscribe((m) => heard.push(m));
  const sync = async () => {
    await Promise.all([a.shared!.flush(), b.shared!.flush()]);
    await hub.drain();
  };
  a.block('192.0.2.77', 'manual');
  await sync();
  const legit = heard.at(-1)!;
  b.release('192.0.2.77');
  await sync();
  assert.equal(b.before(meta('192.0.2.77', '/')).action, 'allow');
  // o atacante conhece o formato: troca um bit do nonce (posição previsível) para driblar o anti-replay
  const raw = Buffer.from(legit.slice(3), 'base64url');
  const nonceOffset = 28 + Buffer.byteLength('{"v":2,"i":"inst-a","n":"');
  raw[nonceOffset]! ^= 0x01;
  hub.inject(`v2.${raw.toString('base64url')}`);
  assert.equal(b.before(meta('192.0.2.77', '/')).action, 'allow', 'mensagem adulterada não reaplica a quarentena');
  await Promise.all([a.shared!.close(), b.shared!.close(), spy.close?.()]);
});
