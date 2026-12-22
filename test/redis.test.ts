/**
 * Integração com um Redis de verdade, protegido como em produção: senha no usuário padrão e um
 * usuário do escudo com a ACL de privilégio mínimo de `redisAclCommand`. Testa os dois clientes
 * populares (redis e ioredis). Sobe um redis-server temporário; sem redis-server, é pulado.
 */
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { test } from 'node:test';
import { Redis } from 'ioredis';
import { createClient } from 'redis';
import { createShieldEngine, redisAclCommand, redisStore, type RequestMeta } from '../src/index.ts';

const hasRedis = spawnSync('redis-server', ['--version']).status === 0;
const meta = (ip: string, url: string): RequestMeta => ({
  ip, method: 'GET', url, header: (n) => ({ 'user-agent': 'Mozilla/5.0', accept: 'text/html', 'accept-language': 'pt-BR' } as Record<string, string>)[n],
});

async function freePort(): Promise<number> {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = (server.address() as { port: number }).port;
  server.close();
  return port;
}

const until = async (check: () => boolean | Promise<boolean>, ms = 3_000) => {
  const start = Date.now();
  while (!(await check())) {
    if (Date.now() - start > ms) return false;
    await new Promise((r) => setTimeout(r, 20));
  }
  return true;
};

test('Redis real protegido: ACL mínima, cifrado, replicado entre redis e ioredis', { skip: !hasRedis && 'redis-server não instalado' }, async (t) => {
  const port = await freePort();
  const admin = 'senha-admin-teste';
  const server = spawn('redis-server', ['--port', String(port), '--bind', '127.0.0.1', '--requirepass', admin, '--save', '', '--appendonly', 'no'], { stdio: 'ignore' });
  const cli = (...args: string[]) =>
    spawnSync('redis-cli', ['-p', String(port), '--no-auth-warning', '-a', admin, ...args]).stdout?.toString().trim() ?? '';
  if (!(await until(() => cli('ping') === 'PONG', 5_000))) {
    server.kill();
    throw new Error('redis-server não subiu');
  }

  // usuário do escudo com privilégio mínimo, exatamente o comando que a biblioteca recomenda
  const namespace = `loja-${port}`;
  const userPassword = 'senha-do-escudo-teste';
  const acl = redisAclCommand(namespace, 'escudo', userPassword).split(' ');
  assert.equal(cli(...acl), 'OK');
  const url = `redis://escudo:${userPassword}@127.0.0.1:${port}`;

  // sem reconexão infinita: se o servidor cair, o teste falha em vez de travar
  const io = () => new Redis(url, { retryStrategy: () => null, maxRetriesPerRequest: 1 });
  const opened: Array<{ shared?: { close(): Promise<unknown> } }> = [];
  const ioClients: Redis[] = [];
  const nodeClient = createClient({ url, socket: { reconnectStrategy: false } });
  const nodeSub = nodeClient.duplicate();
  // um único hook, na ordem certa: escudos, clientes e, por último, o servidor
  t.after(async () => {
    for (const e of opened) await e.shared?.close().catch(() => {});
    await nodeSub.close().catch(() => {});
    await nodeClient.close().catch(() => {});
    for (const c of ioClients) c.disconnect();
    server.kill();
  });
  await nodeClient.connect();
  await nodeSub.connect();
  const ioClient = io();
  const ioSub = io();
  ioClients.push(ioClient, ioSub);

  // a ACL realmente restringe: o usuário do escudo não lê outras chaves nem roda comandos administrativos
  cli('set', 'dados:clientes', 'segredo-da-aplicacao');
  await assert.rejects(nodeClient.get('dados:clientes'), /NOPERM/);
  await assert.rejects(nodeClient.sendCommand(['FLUSHALL']), /NOPERM/);
  await assert.rejects(nodeClient.sendCommand(['CONFIG', 'GET', 'requirepass']), /NOPERM/);

  const events: string[] = [];
  const shield = (client: unknown, subscriber: unknown) => {
    const e = createShieldEngine({
      secret: 's', shared: redisStore({ client, subscriber, namespace, requireSecure: true }), sharedOptions: { flushMs: 20 },
      onEvent: (ev) => events.push(`${ev.type} ${ev.detail.issuedTo ?? ''}`),
    });
    opened.push(e);
    return e;
  };
  const a = shield(nodeClient, nodeSub);
  const b = shield(ioClient, ioSub);
  await Promise.all([a.shared!.ready, b.shared!.ready]);
  assert.ok(!events.some((e) => e.startsWith('shared.')), events.join('\n'));

  a.block('203.0.113.90', 'manual');
  assert.ok(await until(() => b.before(meta('203.0.113.90', '/')).action !== 'allow'), 'A (node-redis) → B (ioredis)');

  // isca emitida em B, usada contra uma instância nova
  const env = b.before(meta('203.0.113.91', '/.env'));
  const password = /_PASS(?:WORD)?=(\S+)/.exec(String(env.action !== 'allow' && env.body))![1]!;
  await b.shared!.flush();
  const sub3 = io();
  ioClients.push(sub3);
  await until(async () => Object.keys(await nodeClient.hGetAll(`${namespace}:state`)).length >= 2);
  const c = shield(ioClient, sub3);
  await c.shared!.ready;
  assert.notEqual(c.before(meta('203.0.113.90', '/')).action, 'allow', 'quarentena carregada do Redis');
  c.inspectCredential(meta('192.0.2.5', '/login'), password);
  assert.ok(events.includes('honeytoken.used 203.0.113.91'), events.join('\n'));

  // quem lê o Redis (até o administrador) não vê IPs, iscas nem motivos
  const stored = await nodeClient.hGetAll(`${namespace}:state`);
  const dump = JSON.stringify(stored);
  for (const secret of ['203.0.113.90', '203.0.113.91', password, 'manual', '.env']) {
    assert.ok(!dump.includes(secret), `"${secret}" não aparece no Redis`);
  }
  for (const [field, value] of Object.entries(stored)) {
    assert.match(field, /^f\.[A-Za-z0-9_-]{27}$/);
    assert.match(String(value), /^v2\.[A-Za-z0-9_-]+$/);
  }
});
