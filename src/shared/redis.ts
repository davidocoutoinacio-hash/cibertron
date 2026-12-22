import type { SharedStore } from './protocol.ts';

// biome-ignore lint/suspicious/noExplicitAny: aceita node-redis e ioredis sem depender dos tipos deles
type AnyClient = any;

export interface RedisStoreOptions {
  /** Cliente conectado (`redis` v4+ ou `ioredis`). Usado para publicar e gravar. */
  client: AnyClient;
  /** Segundo cliente, só para assinar (um cliente em modo subscribe não executa outros comandos). */
  subscriber: AnyClient;
  /** Prefixo das chaves. Use um por site/ambiente. Padrão `cibertron`. */
  namespace?: string;
  /**
   * Recusa conexão insegura (sem senha, ou sem TLS para um host que não seja a própria máquina).
   * Padrão false: só avisa com o evento `shared.insecure`. Recomendado true em produção.
   */
  requireSecure?: boolean;
}

const LOOPBACK = /^(localhost|127\.\d+\.\d+\.\d+|::1|\[::1\])$/i;

/** Lê host, TLS e credencial das opções do cliente (node-redis ou ioredis). */
function connectionOf(client: AnyClient): { host?: string; tls: boolean; auth: boolean; socketPath: boolean } {
  const o = client?.options ?? {};
  const url = typeof o.url === 'string' ? o.url : undefined;
  let parsed: URL | undefined;
  try {
    parsed = url ? new URL(url) : undefined;
  } catch {
    parsed = undefined;
  }
  const host = o.socket?.host ?? o.host ?? parsed?.hostname;
  const tls = Boolean(o.socket?.tls || o.tls || parsed?.protocol === 'rediss:');
  const auth = Boolean(o.password || o.credentialsProvider || parsed?.password);
  const socketPath = Boolean(o.socket?.path || o.path);
  return { host, tls, auth, socketPath };
}

/** Problemas de segurança da conexão de um cliente Redis. */
export function redisSecurityIssues(client: AnyClient): string[] {
  const c = connectionOf(client);
  const issues: string[] = [];
  if (!c.auth) issues.push('sem-senha: qualquer um que alcance o Redis lê e apaga o estado do escudo');
  const local = c.socketPath || (c.host !== undefined && LOOPBACK.test(c.host));
  if (!c.tls && !local) issues.push(`sem-tls: tráfego em claro até ${c.host ?? 'o servidor'}`);
  return issues;
}

/**
 * Comando ACL de privilégio mínimo para o usuário do escudo: só as chaves e o canal do
 * namespace, só os comandos que o escudo usa. Rode uma vez como administrador:
 * `redis-cli ACL SETUSER ...` (ou cole no seu provedor gerenciado).
 */
export function redisAclCommand(namespace = 'cibertron', user = 'cibertron', password = '<SENHA-FORTE>'): string {
  return [
    'ACL SETUSER', user, 'reset', 'on', `>${password}`,
    `~${namespace}:*`, 'resetchannels', `&${namespace}:events`,
    // dados: só estes cinco. Os demais não tocam dados; servem a opções comuns dos clientes
    // (select de banco, nome da conexão, RESP3, health check) e ao encerramento.
    '-@all', '+publish', '+subscribe', '+hset', '+hgetall', '+hdel',
    '+unsubscribe', '+ping', '+hello', '+auth', '+client|setname', '+client|setinfo', '+select', '+quit',
  ].join(' ');
}

/**
 * Adaptador Redis sem dependência: funciona com o cliente que você já usa.
 *
 * ```ts
 * // redis (node-redis)
 * const client = createClient({ url });  await client.connect();
 * const subscriber = client.duplicate(); await subscriber.connect();
 * // ioredis
 * const client = new Redis(url); const subscriber = new Redis(url);
 *
 * createHttpShield({ secret, shared: redisStore({ client, subscriber }) });
 * ```
 */
export function redisStore(options: RedisStoreOptions): SharedStore {
  const { client, subscriber, namespace = 'cibertron', requireSecure = false } = options;
  const issues = [...new Set([...redisSecurityIssues(client), ...redisSecurityIssues(subscriber)])];
  if (requireSecure && issues.length) {
    throw new Error(`cibertron: conexão Redis insegura (${issues.map((i) => i.split(':')[0]).join(', ')})`);
  }
  const channel = `${namespace}:events`;
  const hash = `${namespace}:state`;
  // node-redis usa nomes camelCase (hSet); ioredis usa minúsculas (hset)
  const nodeRedis = typeof client.hSet === 'function';

  return {
    security: () => issues,
    publish: (message) => client.publish(channel, message),
    async subscribe(onMessage) {
      if (typeof subscriber.hSet === 'function' || typeof subscriber.pSubscribe === 'function') {
        await subscriber.subscribe(channel, (message: unknown) => onMessage(String(message)));
      } else {
        subscriber.on('message', (ch: string, message: string) => {
          if (ch === channel) onMessage(message);
        });
        await subscriber.subscribe(channel);
      }
    },
    save: (field, value) => (nodeRedis ? client.hSet(hash, field, value) : client.hset(hash, field, value)),
    async load() {
      const all = nodeRedis ? await client.hGetAll(hash) : await client.hgetall(hash);
      const entries = all instanceof Map ? [...all.entries()] : Object.entries(all ?? {});
      return entries.map(([k, v]) => [String(k), String(v)] as [string, string]);
    },
    remove: (fields) => (fields.length === 0 ? Promise.resolve(0)
      : nodeRedis ? client.hDel(hash, fields) : client.hdel(hash, ...fields)),
  };
}
