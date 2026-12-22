import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

/**
 * Estado compartilhado entre instâncias (vários processos, servidores ou containers).
 *
 * O escudo NÃO consulta o Redis a cada requisição: isso acrescentaria latência e faria do Redis
 * um ponto de falha. Cada instância decide sozinha, em memória, e as instâncias trocam FATOS:
 * pontos de suspeita, quarentenas, ligações entre IPs, iscas emitidas, alertas. As mensagens saem
 * em lote a cada `flushMs` (padrão 200 ms) por pub/sub, e os fatos duradouros (quarentenas,
 * ligações, iscas) também ficam gravados num hash, para instâncias novas ou reiniciadas.
 *
 * Tudo que vai para o Redis é CIFRADO e autenticado (AES-256-GCM, chave derivada do `secret`):
 * quem lê o Redis não vê IPs, contas nem iscas, e quem escreve nele sem o segredo não consegue
 * colocar ninguém em quarentena nem liberar um atacante. Os nomes dos campos gravados são
 * pseudônimos (HMAC). Mensagens repetidas (replay) e antigas são descartadas; registros que não
 * decifram são apagados.
 *
 * Se o Redis cair, o escudo continua funcionando em memória e avisa com `shared.error`.
 */
export interface SharedStore {
  /** Publica para todas as instâncias (inclusive a própria, que ignora as suas). */
  publish(message: string): Promise<unknown>;
  /** Assina as mensagens das outras instâncias. */
  subscribe(onMessage: (message: string) => void): Promise<unknown>;
  /** Grava um fato duradouro. */
  save(field: string, value: string): Promise<unknown>;
  /** Lê todos os fatos duradouros. */
  load(): Promise<Array<[string, string]>>;
  /** Apaga fatos (expirados ou revogados). */
  remove(fields: string[]): Promise<unknown>;
  close?(): Promise<unknown>;
  /** Problemas de segurança da conexão (ex.: sem senha, sem TLS). Vazio = ok. */
  security?(): string[];
}

/** Operação replicada. Campos curtos: vão pela rede em lote. */
export type SharedOp =
  | { k: 'sig'; c: string; p: number }
  | { k: 'grp'; g: string; p: number }
  | { k: 'gc'; g: string; c: string }
  | { k: 'gp'; h: number; c: string }
  | { k: 'miss'; h: number; c: string }
  | { k: 'vol'; id: string; o: number; i: number }
  | { k: 'ide'; id: string; u: string }
  | { k: 'q'; c: string; r: string; ce: boolean; s: 'all' | 'cross-site'; st: boolean; u: number }
  | { k: 'qa'; id: string; r: string; u: number }
  | { k: 'rel'; c: string; u: number }
  | { k: 'rela'; id: string; u: number }
  | { k: 'link'; a: string; b: string; u: number }
  | { k: 'lock'; u: number }
  | { k: 'chal'; u: number }
  | { k: 'ai'; c: string; u: number }
  | { k: 'tok'; id: string; kind: string; c: string; path: string; at: number; u: number }
  | { k: 'tu'; id: string; c: string; u: number }
  | { k: 'pt'; t: string; pub: boolean; u: number }
  | { k: 'pp'; p: string; u: number };

export interface ReplicatorOptions {
  store: SharedStore;
  secret: string;
  /** Identificador desta instância. Padrão: aleatório. */
  instanceId?: string;
  /** Intervalo do envio em lote. Padrão 200 ms. */
  flushMs?: number;
  /** Máximo de fatos duradouros gravados por minuto (protege o Redis sob ataque). Padrão 1.000. */
  persistPerMinute?: number;
  /** Mensagens mais antigas que isto são descartadas (relógios e replay). Padrão 5 min. */
  maxAgeMs?: number;
  apply: (op: SharedOp) => void;
  onError?: (stage: string, error: unknown) => void;
  onDropped?: (count: number) => void;
  /** Registros gravados que não decifraram (segredo diferente ou adulteração) e foram apagados. */
  onInvalid?: (count: number) => void;
  /** Máximo de registros lidos do hash por carga. Padrão 200.000. */
  maxLoad?: number;
  now?: () => number;
}

const MAX_OPS_PER_MESSAGE = 5_000;
const MAX_OUTBOX = 20_000;
const MAX_MESSAGE = 4 * 1024 * 1024;

const str = (v: unknown, max = 256) => typeof v === 'string' && v.length > 0 && v.length <= max;
const num = (v: unknown) => typeof v === 'number' && Number.isFinite(v);

/** Confere a forma da operação (mensagem assinada, mas confiar não custa validar). */
export function validOp(op: unknown): op is SharedOp {
  if (!op || typeof op !== 'object') return false;
  const o = op as Record<string, unknown>;
  switch (o.k) {
    case 'sig': return str(o.c) && num(o.p);
    case 'grp': return str(o.g, 512) && num(o.p);
    case 'gc': return str(o.g, 512) && str(o.c);
    case 'gp': case 'miss': return num(o.h) && str(o.c);
    case 'vol': return str(o.id) && num(o.o) && num(o.i);
    case 'ide': return str(o.id) && str(o.u, 2_048);
    case 'q': return str(o.c) && typeof o.r === 'string' && typeof o.ce === 'boolean'
      && (o.s === 'all' || o.s === 'cross-site') && typeof o.st === 'boolean' && num(o.u);
    case 'qa': return str(o.id) && typeof o.r === 'string' && num(o.u);
    case 'rel': return str(o.c) && num(o.u);
    case 'rela': return str(o.id) && num(o.u);
    case 'link': return str(o.a) && str(o.b) && num(o.u);
    case 'lock': case 'chal': return num(o.u);
    case 'ai': return str(o.c) && num(o.u);
    case 'tok': return str(o.id, 128) && str(o.kind, 16) && str(o.c) && typeof o.path === 'string' && num(o.at) && num(o.u);
    case 'tu': return str(o.id, 128) && str(o.c) && num(o.u);
    case 'pt': return str(o.t, 512) && typeof o.pub === 'boolean' && num(o.u);
    case 'pp': return str(o.p, 512) && num(o.u);
    default: return false;
  }
}

export function createReplicator(options: ReplicatorOptions) {
  const {
    store, apply, onError, onDropped, onInvalid, now = Date.now, flushMs = 200, persistPerMinute = 1_000,
    maxAgeMs = 5 * 60_000, maxLoad = 200_000,
  } = options;
  const instanceId = (options.instanceId ?? randomBytes(6).toString('hex')).slice(0, 64);
  const derive = (label: string) => createHmac('sha256', options.secret).update(`cibertron:shared:v2:${label}`).digest();
  const encKey = derive('enc');
  const fieldKey = derive('field');
  const AAD = Buffer.from('cibertron-shared-v2');

  /** Nome do campo gravado: pseudônimo estável (o mesmo fato sobrescreve o mesmo campo). */
  const fieldName = (fact: string) => `f.${createHmac('sha256', fieldKey).update(fact).digest('base64url').slice(0, 27)}`;

  /** Cifra e autentica: `v2.` + base64url(iv | tag | texto cifrado). */
  function seal(ops: SharedOp[]): string {
    const plain = Buffer.from(JSON.stringify({ v: 2, i: instanceId, n: randomBytes(9).toString('base64url'), t: now(), ops }));
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', encKey, iv);
    cipher.setAAD(AAD);
    const body = Buffer.concat([cipher.update(plain), cipher.final()]);
    return `v2.${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url')}`;
  }

  function open(message: string): { i: string; n: string; t: number; ops: unknown[] } | undefined {
    if (typeof message !== 'string' || message.length > MAX_MESSAGE || !message.startsWith('v2.')) return undefined;
    try {
      const raw = Buffer.from(message.slice(3), 'base64url');
      if (raw.length < 29) return undefined;
      const decipher = createDecipheriv('aes-256-gcm', encKey, raw.subarray(0, 12));
      decipher.setAAD(AAD);
      decipher.setAuthTag(raw.subarray(12, 28));
      const plain = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]); // falha se adulterado
      const env = JSON.parse(plain.toString('utf8'));
      if (env?.v !== 2 || typeof env.i !== 'string' || typeof env.n !== 'string' || !num(env.t) || !Array.isArray(env.ops)) {
        return undefined;
      }
      return env;
    } catch {
      return undefined;
    }
  }

  // ---- envio em lote, com agregação dos contadores
  let outbox: SharedOp[] = [];
  let points = new Map<string, number>();
  let groupPoints = new Map<string, number>();
  let volumes = new Map<string, { o: number; i: number }>();
  let dropped = 0;
  const pendingSaves = new Map<string, string>();
  let persistWindow = { start: now(), count: 0 };

  const pendingCount = () => outbox.length + points.size + groupPoints.size + volumes.size;

  /** Enfileira uma operação. `persist`: nome do fato duradouro (gravado no hash). */
  function send(op: SharedOp, persist?: string) {
    if (op.k === 'sig') {
      if (points.size >= MAX_OUTBOX && !points.has(op.c)) return void dropped++;
      points.set(op.c, (points.get(op.c) ?? 0) + op.p);
    } else if (op.k === 'grp') {
      if (groupPoints.size >= MAX_OUTBOX && !groupPoints.has(op.g)) return void dropped++;
      groupPoints.set(op.g, (groupPoints.get(op.g) ?? 0) + op.p);
    } else if (op.k === 'vol') {
      const v = volumes.get(op.id) ?? { o: 0, i: 0 };
      if (!volumes.has(op.id) && volumes.size >= MAX_OUTBOX) return void dropped++;
      v.o += op.o;
      v.i += op.i;
      volumes.set(op.id, v);
    } else {
      if (outbox.length >= MAX_OUTBOX) return void dropped++;
      outbox.push(op);
    }
    if (persist) {
      const t = now();
      if (t - persistWindow.start >= 60_000) persistWindow = { start: t, count: 0 };
      // sob enxurrada (ex.: milhares de iscas emitidas), só o pub/sub leva o fato
      if (++persistWindow.count <= persistPerMinute) pendingSaves.set(fieldName(persist.slice(0, 600)), seal([op]));
      else dropped++;
    }
  }

  let flushing: Promise<void> | undefined;

  async function flushOnce(): Promise<void> {
    const ops: SharedOp[] = outbox;
    for (const [c, p] of points) ops.push({ k: 'sig', c, p: Math.round(p * 100) / 100 });
    for (const [g, p] of groupPoints) ops.push({ k: 'grp', g, p: Math.round(p * 100) / 100 });
    for (const [id, v] of volumes) ops.push({ k: 'vol', id, o: v.o, i: v.i });
    outbox = [];
    points = new Map();
    groupPoints = new Map();
    volumes = new Map();
    const saves = [...pendingSaves];
    pendingSaves.clear();
    if (dropped > 0) {
      onDropped?.(dropped);
      dropped = 0;
    }
    const work: Array<Promise<unknown>> = [];
    for (let i = 0; i < ops.length; i += MAX_OPS_PER_MESSAGE) {
      work.push(store.publish(seal(ops.slice(i, i + MAX_OPS_PER_MESSAGE))).catch((e) => onError?.('publish', e)));
    }
    for (const [field, value] of saves) work.push(store.save(field, value).catch((e) => onError?.('save', e)));
    await Promise.all(work);
  }

  /** Envia o que está pendente agora. */
  function flush(): Promise<void> {
    if (flushing) return flushing.then(() => (pendingCount() || pendingSaves.size ? flush() : undefined));
    if (!pendingCount() && !pendingSaves.size) return Promise.resolve();
    flushing = flushOnce().finally(() => (flushing = undefined));
    return flushing;
  }

  // ---- recebimento
  const seenNonces = new Map<string, number>();

  function applyAll(ops: unknown[]) {
    for (const op of ops) {
      if (!validOp(op)) continue;
      try {
        apply(op);
      } catch (e) {
        onError?.('apply', e);
      }
    }
  }

  function receive(message: string) {
    const env = open(message);
    if (!env || env.i === instanceId) return;
    const t = now();
    if (Math.abs(t - env.t) > maxAgeMs) return; // antiga demais (replay ou relógio muito errado)
    const nonce = `${env.i}:${env.n}`;
    if (seenNonces.has(nonce)) return;
    seenNonces.set(nonce, env.t);
    if (seenNonces.size > 50_000) {
      for (const [n, at] of seenNonces) if (t - at > maxAgeMs || seenNonces.size > 40_000) seenNonces.delete(n);
    }
    applyAll(env.ops);
  }

  /**
   * Fatos duradouros: aplica os válidos (em ordem de tempo) e apaga os expirados e os que não
   * decifram. `applyValid` falso: só limpeza (a limpeza periódica não reaplica fatos antigos).
   */
  async function loadSnapshot(applyValid = true): Promise<number> {
    const entries = (await store.load()).slice(0, maxLoad);
    const t = now();
    const valid: Array<{ t: number; ops: unknown[] }> = [];
    const stale: string[] = [];
    let invalid = 0;
    for (const [field, value] of entries) {
      const env = open(value);
      const op = env?.ops[0] as { u?: number } | undefined;
      if (!env || !op || !num(op.u)) {
        invalid++;
        stale.push(field);
      } else if (op.u! <= t) stale.push(field);
      else valid.push(env);
    }
    if (invalid > 0) onInvalid?.(invalid);
    if (applyValid) {
      valid.sort((a, b) => a.t - b.t);
      for (const env of valid) applyAll(env.ops);
    }
    for (let i = 0; i < stale.length; i += 10_000) {
      await store.remove(stale.slice(i, i + 10_000)).catch((e) => onError?.('remove', e));
    }
    return valid.length;
  }

  const timer = setInterval(() => void flush(), flushMs);
  timer.unref?.();
  const pruneTimer = setInterval(() => void loadSnapshot(false).catch((e) => onError?.('prune', e)), 10 * 60_000);
  pruneTimer.unref?.();
  const loadSnapshotQuietly = () => loadSnapshot().catch((e) => onError?.('load', e));

  const ready = (async () => {
    try {
      await store.subscribe(receive);
    } catch (e) {
      onError?.('subscribe', e);
    }
    await loadSnapshotQuietly();
  })();

  async function close() {
    clearInterval(timer);
    clearInterval(pruneTimer);
    await flush();
    await store.close?.();
  }

  return { instanceId, send, flush, ready, close, receive };
}

export type Replicator = ReturnType<typeof createReplicator>;

// -------------------------------------------------------------------------------------------
// Adaptadores

/* eslint-disable @typescript-eslint/no-explicit-any */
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

/**
 * Barramento em memória, para testes e para várias instâncias do escudo no mesmo processo.
 * Entrega as mensagens de forma assíncrona, como uma rede faria.
 */
export function createMemoryHub() {
  const listeners = new Set<(message: string) => void>();
  const state = new Map<string, string>();
  let inFlight = 0;
  let down = false;
  const idle: Array<() => void> = [];
  const settle = () => {
    if (inFlight === 0) for (const r of idle.splice(0)) r();
  };
  const fail = () => Promise.reject(new Error('hub fora do ar'));

  function store(): SharedStore {
    let mine: ((message: string) => void) | undefined;
    return {
      publish(message) {
        if (down) return fail();
        inFlight++;
        setImmediate(() => {
          for (const l of [...listeners]) l(message);
          inFlight--;
          settle();
        });
        return Promise.resolve(listeners.size);
      },
      async subscribe(onMessage) {
        if (down) return fail();
        mine = onMessage;
        listeners.add(onMessage);
      },
      async save(field, value) {
        if (down) return fail();
        state.set(field, value);
      },
      async load() {
        if (down) return fail();
        return [...state.entries()];
      },
      async remove(fields) {
        if (down) return fail();
        for (const f of fields) state.delete(f);
      },
      async close() {
        if (mine) listeners.delete(mine);
      },
    };
  }

  return {
    store,
    /** Espera todas as mensagens em trânsito serem entregues. */
    drain: () => new Promise<void>((resolve) => (inFlight === 0 ? setImmediate(resolve) : idle.push(resolve))),
    /** Simula queda do Redis. */
    setDown: (value: boolean) => void (down = value),
    /** Fatos gravados (para inspeção em testes). */
    state,
    /** Injeta uma mensagem crua (para testar mensagens forjadas). */
    inject: (message: string) => {
      for (const l of [...listeners]) l(message);
    },
  };
}
