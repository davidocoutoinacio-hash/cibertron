import { randomBytes } from 'node:crypto';
import { createEnvelope } from './envelope.ts';
import { num } from './guards.ts';
import { validOp, type SharedOp, type SharedStore } from './protocol.ts';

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

export function createReplicator(options: ReplicatorOptions) {
  const {
    store, apply, onError, onDropped, onInvalid, now = Date.now, flushMs = 200, persistPerMinute = 1_000,
    maxAgeMs = 5 * 60_000, maxLoad = 200_000,
  } = options;
  const instanceId = (options.instanceId ?? randomBytes(6).toString('hex')).slice(0, 64);
  const { seal, open, fieldName } = createEnvelope(options.secret, instanceId, now);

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
