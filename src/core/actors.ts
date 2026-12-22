import { DAY, type EngineContext } from './context.ts';
import { networkKey } from './network.ts';
import { clean, evidence } from './request.ts';
import type { RequestMeta } from './types.ts';

export interface Quarantine {
  until: number;
  reason: string;
  certain: boolean;
  /** 'cross-site': só vale para requisições marcadas como vindas de outro site (veja `forcedByOtherSite`). */
  scope: 'all' | 'cross-site';
  /** Vale também para sessão autenticada (ex.: conta enumerando IDs). */
  strict?: boolean;
}

/**
 * Quem é quem: atores (vários IPs ligados ao mesmo atacante), quarentenas por ator e por conta,
 * agentes de IA confirmados e quem usou cada isca.
 */
export function createActors(ctx: EngineContext, quarantineMs: number) {
  const { now, fire, send, lru, mode, maxClients } = ctx;
  const actorOf = new Map<string, string>();
  const members = new Map<string, Set<string>>();
  const quarantined = new Map<string, Quarantine>();
  /** Quarentena por CONTA: corta só a conta, não todo mundo atrás do mesmo IP (NAT de empresa). */
  const accounts = new Map<string, { until: number; reason: string }>();
  const aiConfirmed = new Set<string>();
  const tokenUsers = new Map<string, string>();

  const actor = (key: string) => actorOf.get(key) ?? key;

  /** Liga dois clientes ao mesmo atacante. `remote`: veio de outra instância (não replica de volta). */
  function link(a: string, b: string, remote = false) {
    if (!remote) send({ k: 'link', a, b, u: now() + DAY }, `link:${a}|${b}`);
    const A = actor(a);
    const B = actor(b);
    if (A === B) return;
    const membersA = members.get(A) ?? new Set([A]);
    for (const k of members.get(B) ?? new Set([B])) {
      if (membersA.size < 256) membersA.add(k);
      lru(actorOf, k, A);
    }
    lru(actorOf, A, A);
    members.delete(B);
    lru(members, A, membersA);
    if (aiConfirmed.delete(B)) aiConfirmed.add(A);
    const qa = quarantined.get(A);
    const qb = quarantined.get(B);
    if (qb && (!qa || qb.until > qa.until || (qb.scope === 'all' && qa.scope !== 'all'))) {
      lru(quarantined, A, { ...qb, scope: qa?.scope === 'all' ? 'all' : qb.scope });
    }
    quarantined.delete(B);
    if (!remote) fire('actor.linked', { actor: A, clients: [...membersA].slice(0, 20).join(' ') });
  }

  function markAi(a: string) {
    aiConfirmed.add(a);
    if (aiConfirmed.size > maxClients) aiConfirmed.delete(aiConfirmed.values().next().value!);
  }

  function confirmAi(key: string, via: string, meta: RequestMeta) {
    const a = actor(key);
    if (aiConfirmed.has(a)) return;
    markAi(a);
    send({ k: 'ai', c: a, u: now() + DAY }, `ai:${a}`);
    fire('ai.agent-confirmed', { client: key, actor: a, via, ...evidence(meta, now()) });
  }

  /** Junta uma quarentena nova com a existente (nunca encurta nem rebaixa). */
  function mergeQuarantine(a: string, next: Quarantine) {
    const current = quarantined.get(a);
    const active = current !== undefined && current.until > now();
    const merged: Quarantine = active
      ? {
        until: Math.max(next.until, current.until),
        reason: current.certain && !next.certain ? current.reason : next.reason,
        certain: next.certain || current.certain,
        scope: current.scope === 'all' ? 'all' : next.scope,
        strict: next.strict || current.strict,
      }
      : next;
    lru(quarantined, a, merged);
    return active ? { active, current, merged } : { active: false as const, current: undefined, merged };
  }

  const sendQuarantine = (a: string, q: Quarantine) =>
    send({ k: 'q', c: a, r: q.reason, ce: q.certain, s: q.scope, st: !!q.strict, u: q.until }, `q:${a}`);

  function quarantine(
    key: string, reason: string, certain: boolean, scope: Quarantine['scope'], meta: RequestMeta, strict = false,
  ) {
    const a = actor(key);
    const { active, current, merged } = mergeQuarantine(a, { until: now() + quarantineMs, reason, certain, scope, strict });
    // replica só o que muda (o atacante em quarentena repete requisições o tempo todo)
    if (!active || merged.scope !== current.scope || merged.certain !== current.certain
      || !!merged.strict !== !!current.strict || merged.until - current.until > 60_000) {
      sendQuarantine(a, merged);
    }
    if (!active || (current.scope !== 'all' && scope === 'all')) {
      fire('threat.quarantine', { client: key, actor: a, reason, certain, scope, mode, ...evidence(meta, now()) });
    }
  }

  /** Detecção ligada à conta: com identidade, quarentena a conta; sem, o IP (vale até logado). */
  function quarantineAccount(key: string, reason: string, meta: RequestMeta) {
    if (!meta.identity) return quarantine(key, reason, false, 'all', meta, true);
    const id = meta.identity.slice(0, 200);
    const current = accounts.get(id);
    lru(accounts, id, { until: now() + quarantineMs, reason });
    send({ k: 'qa', id, r: reason, u: now() + quarantineMs }, `qa:${id}`);
    if (!current || current.until <= now()) {
      fire('threat.account-quarantine', { identity: clean(id, 80), reason, client: key, mode, ...evidence(meta, now()) });
    }
  }

  /** Quarentena ativa do ator (apaga a vencida). */
  function activeQuarantine(key: string, t: number): Quarantine | undefined {
    const a = actor(key);
    const q = quarantined.get(a);
    if (q && q.until <= t) {
      quarantined.delete(a);
      return undefined;
    }
    return q;
  }

  /** A conta está em quarentena (apaga a vencida). */
  function accountQuarantined(identity: string, t: number): boolean {
    const id = identity.slice(0, 200);
    const qa = accounts.get(id);
    if (qa && qa.until <= t) {
      accounts.delete(id);
      return false;
    }
    return qa !== undefined;
  }

  /** Coloca um IP em quarentena manualmente. */
  function block(ip: string, reason: string, ms: number) {
    const a = actor(networkKey(ip));
    const { merged } = mergeQuarantine(a, { until: now() + ms, reason, certain: false, scope: 'all' });
    sendQuarantine(a, merged);
  }

  /** Libera um IP (e o ator ligado a ele) em todas as instâncias. */
  function release(ip: string) {
    const key = networkKey(ip);
    quarantined.delete(actor(key));
    send({ k: 'rel', c: key, u: now() + quarantineMs }, `rel:${key}`);
  }

  /** Libera uma conta da quarentena por conta. */
  function releaseAccount(identity: string) {
    const id = identity.slice(0, 200);
    accounts.delete(id);
    send({ k: 'rela', id, u: now() + quarantineMs }, `rela:${id}`);
  }

  /** Quem usou esta isca primeiro (para ligar quem a usar depois). */
  function tokenUsedBy(id: string, key: string, remote = false): string | undefined {
    const first = tokenUsers.get(id);
    if (first) return first;
    lru(tokenUsers, id, key);
    if (!remote) send({ k: 'tu', id, c: key, u: now() + 7 * DAY }, `tu:${id}`);
    return undefined;
  }

  return {
    actor, link, confirmAi, markAi, mergeQuarantine, quarantine, quarantineAccount, activeQuarantine,
    accountQuarantined, block, release, releaseAccount, tokenUsedBy,
    isAi: (a: string) => aiConfirmed.has(a),
    membersOf: (a: string) => members.get(a),
    quarantineOf: (a: string) => quarantined.get(a),
    /** Conta vinda de outra instância: só aumenta o prazo. */
    absorbAccount(id: string, reason: string, until: number) {
      const current = accounts.get(id);
      if (!current || current.until < until) lru(accounts, id, { until, reason });
    },
    forgetActor: (key: string) => void quarantined.delete(actor(key)),
    forgetAccount: (id: string) => void accounts.delete(id),
    activeCount: (t: number) => [...quarantined.values()].filter((q) => q.until > t).length,
    aiCount: () => aiConfirmed.size,
  };
}

export type Actors = ReturnType<typeof createActors>;
