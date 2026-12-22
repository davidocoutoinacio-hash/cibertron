import { createHmac } from 'node:crypto';
import { createScanDetector, type ScanOptions } from '../detectors/scan.ts';
import type { EngineContext } from './context.ts';
import type { Posture } from './posture.ts';

type Observation = Parameters<ReturnType<typeof createScanDetector>['observe']>[0];

/**
 * Pontuação de risco por ator e por grupo (rede vizinha, pilha HTTP). A tolerância de cada cliente
 * varia (jitter) e cai sob ataque distribuído ou quando o grupo dele é hostil.
 */
export function createScoring(
  ctx: EngineContext,
  options: { scan: Omit<ScanOptions, 'onEvent' | 'now' | 'factor'>; secret: string; jitter: boolean },
  posture: Posture,
  groupsOf: (client: string) => readonly string[],
) {
  const { now, fire, send, lru } = ctx;
  const { scan, secret, jitter } = options;

  // ---- limites variáveis por cliente: medir num IP não serve em outro
  const jitterCache = new Map<string, number>();
  function jitterOf(client: string): number {
    if (!jitter) return 1;
    let j = jitterCache.get(client);
    if (j === undefined) {
      j = 0.8 + 0.4 * (createHmac('sha256', secret).update(`jitter:${client}`).digest()[0]! / 255);
      jitterCache.set(client, j);
      if (jitterCache.size > 10_000) jitterCache.delete(jitterCache.keys().next().value!);
    }
    return j;
  }

  const contributors = new Map<string, Set<string>>();
  const announced = new Set<string>();
  const groups = createScanDetector({
    ...scan, suspiciousAt: 20, hostileAt: 40, longSuspiciousAt: 60, longHostileAt: 120,
    distributedAt: Number.POSITIVE_INFINITY, now,
    onPoints: (g, p) => send({ k: 'grp', g, p }),
  });
  const groupHostile = (group: string) =>
    (contributors.get(group)?.size ?? 0) >= 3 && groups.peek(group).level === 'hostile';

  function factor(client: string): number {
    const base = client.replace(/~x$/, '');
    let f = jitterOf(base);
    const mine = groupsOf(base);
    if (posture.lockdownActive()) f *= 0.15; // uma tentativa sensível (3 pontos) já basta
    // mesma ferramenta/TLS de um grupo hostil: quase sem tolerância
    else if (mine.some((g) => g.startsWith('fp:') && groupHostile(g))) f *= 0.2;
    // mesma rede vizinha: tolerância menor, mas uma operadora inteira não paga pelo atacante
    else if (mine.some((g) => g.startsWith('net:') && groupHostile(g))) f *= 0.5;
    return f;
  }

  const detector = createScanDetector({
    ...scan,
    factor,
    now,
    onPoints: (c, p) => send({ k: 'sig', c, p }),
    onGlobal: (h, c) => send({ k: 'gp', h, c }),
    onEvent: (e) => {
      if (e.type === 'threat.distributed-scan') posture.startLockdown('distributed-scan');
      fire(e.type, e.detail);
    },
  });

  function addContributor(group: string, key: string, remote = false) {
    let set = contributors.get(group);
    if (!set) {
      set = new Set();
      lru(contributors, group, set);
    }
    if (set.size < 64 && !set.has(key)) {
      set.add(key);
      if (!remote) send({ k: 'gc', g: group, c: key });
    }
    return set;
  }

  /** Visão por grupo: pega quem troca de IP a cada poucas tentativas. */
  function observeGroups(key: string, observation: Omit<Observation, 'client'>) {
    for (const group of groupsOf(key)) {
      const set = addContributor(group, key);
      groups.observe({ client: group, ...observation });
      if (groupHostile(group) && !announced.has(group)) {
        announced.add(group);
        if (announced.size > 1_000) announced.delete(announced.values().next().value!);
        fire('threat.group-hostile', { group: group.split(':')[0]!, contributors: set.size });
      }
    }
  }

  return {
    detector,
    observeGroups,
    absorbGroupPoints: (g: string, p: number) => groups.absorb(g, p),
    absorbContributor: (g: string, c: string) => void addContributor(g, c, true),
  };
}
