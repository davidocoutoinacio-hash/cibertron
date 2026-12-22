import type { createScanDetector } from '../detectors/scan.ts';
import type { ClientKind } from '../detectors/fingerprint.ts';
import type { Actors } from './actors.ts';

export interface Profile {
  first: number;
  last: number;
  requests: number;
  ip: string;
  kind: ClientKind;
  name?: string;
  userAgents: string[];
  groups: string[];
}

/** Visão dos clientes mais perigosos, para painel ou investigação. */
export function buildReport(
  profiles: ReadonlyMap<string, Profile>,
  actors: Actors,
  detector: ReturnType<typeof createScanDetector>,
  mazeOf: (a: string) => { pages: number; bytes: number } | undefined,
  t: number,
  limit: number,
) {
  return [...profiles.entries()]
    .map(([key, p]) => {
      const a = actors.actor(key);
      const state = detector.peek(a);
      const crossSite = detector.peek(`${a}~x`);
      const q = actors.quarantineOf(a);
      const active = q && q.until > t;
      return {
        key, actor: a, ip: p.ip, kind: p.kind, name: p.name, aiConfirmed: actors.isAi(a),
        level: state.level, score: Math.max(state.score, crossSite.score),
        quarantinedUntil: active ? new Date(q.until).toISOString() : undefined,
        quarantineReason: active ? q.reason : undefined,
        quarantineScope: active ? q.scope : undefined,
        linkedClients: [...(actors.membersOf(a) ?? [])].filter((k) => k !== key),
        mazePages: mazeOf(a)?.pages ?? 0,
        mazeEstimatedTokens: Math.round((mazeOf(a)?.bytes ?? 0) / 4),
        requests: p.requests, firstSeen: new Date(p.first).toISOString(), lastSeen: new Date(p.last).toISOString(),
        userAgents: p.userAgents, recentMisses: state.recentMisses,
      };
    })
    .filter((r) => r.score > 0 || r.quarantinedUntil || r.aiConfirmed || r.kind === 'ai-agent' || r.kind === 'scanner')
    .sort((x, y) => Number(!!y.quarantinedUntil) - Number(!!x.quarantinedUntil) || y.score - x.score)
    .slice(0, limit);
}
