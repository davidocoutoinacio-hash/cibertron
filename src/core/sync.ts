import type { createAnomalyDetector } from '../detectors/anomaly.ts';
import type { createIdEnumerationDetector } from '../detectors/exploit.ts';
import type { createScanDetector } from '../detectors/scan.ts';
import type { createVolumeDetector } from '../detectors/volume.ts';
import type { Deception, TokenKind } from '../deception/honeytokens.ts';
import type { SharedOp } from '../shared/protocol.ts';
import type { Actors } from './actors.ts';
import { DAY } from './context.ts';
import type { Posture } from './posture.ts';
import type { createScoring } from './scoring.ts';
import type { SiteMap } from './site-map.ts';

interface Parts {
  now: () => number;
  actors: Actors;
  posture: Posture;
  scoring: ReturnType<typeof createScoring>;
  detector: ReturnType<typeof createScanDetector>;
  siteMap: SiteMap;
  deception?: Deception;
  anomaly?: ReturnType<typeof createAnomalyDetector>;
  volume?: ReturnType<typeof createVolumeDetector>;
  idEnumeration?: ReturnType<typeof createIdEnumerationDetector>;
}

const KINDS = new Set<TokenKind>(['agent', 'api-key', 'password', 'session']);

/**
 * Aplica o que outras instâncias viram. Acumula em silêncio (sem eventos), para o mesmo
 * alerta não sair uma vez por instância; prazos vindos de fora são limitados.
 */
export function createSharedApplier(p: Parts) {
  const { now, actors, posture, scoring, detector, siteMap, deception, anomaly, volume, idEnumeration } = p;
  return function applyShared(op: SharedOp) {
    const t = now();
    switch (op.k) {
      case 'sig': {
        const forced = op.c.endsWith('~x');
        const a = actors.actor(forced ? op.c.slice(0, -2) : op.c);
        detector.absorb(forced ? `${a}~x` : a, op.p);
        break;
      }
      case 'grp': scoring.absorbGroupPoints(op.g, op.p); break;
      case 'gc': scoring.absorbContributor(op.g, op.c); break;
      case 'gp': detector.absorbGlobal(op.h, op.c); break;
      case 'miss': anomaly?.absorb(op.h, op.c); break;
      case 'vol': volume?.record(op.id, op.o, op.i, true); break;
      case 'ide': idEnumeration?.observe(op.id, op.u, true); break;
      case 'q':
        if (op.u > t) {
          actors.mergeQuarantine(actors.actor(op.c), {
            until: Math.min(op.u, t + 7 * DAY), reason: op.r.slice(0, 80), certain: op.ce, scope: op.s, strict: op.st,
          });
        }
        break;
      case 'qa':
        if (op.u > t) actors.absorbAccount(op.id.slice(0, 200), op.r.slice(0, 80), Math.min(op.u, t + 7 * DAY));
        break;
      case 'rel': actors.forgetActor(op.c); break;
      case 'rela': actors.forgetAccount(op.id.slice(0, 200)); break;
      case 'link': actors.link(op.a, op.b, true); break;
      case 'lock': posture.absorbLockdown(op.u); break;
      case 'chal': posture.absorbChallenge(op.u); break;
      case 'ai': actors.markAi(actors.actor(op.c)); break;
      case 'tok':
        if (KINDS.has(op.kind as TokenKind)) {
          deception?.remember(op.id, { kind: op.kind as TokenKind, client: op.c, path: op.path.slice(0, 200), at: op.at });
        }
        break;
      case 'tu': actors.tokenUsedBy(op.id, op.c, true); break;
      case 'pt': siteMap.absorbTemplate(op.t, op.pub); break;
      case 'pp': siteMap.absorbPath(op.p); break;
    }
  };
}
