import { createChallenge } from '../deception/challenge.ts';
import { DAY, type EngineContext } from './context.ts';
import type { ShieldOptions } from './types.ts';

/**
 * Postura do site inteiro: endurecimento sob ataque distribuído (lockdown) e prova de trabalho
 * (ligada sob anomalia, sempre, ou nunca).
 */
export function createPosture(
  ctx: EngineContext, secret: string, lockdownMs: number, options: ShieldOptions['challenge'] = {},
) {
  const { now, fire, send } = ctx;
  const challengeMode = options.mode ?? 'anomaly';
  const challengeDurationMs = options.durationMs ?? 30 * 60_000;
  const challenge = challengeMode === 'off' ? undefined : createChallenge({
    secret, difficulty: options.difficulty, passMs: options.passMs, now,
  });
  let lockdownUntil = 0;
  let challengeUntil = 0;

  const lockdownActive = () => lockdownUntil > now();
  const challengeActive = () => challengeMode === 'always' || (challengeMode === 'anomaly' && challengeUntil > now());

  function startChallenge(reason: string) {
    if (!challenge || challengeMode !== 'anomaly') return;
    if (challengeUntil <= now()) fire('challenge.enabled', { reason, minutes: Math.round(challengeDurationMs / 60_000) });
    challengeUntil = now() + challengeDurationMs;
    send({ k: 'chal', u: challengeUntil }, 'chal');
  }

  function startLockdown(reason: string) {
    if (!lockdownActive()) fire('threat.lockdown', { reason, minutes: Math.round(lockdownMs / 60_000) });
    lockdownUntil = now() + lockdownMs;
    send({ k: 'lock', u: lockdownUntil }, 'lock');
    startChallenge(reason);
  }

  return {
    challenge,
    lockdownActive,
    challengeActive,
    startLockdown,
    startChallenge,
    /** Vindo de outra instância (limitado a um dia). */
    absorbLockdown(u: number) {
      lockdownUntil = Math.max(lockdownUntil, Math.min(u, now() + DAY));
    },
    absorbChallenge(u: number) {
      challengeUntil = Math.max(challengeUntil, Math.min(u, now() + DAY));
    },
    lockdownUntil: () => lockdownUntil,
    challengeState: (): 'off' | 'active' | 'standby' =>
      challengeMode === 'off' ? 'off' : challengeActive() ? 'active' : 'standby',
  };
}

export type Posture = ReturnType<typeof createPosture>;
