import type { FoundToken } from '../deception/honeytokens.ts';
import type { Actors } from './actors.ts';
import type { EngineContext } from './context.ts';
import { evidence } from './request.ts';
import type { RequestMeta } from './types.ts';

/** Reação às iscas encontradas numa requisição: liga quem as usa e coloca em quarentena. */
export function createTokenHandler(ctx: EngineContext, actors: Actors) {
  const { now, fire } = ctx;

  /**
   * `forced`: a isca veio por um canal que outro site consegue forçar (URL, formulário).
   * Devolve true se alguma era credencial (ataque certo).
   */
  return function handleTokens(tokens: FoundToken[], key: string, meta: RequestMeta, forced: boolean): boolean {
    let attack = false;
    for (const token of tokens) {
      // Isca de página que pode ter ido para cache (CDN) não prova quem a recebeu.
      const trustedIssue = token.issue && !token.issue.path.startsWith('trap-html') ? token.issue : undefined;
      const linkByUse = () => {
        const first = actors.tokenUsedBy(token.id, key);
        if (first) actors.link(first, key);
      };
      const detail = {
        client: key, tokenKind: token.kind, forced,
        issuedTo: token.issue?.client ?? 'desconhecido', issuedAt: token.issue?.path ?? '',
        issuedMinutesAgo: token.issue ? Math.round((now() - token.issue.at) / 60_000) : -1,
        ...evidence(meta, now()),
      };

      if (token.kind === 'agent') {
        if (forced) continue;
        linkByUse(); // todos que usam o mesmo token de agente são o mesmo agente
        fire('ai.agent-token', { ...detail, actor: actors.actor(key) });
        actors.confirmAi(key, 'agent-token', meta);
        continue;
      }

      attack = true;
      if (forced) {
        // Quem submeteu pode ser vítima de CSRF; quem RECEBEU a isca é o atacante.
        if (trustedIssue) actors.quarantine(trustedIssue.client, 'honeytoken-relayed', true, 'all', meta);
        actors.quarantine(key, 'honeytoken-cross-site', true, 'cross-site', meta);
      } else {
        if (trustedIssue) actors.link(trustedIssue.client, key);
        else linkByUse();
        actors.quarantine(key, 'honeytoken-used', true, 'all', meta);
      }
      fire('honeytoken.used', { ...detail, actor: actors.actor(key) });
    }
    return attack;
  };
}
