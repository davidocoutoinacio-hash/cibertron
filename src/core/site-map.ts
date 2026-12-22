import { routeTemplate } from '../detectors/exploit.ts';
import { capAdd, DAY, type EngineContext } from './context.ts';
import type { RequestMeta } from './types.ts';

/**
 * O que o site realmente serve, aprendido das respostas: rotas conhecidas (logado ou não), rotas
 * públicas (não exigem prova de trabalho) e páginas públicas (o mundo falso as entrega reais).
 */
export function createSiteMap(ctx: EngineContext, declared: readonly string[] = []) {
  const { now, send } = ctx;
  /** Rotas servidas a qualquer um, logado ou não: usuário logado pego pela heurística continua usando. */
  const known = new Set<string>();
  /** Rotas (com `:id`) servidas a anônimos: não exigem prova de trabalho. */
  const publicTemplates = new Set<string>(declared.map((p) => routeTemplate(p).pathTemplate));
  const publicPaths = new Set<string>();

  /** Aprende com uma resposta que a aplicação deu. */
  function learn(meta: RequestMeta, status: number, miss: boolean | undefined, isMiss: boolean, template: string, path: string) {
    const ok = meta.method === 'GET' && status >= 200 && status < 400;
    if (ok && !isMiss) {
      if (known.size < 10_000 && !known.has(template)) {
        known.add(template);
        send({ k: 'pt', t: template, pub: false, u: now() + 30 * DAY }, `kt:${template}`);
      }
      // Rota que respondeu 2xx/3xx a um visitante não logado existe e é pública. Mesmo vinda de quem
      // tem passe (até um atacante): o que ela "publica" é só o que ele já viu; 404 nunca vira público.
      if (!meta.authenticated && publicTemplates.size < 10_000 && !publicTemplates.has(template)) {
        publicTemplates.add(template);
        send({ k: 'pt', t: template, pub: true, u: now() + 30 * DAY }, `pt:${template}`);
      }
    }
    // Mapa do que é público: alimenta o mundo falso com páginas reais.
    const anonymous = !meta.header('cookie') && !meta.header('authorization');
    if (ok && !meta.url.includes('?') && anonymous && !miss) {
      if (!publicPaths.has(path) && publicPaths.size < 5_000) {
        publicPaths.add(path);
        send({ k: 'pp', p: path, u: now() + 30 * DAY }, `pp:${path}`);
      }
    }
  }

  return {
    learn,
    isKnown: (template: string) => known.has(template),
    isPublicTemplate: (template: string) => publicTemplates.has(template),
    isPublicPath: (path: string) => publicPaths.has(path),
    publicPathCount: () => publicPaths.size,
    absorbTemplate(template: string, pub: boolean) {
      capAdd(known, template, 10_000);
      if (pub) capAdd(publicTemplates, template, 10_000);
    },
    absorbPath: (path: string) => capAdd(publicPaths, path, 5_000),
  };
}

export type SiteMap = ReturnType<typeof createSiteMap>;
