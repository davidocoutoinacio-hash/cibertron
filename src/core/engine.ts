import { randomBytes } from 'node:crypto';
import { createDeception } from '../deception/honeytokens.ts';
import { createAnomalyDetector } from '../detectors/anomaly.ts';
import { createBotVerifier, SEARCH_BOT_PROVIDERS } from '../detectors/bots.ts';
import { createIdEnumerationDetector, routeTemplate } from '../detectors/exploit.ts';
import { fingerprint } from '../detectors/fingerprint.ts';
import { hasAttackPayload, isBenignPath, isStaticAsset, normalizePath } from '../detectors/scan.ts';
import { createVolumeDetector } from '../detectors/volume.ts';
import { createPolicy, type PolicyFile } from '../policy/policy.ts';
import { createReplicator, type Replicator } from '../shared/replicator.ts';
import { createActors, type Quarantine } from './actors.ts';
import { boundedInsert, createEventGate, DAY, type EngineContext } from './context.ts';
import { createAllowList, networkKey } from './network.ts';
import { createPosture } from './posture.ts';
import { buildReport, type Profile } from './report.ts';
import { clean, evidence, forcedByOtherSite, groupsOf, headerFields, urlField } from './request.ts';
import { createResponder, DEFAULT_NOTICE, noStore } from './responses.ts';
import { createScoring } from './scoring.ts';
import { createSiteMap } from './site-map.ts';
import { createSlots } from './streams.ts';
import { createSharedApplier } from './sync.ts';
import { createTokenHandler } from './tokens.ts';
import type { ClientInfo, Decision, RequestMeta, ShieldOptions } from './types.ts';

export type { ClientInfo, Countermeasure, Decision, RequestMeta, ShieldOptions } from './types.ts';
export { forwardedClientIp, networkKey } from './network.ts';

const DEFAULT_DECOYS = [
  '/.env', '/.env.local', '/.env.production', '/.git/config', '/.git/head', '/.aws/credentials',
  '/wp-login.php', '/wp-admin', '/phpmyadmin', '/actuator/env', '/server-status', '/backup.sql', '/.ds_store',
  '/config.php.bak', '/id_rsa', '/.ssh/id_rsa', '/web.config', '/.htpasswd',
];

/**
 * Motor do escudo, independente de framework. Use pelos adaptadores
 * `createHttpShield` (Node/Express) ou `createFetchShield` (Next.js, Hono, Bun, Deno, Workers).
 *
 * Só orquestra: cada decisão vem de uma parte (atores e quarentenas, postura do site, pontuação,
 * mapa do site, respostas, iscas, replicação).
 */
export function createShieldEngine(options: ShieldOptions = {}) {
  const {
    perMinute = 120, quarantineMs = 30 * 60_000, decoys = [], scan = {}, deception: deceptionOptions = {},
    respond = {}, aiAgents = 'allow', allowIps = [], tarpit = {}, notice = DEFAULT_NOTICE, jitter = true,
    lockdownMs = 15 * 60_000, eventsPerMinute = 100, mode = 'enforce', maxClients = 50_000, onEvent, now = Date.now,
  } = options;
  const secret =
    options.secret ?? (deceptionOptions !== false ? deceptionOptions.secret : undefined) ?? randomBytes(32).toString('hex');
  if (options.shared && !options.secret && (deceptionOptions === false || !deceptionOptions.secret)) {
    throw new Error('cibertron: `shared` exige `secret` (o mesmo em todas as instâncias)');
  }
  const certainResponse = respond.certain ?? 'deceive';
  const heuristicResponse = respond.heuristic ?? 'deceive';
  const { maxConcurrent = 50, durationMs = 120_000, intervalMs = 5_000 } = tarpit;

  // Replicação entre instâncias (criada no fim; até lá, send não faz nada)
  let replicator: Replicator | undefined;
  const ctx: EngineContext = {
    now, mode, maxClients,
    fire: createEventGate(onEvent, eventsPerMinute, now),
    send: (op, persist) => replicator?.send(op, persist),
    lru: boundedInsert(maxClients),
  };
  const { fire, send, lru } = ctx;

  // ---- partes
  const profiles = new Map<string, Profile>();
  const actors = createActors(ctx, quarantineMs);
  const { actor } = actors;
  const posture = createPosture(ctx, secret, lockdownMs, options.challenge);
  const { challenge } = posture;
  const scoring = createScoring(ctx, { scan, secret, jitter }, posture, (c) => profiles.get(c)?.groups ?? []);
  const { detector } = scoring;
  const siteMap = createSiteMap(ctx, options.publicPaths);
  const isAllowed = createAllowList(allowIps);

  // ---- buscadores verificados (DNS reverso confirmado, em segundo plano)
  const botOptions = options.verifiedBots === false ? undefined : (options.verifiedBots ?? {});
  const spoofedPoints = botOptions?.spoofedPoints ?? 8;
  const bots = botOptions && createBotVerifier({
    providers: [...(botOptions.providers ?? SEARCH_BOT_PROVIDERS), ...(botOptions.extra ?? [])],
    resolver: botOptions.resolver, ttlMs: botOptions.ttlMs, maxPending: botOptions.maxPending,
    timeoutMs: botOptions.timeoutMs, now,
    onVerdict: (ip, v) => {
      const client = networkKey(ip);
      if (v.status === 'verified') fire('bot.verified', { client, bot: v.provider, host: v.host ?? '' });
      if (v.status === 'spoofed') {
        fire('bot.spoofed', { client, bot: v.provider, reason: v.reason ?? '' });
        detector.signal(actor(client), 'spoofed-crawler', spoofedPoints, true);
      }
    },
  });
  /** Buscador confirmado: tratado como `allowIps`. Dispara a verificação se ainda não houver. */
  const isVerifiedBot = (meta: RequestMeta) => bots?.check(meta.ip, meta.header('user-agent'))?.verdict?.status === 'verified';

  const anomaly = options.anomaly === false ? undefined : createAnomalyDetector({
    ...options.anomaly, now,
    onNew: (h, c) => send({ k: 'miss', h, c }),
    onEvent: (e) => {
      fire(e.type, e.detail);
      posture.startChallenge('anomaly');
    },
  });
  const volumeOptions = options.volume === false ? undefined : (options.volume ?? {});
  const volume = volumeOptions && createVolumeDetector({ ...volumeOptions, now, onEvent: (e) => fire(e.type, e.detail) });
  const idEnumerationOptions = options.idEnumeration === false ? undefined : (options.idEnumeration ?? {});
  const idEnumeration = idEnumerationOptions && createIdEnumerationDetector({
    ...idEnumerationOptions, now, onEvent: (e) => fire(e.type, e.detail),
  });

  const deception =
    deceptionOptions === false ? undefined : createDeception({
      ...deceptionOptions, secret, now,
      maze: options.maze === false ? false : {
        roots: options.maze?.roots, language: options.maze?.language, pageBytes: options.maze?.pageBytes,
      },
      onIssue: (id, r) => send(
        { k: 'tok', id, kind: r.kind, c: r.client, path: r.path, at: r.at, u: now() + 7 * DAY },
        // iscas de página (uma por visitante) não vão para o hash: só pelo pub/sub
        r.path.startsWith('trap-html') ? undefined : `tok:${id}`,
      ),
    });
  const decoySet = new Set([...DEFAULT_DECOYS, ...decoys].map((d) => normalizePath(d).path));
  const handleTokens = createTokenHandler(ctx, actors);

  // ---- termos para robôs e agentes de IA (servidos iguais para todos, antes de qualquer decisão)
  const policy = options.policy && createPolicy({ now, ...options.policy });
  const trapRoots = deception ? [...new Set([deception.trapPrefix, ...deception.mazeRoots])] : [];
  let policyFiles: { at: number; byPath: Map<string, PolicyFile> } | undefined;
  function policyFile(path: string): PolicyFile | undefined {
    if (!policy) return undefined;
    // regenerado uma vez por dia (data de atualização e validade do security.txt)
    if (!policyFiles || now() - policyFiles.at > DAY) {
      policyFiles = { at: now(), byPath: new Map(policy.files(trapRoots).map((f) => [f.path, f])) };
    }
    return policyFiles.byPath.get(path);
  }
  const announcedAuthenticatedScan = new Set<string>();
  const windows = new Map<string, { start: number; hits: number }>();

  function info(key: string, extra?: Partial<ClientInfo>): ClientInfo {
    const p = profiles.get(key);
    const a = actor(key);
    const state = detector.peek(a);
    return {
      key, actor: a, kind: p?.kind ?? 'unknown', name: p?.name,
      aiConfirmed: actors.isAi(a), level: state.level, score: state.score, ...extra,
    };
  }

  const slots = createSlots(maxConcurrent);
  const responder = createResponder(ctx, {
    deception, decoys: decoySet, siteMap, slots, notice, tarpit: { durationMs, intervalMs },
    maze: options.maze, actor, info,
  });
  const { countermeasure } = responder;

  /** Decide o que fazer com a requisição ANTES da aplicação. */
  function before(meta: RequestMeta): Decision {
    const key = networkKey(meta.ip);
    const served = (meta.method === 'GET' || meta.method === 'HEAD') ? policyFile(meta.url.split('?')[0]!) : undefined;
    if (served) {
      // o mesmo arquivo para todos (quarentena inclusa): comparar de vários IPs não revela nada
      return {
        action: 'serve', status: 200, body: meta.method === 'HEAD' ? '' : served.body, client: info(key),
        headers: { 'content-type': served.contentType, 'cache-control': 'public, max-age=3600', ...policy!.headers() },
      };
    }
    if (isAllowed(meta.ip) || isVerifiedBot(meta)) return { action: 'allow', client: info(key) };
    const t = now();
    const enforce = (d: Decision): Decision => (mode === 'monitor' ? { action: 'allow', client: d.client } : d);
    const forced = forcedByOtherSite(meta);
    // IPs ligados ao mesmo ator somam pontuação juntos
    const scoreKey = forced ? `${actor(key)}~x` : actor(key);
    const scope: Quarantine['scope'] = forced ? 'cross-site' : 'all';

    // Verificação da prova de trabalho
    if (challenge && normalizePath(meta.url).path === challenge.verifyPath) {
      const ok = challenge.verify(key, meta.url, meta.secure ?? false);
      if (ok) {
        fire('challenge.solved', { client: key, ...evidence(meta, t) });
        return { action: 'challenge', status: ok.status, headers: ok.headers, body: ok.body, client: info(key) };
      }
    }

    // Perfil e classificação
    const fp = fingerprint(meta);
    const previous = profiles.get(key);
    const ua = clean(meta.header('user-agent'), 120);
    const userAgents = previous?.userAgents ?? [];
    if (ua && !userAgents.includes(ua) && userAgents.length < 5) userAgents.push(ua);
    lru(profiles, key, {
      first: previous?.first ?? t, last: t, requests: (previous?.requests ?? 0) + 1, ip: meta.ip,
      kind: fp.kind, name: fp.name, userAgents, groups: groupsOf(meta, fp),
    });
    if (fp.kind === 'ai-agent' && previous?.kind !== 'ai-agent') {
      fire('ai.agent-declared', { client: key, agent: fp.name ?? '', ...evidence(meta, t) });
    }
    for (const s of fp.signals) detector.signal(scoreKey, s.reason, s.points, true);

    // 1. Iscas. Em cabeçalho de autenticação nunca são forçadas por outro site.
    if (deception) {
      const inHeaders = handleTokens(deception.find(headerFields(meta)), key, meta, false);
      const inUrl = handleTokens(deception.find(urlField(meta)), key, meta, forced);
      if (inHeaders || inUrl) {
        const q = actors.quarantineOf(actor(key));
        if (q && (q.scope === 'all' || forced)) return enforce(countermeasure(certainResponse, meta, key));
      }
    }

    // 2. Já em quarentena (vale para todos os IPs do mesmo ator)
    const q = actors.activeQuarantine(key, t);
    if (q && (q.scope === 'all' || forced) && (q.certain || q.strict || !meta.authenticated)) {
      // no mundo falso, páginas públicas conhecidas saem como 'allow' (marcadas como quarentena)
      return enforce(countermeasure(q.certain ? certainResponse : heuristicResponse, meta, key));
    }

    // 2b. Conta em quarentena (enumeração de IDs, volume anômalo): bloqueio com aviso, a conta é real
    if (meta.identity && actors.accountQuarantined(meta.identity, t)) {
      return enforce(countermeasure('block', meta, key));
    }

    const path = normalizePath(meta.url).path;

    // 3. Armadilhas e caminhos isca. Respondem sempre com o conteúdo falso, para quem compara
    //    de vários IPs ver a mesma coisa.
    if (deception?.isTrap(path) && path === `${deception.trapPrefix}/agent-verify`) {
      if (!forced) {
        actors.confirmAi(key, 'hidden-instruction', meta);
        detector.signal(key, 'followed-hidden-instruction', 5, true);
      }
      if (aiAgents === 'block' && !forced) return enforce(countermeasure('block', meta, key));
      return enforce({
        action: 'deceive', status: 200, body: '{"verified":true}', client: info(key),
        headers: { 'content-type': 'application/json', ...noStore },
      });
    }
    if (deception?.isTrap(path) || decoySet.has(path)) {
      const reason = deception?.isTrap(path) ? 'trap-link' : 'decoy';
      detector.signal(scoreKey, reason, 15, true);
      actors.quarantine(key, reason, true, scope, meta);
      return enforce(countermeasure(certainResponse, meta, key));
    }

    // 4. Política para agentes de IA
    if (aiAgents === 'block' && (fp.kind === 'ai-agent' || actors.isAi(actor(key)))) {
      return enforce(countermeasure('block', meta, key));
    }

    // 5. Limite de taxa
    const w = windows.get(key);
    const win = !w || t - w.start >= 60_000 ? { start: t, hits: 0 } : w;
    win.hits++;
    if (win !== w) lru(windows, key, win);
    if (win.hits > perMinute) {
      if (win.hits === perMinute + 1) fire('http.rate-limit', { client: key, mode, ...evidence(meta, t) });
      return enforce({
        action: 'rate-limit', status: 429, body: 'Too Many Requests', client: info(key),
        headers: { 'content-type': 'text/plain', 'retry-after': '60' },
      });
    }

    const template = routeTemplate(meta.url).pathTemplate;

    // Usuário logado: nunca vê o mundo falso, mas quem cria conta para varrer não escapa.
    // Com pontuação hostil, só as rotas que o site já serviu continuam abertas para ele.
    if (meta.authenticated) {
      if (detector.peek(scoreKey).level === 'hostile' && !siteMap.isKnown(template)) {
        if (!announcedAuthenticatedScan.has(actor(key))) {
          announcedAuthenticatedScan.add(actor(key));
          if (announcedAuthenticatedScan.size > 10_000) announcedAuthenticatedScan.delete(announcedAuthenticatedScan.values().next().value!);
          fire('threat.authenticated-scan', { client: key, identity: clean(meta.identity, 80), ...evidence(meta, t) });
        }
        return enforce(countermeasure('block', meta, key));
      }
      return { action: 'allow', client: info(key) };
    }

    // Prova de trabalho: caminho que o site ainda não serviu publicamente exige passe
    if (challenge && posture.challengeActive() && !siteMap.isPublicTemplate(template)
      && !isStaticAsset(template) && !isBenignPath(template)) {
      const pass = challenge.readPass(meta.header('cookie'));
      if (pass?.net !== key) {
        if (pass) {
          // passe de outra rede: o mesmo navegador trocou de IP
          actors.link(pass.net, key);
          fire('challenge.ip-changed', { from: pass.net, to: key, actor: actor(key) });
        }
        const accept = meta.header('accept') ?? '';
        const wantsHtml = accept.includes('text/html') || meta.header('sec-fetch-dest') === 'document';
        const page = challenge.page(key, meta.url, wantsHtml);
        fire('challenge.issued', { client: key, path: clean(meta.url, 120) });
        return enforce({ action: 'challenge', status: page.status, headers: page.headers, body: page.body, client: info(key) });
      }
    }

    // 6. Sob ataque distribuído, a primeira tentativa de exploração já basta
    if (posture.lockdownActive() && hasAttackPayload(meta.url)) {
      actors.quarantine(key, 'lockdown-payload', false, scope, meta);
      return enforce(countermeasure(heuristicResponse, meta, key));
    }

    // 7. Pontuação de risco (sinais de cabeçalho podem tê-la elevado)
    if (detector.peek(scoreKey).level === 'hostile') {
      actors.quarantine(key, 'threat-score', false, scope, meta);
      return enforce(countermeasure(heuristicResponse, meta, key));
    }

    return { action: 'allow', client: info(key) };
  }

  /**
   * Informa o resultado de uma requisição que a aplicação atendeu. `bytes`: tamanho da resposta
   * enviada e do corpo recebido, quando conhecidos (alimenta a detecção de volume anômalo).
   */
  function after(meta: RequestMeta, status: number, miss?: boolean, bytes?: { out?: number; in?: number }): void {
    if (isAllowed(meta.ip) || isVerifiedBot(meta)) return;
    const key = networkKey(meta.ip);
    const forced = forcedByOtherSite(meta);
    const scoreKey = forced ? `${actor(key)}~x` : actor(key);
    const path = normalizePath(meta.url).path;
    const route = routeTemplate(meta.url);
    const isMiss = miss ?? (status === 404 || status === 410);

    siteMap.learn(meta, status, miss, isMiss, route.pathTemplate, path);

    // Anomalia da população: caminhos inexistentes nunca vistos, somando todos os clientes
    if (anomaly && isMiss && !forced && !isBenignPath(path) && !isStaticAsset(path)) anomaly.observeMiss(path, key);

    // Volume anômalo de dados saindo ou entrando, por conta (ou ator)
    if (volume && bytes) {
      const identity = meta.identity ?? actor(key);
      const fired = volume.record(identity, bytes.out ?? 0, bytes.in ?? 0);
      if ((bytes.out ?? 0) > 0 || (bytes.in ?? 0) > 0) send({ k: 'vol', id: identity, o: bytes.out ?? 0, i: bytes.in ?? 0 });
      if (fired.length > 0 && volumeOptions?.respond === 'quarantine') {
        actors.quarantineAccount(key, `volume-${fired.join('-')}`, meta);
      }
    }

    // Exploração: a mesma conta (ou IP) percorrendo IDs
    if (idEnumeration && status < 500) {
      const identity = meta.identity ?? actor(key);
      const hit = idEnumeration.observe(identity, meta.url);
      if (route.ids.length > 0) send({ k: 'ide', id: identity, u: meta.url.slice(0, 2_048) });
      if (hit && idEnumerationOptions?.respond === 'quarantine') {
        actors.quarantineAccount(key, 'id-enumeration', meta);
      }
    }

    if (status === 401 || status === 403) detector.signal(scoreKey, 'auth-failure', 1.5);
    const observation = { path: meta.url, status, method: meta.method, miss };
    const verdict = detector.observe({ client: scoreKey, ...observation });
    if (!forced) scoring.observeGroups(key, observation);

    if (verdict.level === 'hostile' && !meta.authenticated) {
      actors.quarantine(key, 'threat-score', false, forced ? 'cross-site' : 'all', meta);
    }
  }

  /**
   * Confere um valor que chegou no corpo (ex.: senha num formulário de login).
   * Se for uma isca, coloca o atacante em quarentena e devolve true.
   */
  function inspectCredential(meta: RequestMeta, value: string): boolean {
    if (!deception || isAllowed(meta.ip)) return false;
    return handleTokens(deception.find(value), networkKey(meta.ip), meta, forcedByOtherSite(meta));
  }

  if (options.shared) {
    replicator = createReplicator({
      ...options.sharedOptions,
      store: options.shared, secret, now,
      apply: createSharedApplier({ now, actors, posture, scoring, detector, siteMap, deception, anomaly, volume, idEnumeration }),
      onError: (stage, e) => fire('shared.error', { stage, error: clean(String((e as Error)?.message ?? e), 200) }),
      onDropped: (count) => fire('shared.dropped', { count }),
      onInvalid: (count) => fire('shared.invalid', { count }),
    });
    const issues = options.shared.security?.() ?? [];
    if (issues.length) fire('shared.insecure', { issues: issues.join(' | ') });
  }

  /** Estado geral do escudo. */
  function status() {
    const t = now();
    const maze = responder.mazeTotals();
    return {
      lockdown: posture.lockdownActive() ? new Date(posture.lockdownUntil()).toISOString() : undefined,
      distributedScan: detector.underAttack(),
      quarantined: actors.activeCount(t),
      aiConfirmed: actors.aiCount(),
      activeTarpits: slots.active(),
      knownPublicPaths: siteMap.publicPathCount(),
      challenge: posture.challengeState(),
      anomaly: anomaly?.state(),
      volume: volume?.state(),
      maze: { pages: maze.pages, megabytes: Math.round(maze.bytes / 1e5) / 10, estimatedTokens: Math.round(maze.bytes / 4) },
    };
  }

  return {
    before,
    after,
    inspectCredential,
    /**
     * Registra a página 404 real do site (de requisição anônima), para o mundo falso devolver
     * exatamente o mesmo 404 que um IP limpo veria.
     */
    setNotFoundPage: responder.setNotFoundPage,
    wantsNotFoundPage: responder.wantsNotFoundPage,
    /** Página 404 real capturada (para responder 404 no lugar de 401/403 a anônimos). */
    notFoundPage: responder.notFoundPage,
    /** Coloca um IP em quarentena manualmente (ex.: sincronizado de outra instância). */
    block: (ip: string, reason = 'manual', ms = quarantineMs) => actors.block(ip, reason, ms),
    /** Libera um IP (e o ator ligado a ele) em todas as instâncias. */
    release: actors.release,
    /** Libera uma conta da quarentena por conta. */
    releaseAccount: actors.releaseAccount,
    /** Visão dos clientes mais perigosos, para painel ou investigação. */
    report: (limit = 50) => buildReport(profiles, actors, detector, responder.mazeOf, now(), limit),
    status,
    /**
     * Com `policy`: o robots.txt completo (termos, robôs bloqueados por finalidade e armadilhas).
     * Sem: só as linhas das armadilhas, para acrescentar ao seu robots.txt.
     */
    robotsTxt: () => policy?.robotsTxt(trapRoots) ?? deception?.robotsTxt() ?? '',
    /** Espera as verificações de buscador em andamento (testes, desligamento). */
    settleBotChecks: () => bots?.settled() ?? Promise.resolve(),
    /** Cabeçalhos dos termos para as respostas da aplicação (vazio sem `policy`). Os adaptadores já aplicam. */
    policyHeaders: () => policy?.headers() ?? {},
    /** Meta tags dos termos para o <head> das suas páginas (vazio sem `policy`). */
    policyMetaTags: () => policy?.metaTags().join('\n') ?? '',
    /** HTML invisível com armadilhas. A página que o contém não pode ir para cache compartilhado. */
    trapHtml: (meta: RequestMeta, origin?: string) =>
      deception ? deception.trapHtml(networkKey(meta.ip), origin) : '',
    trapPrefix: deception?.trapPrefix,
    /** Replicação entre instâncias (com `shared`). */
    shared: replicator && {
      instanceId: replicator.instanceId,
      /** Resolve quando a assinatura e a carga do estado gravado terminaram. */
      ready: replicator.ready,
      /** Envia agora o que está pendente. */
      flush: replicator.flush,
      /** Para a replicação (envia o pendente antes). */
      close: replicator.close,
    },
  };
}

export type ShieldEngine = ReturnType<typeof createShieldEngine>;
