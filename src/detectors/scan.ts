import { emit, type EventSink } from '../core/events.ts';

export type ScanLevel = 'ok' | 'suspicious' | 'hostile';

export interface ScanObservation {
  /** Identificador do cliente (IP, rede, sessão, usuário). */
  client: string;
  /** Caminho cru da requisição, com query se houver. */
  path: string;
  status: number;
  method?: string;
  /** Força o veredito de "não existe". Útil em SPA, que responde 200 para tudo. */
  miss?: boolean;
}

export interface ScanVerdict {
  level: ScanLevel;
  score: number;
  /** Motivos que pontuaram nesta requisição. */
  reasons: string[];
}

export interface ScanOptions {
  /** Pontuação que gera alerta. Padrão 6. */
  suspiciousAt?: number;
  /** Pontuação que caracteriza ataque (o escudo coloca em quarentena). Padrão 15. */
  hostileAt?: number;
  /** A pontuação cai pela metade a cada intervalo destes. Padrão 10 min. */
  halfLifeMs?: number;
  /**
   * Horizonte longo, contra varredura lenta: a mesma pontuação acumulada com meia-vida
   * de 24 h, com limites próprios. Padrão: suspeito 15, hostil 30.
   */
  longHalfLifeMs?: number;
  longSuspiciousAt?: number;
  longHostileAt?: number;
  /**
   * Multiplicador dos limites por cliente (1 = normal, 0.5 = metade). O escudo usa para
   * variar o limite por cliente (atacante não consegue medir o limite num IP e reaproveitar
   * em outro) e para endurecer durante ataque distribuído.
   */
  factor?: (client: string) => number;
  /** Caminhos ausentes que não contam (favicon, robots.txt...). */
  ignore?: RegExp;
  maxClients?: number;
  /**
   * Caminhos SENSÍVEIS inexistentes distintos (ou tentativas de exploração), somando todos os
   * clientes, que caracterizam varredura distribuída. Padrão 30.
   */
  distributedAt?: number;
  onEvent?: EventSink;
  now?: () => number;
  /** Chamado a cada ponto somado localmente (para replicar entre instâncias). */
  onPoints?: (client: string, points: number) => void;
  /** Chamado a cada caminho novo na contagem global de varredura distribuída. */
  onGlobal?: (hash: number, client: string) => void;
}

// Navegadores e robôs legítimos pedem estes arquivos mesmo quando não existem.
const BENIGN =
  /^\/(favicon\.ico|apple-touch-icon[^/]*\.png|robots\.txt|sitemap[^/]*\.xml|ads\.txt|humans\.txt|manifest\.json|site\.webmanifest|browserconfig\.xml|\.well-known\/.*)$|\.map$/;

// Página com imagem quebrada gera vários 404 legítimos. Pesa pouco.
const ASSET = /\.(png|jpe?g|gif|webp|avif|svg|ico|css|m?js|woff2?|ttf|eot|mp4|webm|mp3)$/;

// Nomes que quem mapeia o sistema procura. Só pontuam quando o caminho NÃO existe.
const SENSITIVE = new RegExp(
  '(?:^|[/._-])(?:' +
    [
      'adm', 'admin', 'administrator', 'administrador', 'administracao', 'painel', 'panel', 'manager',
      'gerenciador', 'restrito', 'interno', 'internal', 'private', 'secret', 'console', 'cpanel', 'dashboard',
      'login', 'signin', 'auth', 'backup', 'backups', 'bkp', 'bak', 'old', 'dump', 'sql', 'db', 'database',
      'config', 'conf', 'settings', 'setup', 'install', 'debug', 'test', 'dev', 'staging', 'tmp', 'temp',
      'api-docs', 'swagger', 'swagger-ui', 'openapi', 'graphql', 'graphiql', 'actuator', 'metrics',
      'server-status', 'phpinfo', 'phpmyadmin', 'pma', 'wp-[a-z]+', 'xmlrpc', 'cgi-bin', 'shell', 'cmd',
      'upload', 'uploads', '\\.git', '\\.svn', '\\.hg', '\\.env', '\\.ds_store', '\\.htaccess', '\\.htpasswd',
      '\\.aws', '\\.ssh', 'web\\.config', 'id_rsa', 'credentials',
    ].join('|') +
    ')(?=[/._-]|$)|(\\.(bak|old|orig|save|swp|sql|sqlite|db|zip|tar|tgz|gz|7z|rar|log|ini|conf|cfg|ya?ml|env|pem|key|p12|pfx)|~)$',
);

// Assinaturas de exploração. Pontuam sempre, exista o caminho ou não.
const PAYLOAD =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: o byte nulo é justamente uma assinatura de ataque
  /\.\.[/\\]|%2e%2e|%252e|%00|\x00|\$\{jndi:|<script|javascript:|union(\s|\+|%20)+(all(\s|\+|%20)+)?select|\/etc\/(passwd|shadow)|win\.ini|boot\.ini|\bcmd\.exe|;\s*(ls|id|cat|wget|curl|uname)\b|\|\s*(id|whoami|uname)\b|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\s*\d|benchmark\(|waitfor\s+delay|\{\{\s*\d+\s*\*\s*\d+\s*\}\}/;

/** Arquivo estático (imagem, CSS, JS, fonte). */
export function isStaticAsset(path: string): boolean {
  return ASSET.test(path);
}

/** Caminho que navegadores e robôs legítimos pedem mesmo sem existir (favicon, robots.txt...). */
export function isBenignPath(path: string): boolean {
  return BENIGN.test(path);
}

/** O caminho tem nome que quem mapeia sistemas procura (admin, backup, .git, .env...). */
export function isSensitivePath(path: string): boolean {
  return SENSITIVE.test(path);
}

/** O caminho ou a query contém assinatura de exploração (../, UNION SELECT, ${jndi:...). */
export function hasAttackPayload(rawUrl: string): boolean {
  return PAYLOAD.test(rawUrl.toLowerCase()) || PAYLOAD.test(normalizePath(rawUrl).full);
}

const UNUSUAL_METHODS = new Set(['TRACE', 'TRACK', 'PROPFIND', 'DEBUG', 'CONNECT']);

const RANK: Record<ScanLevel, number> = { ok: 0, suspicious: 1, hostile: 2 };

function fnv(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return h >>> 0;
}

const forLog = (s: string) => s.replace(/[^\x21-\x7e]/g, '?').slice(0, 100);

/** Decodifica e padroniza o caminho, para `/%2eenv`, `//admin/` e `/ADMIN` serem o mesmo alvo. */
export function normalizePath(raw: string): { path: string; full: string; malformed: boolean } {
  let malformed = false;
  const decode = (s: string) => {
    try {
      return decodeURIComponent(s);
    } catch {
      malformed = true;
      return s;
    }
  };
  const target = raw.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '') || '/';
  const q = target.indexOf('?');
  let path = decode(q === -1 ? target : target.slice(0, q))
    .toLowerCase()
    .replace(/\\/g, '/')
    .replace(/\/{2,}/g, '/');
  if (!path.startsWith('/')) path = `/${path}`;
  // laço e não `/\/+$/`: a regex é quadrática numa sequência de barras (hoje a linha acima já as
  // junta, mas a proteção não pode depender da ordem das linhas)
  if (path.length > 1) {
    let end = path.length;
    while (end > 1 && path.charCodeAt(end - 1) === 47) end--;
    path = path.slice(0, end);
  }
  return { path: path.slice(0, 256), full: decode(target).toLowerCase(), malformed };
}

interface ClientState {
  /** Pontuação de curto prazo. */
  score: number;
  /** Pontuação de longo prazo (varredura lenta). */
  long: number;
  t: number;
  seen: Set<number>;
  parents: Map<number, number>;
  recent: string[];
  /** Sinais que só pontuam uma vez por ciclo (ex.: User-Agent de ferramenta). */
  once: Set<string>;
  level: ScanLevel;
}

/**
 * Detecta enumeração de caminhos: muitos endereços inexistentes e distintos, irmãos
 * (/app, /adm, /admin), nomes sensíveis e assinaturas de exploração. A pontuação decai
 * com o tempo em dois horizontes: um usuário que erra um endereço nunca chega perto do
 * limite, e quem varre devagar acumula no horizonte longo.
 */
export function createScanDetector(options: ScanOptions = {}) {
  const {
    suspiciousAt = 6, hostileAt = 15, halfLifeMs = 10 * 60_000,
    longHalfLifeMs = 24 * 60 * 60_000, longSuspiciousAt = 15, longHostileAt = 30,
    factor, ignore = BENIGN, maxClients = 20_000, distributedAt = 30, onEvent, now = Date.now, onPoints, onGlobal,
  } = options;
  const clients = new Map<string, ClientState>();
  const global = { score: 0, t: now(), seen: new Set<number>(), sources: new Set<string>(), alerted: false };

  const decay = (score: number, from: number, to: number, half = halfLifeMs) =>
    score * 0.5 ** (Math.max(0, to - from) / half);

  function levelOf(client: string, short: number, long: number): ScanLevel {
    const f = factor?.(client) ?? 1;
    if (short >= hostileAt * f || long >= longHostileAt * f) return 'hostile';
    if (short >= suspiciousAt * f || long >= longSuspiciousAt * f) return 'suspicious';
    return 'ok';
  }

  function trackGlobal(hash: number, client: string, t: number, silent = false) {
    global.score = decay(global.score, global.t, t);
    global.t = t;
    if (global.score < 0.5) {
      global.score = 0;
      global.seen.clear();
      global.sources.clear();
      global.alerted = false;
    }
    if (global.seen.has(hash)) return;
    if (global.seen.size >= 10_000) global.seen.clear();
    global.seen.add(hash);
    global.score += 1;
    if (global.sources.size < 1_000) global.sources.add(client);
    if (!silent) onGlobal?.(hash, client);
    // Dado de outra instância só acumula: o alerta sai na próxima observação local.
    if (silent) return;
    // Exige vários clientes: um varredor sozinho já é pego individualmente.
    if (!global.alerted && global.score >= distributedAt && global.sources.size >= 5) {
      global.alerted = true;
      emit(onEvent, 'threat.distributed-scan', {
        distinctPaths: Math.round(global.score),
        clients: global.sources.size,
      });
    } else if (global.alerted && global.score < distributedAt / 2) {
      global.alerted = false;
    }
  }

  function touch(client: string, t: number): ClientState {
    let s = clients.get(client);
    if (s) {
      clients.delete(client);
      s.score = decay(s.score, s.t, t);
      s.long = decay(s.long, s.t, t, longHalfLifeMs);
      s.t = t;
      if (s.score < 0.5) s.score = 0;
      if (s.long < 0.5) {
        s.long = 0;
        s.seen.clear();
        s.parents.clear();
        s.once.clear();
        s.recent = [];
      }
      if (s.score === 0 && s.long === 0) s.level = 'ok';
    } else {
      s = { score: 0, long: 0, t, seen: new Set(), parents: new Map(), recent: [], once: new Set(), level: 'ok' };
    }
    clients.set(client, s);
    if (clients.size > maxClients) clients.delete(clients.keys().next().value!);
    return s;
  }

  function settle(client: string, s: ClientState, reasons: Set<string>): ScanVerdict {
    const level = levelOf(client, s.score, s.long);
    const score = Math.round(Math.max(s.score, s.long * (hostileAt / longHostileAt)) * 10) / 10;
    if (RANK[level] > RANK[s.level]) {
      emit(onEvent, `threat.${level}`, {
        client,
        score,
        reasons: [...reasons].join(','),
        recentMisses: s.recent.join(' '),
      });
    }
    s.level = level;
    return { level, score, reasons: [...reasons] };
  }

  /** Analisa uma requisição já respondida (caminho, status, método). */
  function observe(o: ScanObservation): ScanVerdict {
    const t = now();
    const s = touch(o.client, t);
    const reasons = new Set<string>();
    const add = (points: number, reason: string) => {
      s.score += points;
      s.long += points;
      reasons.add(reason);
      onPoints?.(o.client, points);
    };

    const { path, full, malformed } = normalizePath(o.path);
    if (PAYLOAD.test(o.path.toLowerCase()) || PAYLOAD.test(full)) {
      add(5, 'attack-payload');
      trackGlobal(fnv(full), o.client, t);
    }
    if (malformed) add(1, 'malformed-encoding');
    if (o.method && UNUSUAL_METHODS.has(o.method.toUpperCase())) add(2, 'unusual-method');

    const miss = o.miss ?? (o.status === 404 || o.status === 410);
    if (miss && !ignore.test(path)) {
      const hash = fnv(path);
      if (!s.seen.has(hash)) {
        if (s.seen.size < 256) s.seen.add(hash);
        if (ASSET.test(path)) {
          add(0.25, 'missing-asset');
        } else {
          add(1, 'new-miss');
          if (SENSITIVE.test(path)) {
            add(2, 'sensitive-path');
            trackGlobal(hash, o.client, t);
          }
          const parent = fnv(path.slice(0, path.lastIndexOf('/')) || '/');
          const siblings = (s.parents.get(parent) ?? 0) + 1;
          if (s.parents.size < 128 || s.parents.has(parent)) s.parents.set(parent, siblings);
          if (siblings >= 3) add(1, 'sibling-enumeration');
        }
        s.recent.push(forLog(path));
        if (s.recent.length > 5) s.recent.shift();
      }
    }
    return settle(o.client, s, reasons);
  }

  /**
   * Soma um sinal externo (User-Agent de ferramenta, falha de login, armadilha...).
   * Com `once`, o sinal só pontua uma vez até a pontuação do cliente zerar.
   */
  function signal(client: string, reason: string, points: number, once = false): ScanVerdict {
    const s = touch(client, now());
    const reasons = new Set<string>();
    if (!(once && s.once.has(reason))) {
      if (once) s.once.add(reason);
      s.score += points;
      s.long += points;
      reasons.add(reason);
      onPoints?.(client, points);
    }
    return settle(client, s, reasons);
  }

  /** Estado atual do cliente, já com o decaimento aplicado, sem registrar nada. */
  function peek(client: string): { level: ScanLevel; score: number; recentMisses: string[] } {
    const s = clients.get(client);
    if (!s) return { level: 'ok', score: 0, recentMisses: [] };
    const t = now();
    const short = decay(s.score, s.t, t);
    const long = decay(s.long, s.t, t, longHalfLifeMs);
    const score = Math.max(short, long * (hostileAt / longHostileAt));
    return { level: levelOf(client, short, long), score: Math.round(score * 10) / 10, recentMisses: [...s.recent] };
  }

  /** Há varredura distribuída em curso. */
  const underAttack = () => global.alerted;

  /**
   * Soma pontos vindos de outra instância. Só acumula: não emite evento nem muda o nível
   * anunciado; quem anuncia é a instância que atender a próxima requisição do cliente.
   */
  function absorb(client: string, points: number) {
    if (!(points > 0) || points > 1_000) return;
    const s = touch(client, now());
    s.score += points;
    s.long += points;
  }

  /** Caminho de varredura distribuída visto por outra instância. */
  const absorbGlobal = (hash: number, client: string) => trackGlobal(hash >>> 0, client, now(), true);

  return { observe, signal, peek, underAttack, absorb, absorbGlobal };
}
