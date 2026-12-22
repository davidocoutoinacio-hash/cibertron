import type { EventSink } from './events.ts';
import type { ClientKind } from '../detectors/fingerprint.ts';
import type { AnomalyOptions } from '../detectors/anomaly.ts';
import type { IdEnumerationOptions } from '../detectors/exploit.ts';
import type { ScanLevel, ScanOptions } from '../detectors/scan.ts';
import type { VolumeOptions } from '../detectors/volume.ts';
import type { DeceptionOptions } from '../deception/honeytokens.ts';
import type { ReplicatorOptions } from '../shared/replicator.ts';
import type { SharedStore } from '../shared/protocol.ts';
import type { PolicyOptions } from '../policy/policy.ts';
import type { BotProvider, BotResolver } from '../detectors/bots.ts';

/** Requisição em formato neutro: os adaptadores (Node, Fetch) convertem para isto. */
export interface RequestMeta {
  /** IP do cliente, já resolvido (veja `clientIpBehindProxy`). */
  ip: string;
  method: string;
  /** Caminho com query, como chegou. */
  url: string;
  header(name: string): string | undefined;
  /** Chegou por HTTPS. Liga as checagens de navegador falsificado. */
  secure?: boolean;
  port?: number;
  /** Só parte dos cabeçalhos é conhecida (ex.: análise de log). */
  partialHeaders?: boolean;
  /** Nomes dos cabeçalhos na ordem de chegada (identifica a pilha HTTP do cliente). */
  headerNames?: readonly string[];
  /** Impressão digital TLS (ex.: JA4 fornecido pela CDN). Liga clientes que trocam de IP. */
  tlsFingerprint?: string;
  /**
   * A requisição traz sessão VÁLIDA de uma conta real (sua aplicação confirma). Quarentena por
   * heurística não se aplica a ela: um usuário logado pego por engano não pode ver um painel falso,
   * e uma conta abusada se resolve na própria conta. Iscas usadas valem sempre.
   */
  authenticated?: boolean;
  /** Identidade da conta (ex.: id do usuário), para detectar exploração por conta e não só por IP. */
  identity?: string;
}

/** Como neutralizar um cliente em quarentena. */
export type Countermeasure =
  /** 403 com aviso. Claro para um humano que caiu por engano; revela ao atacante que foi pego. */
  | 'block'
  /** Resposta lenta, a conta-gotas: prende o agente e gasta o tempo e os tokens dele. */
  | 'tarpit'
  /**
   * Mundo falso: páginas públicas já conhecidas seguem reais (o atacante não percebe a troca),
   * caminhos sensíveis recebem conteúdo falso cheio de iscas, o resto recebe o 404 real do site.
   */
  | 'deceive';

export interface ShieldOptions {
  /**
   * Segredo da instalação: assina as iscas e varia formatos e limites. Use o mesmo em todas as
   * instâncias e mantenha fora do código. Padrão: aleatório por processo.
   */
  secret?: string;
  /** Requisições por minuto por cliente antes de 429. Padrão 120. */
  perMinute?: number;
  /** Duração da quarentena. Padrão 30 min. */
  quarantineMs?: number;
  /** Caminhos isca extras, além dos padrão. */
  decoys?: readonly string[];
  /** Ajuste do detector de varredura e da pontuação de risco. */
  scan?: Omit<ScanOptions, 'onEvent' | 'now' | 'factor'>;
  /** Iscas e armadilhas. `false` desliga. */
  deception?: Omit<DeceptionOptions, 'now'> | false;
  /**
   * Resposta à quarentena. `certain`: isca usada, armadilha, caminho isca.
   * `heuristic`: pontuação de risco alta. Padrão: `deceive` para os dois.
   */
  respond?: { certain?: Countermeasure; heuristic?: Countermeasure };
  /** Agentes de IA (declarados ou revelados por armadilha): só identificar, ou bloquear. Padrão 'allow'. */
  aiAgents?: 'allow' | 'block';
  /** IPs ou redes (CIDR) nunca tratados, ex.: seu pentest autorizado e seu monitoramento. */
  allowIps?: readonly string[];
  /**
   * Verificação de buscadores por DNS reverso confirmado. Ligada por padrão. Quem diz ser
   * Googlebot, Bingbot, Applebot, YandexBot ou Baiduspider e É mesmo passa sem limite de taxa,
   * prova de trabalho, pontuação nem mundo falso (o Google nunca indexa as iscas). Quem diz ser
   * e não é ganha `spoofedPoints` na pontuação. `false` desliga (não faz consulta de DNS).
   */
  verifiedBots?: false | {
    /** Substitui a lista padrão (`SEARCH_BOT_PROVIDERS`). */
    providers?: readonly BotProvider[];
    /** Acrescenta à lista padrão, ex.: GPTBot com as faixas de IP que a OpenAI publica. */
    extra?: readonly BotProvider[];
    /** Pontos para quem finge ser buscador. Padrão 8 (suspeito; hostil a partir de 15). */
    spoofedPoints?: number;
    resolver?: BotResolver;
    ttlMs?: number;
    maxPending?: number;
    timeoutMs?: number;
  };
  tarpit?: { maxConcurrent?: number; durationMs?: number; intervalMs?: number };
  /** Aviso nas respostas de bloqueio. `false` remove. */
  notice?: string | false;
  /** Limites variam ±20% por cliente, para que medi-los num IP não sirva em outro. Padrão true. */
  jitter?: boolean;
  /** Duração do endurecimento após detectar ataque distribuído. Padrão 15 min. */
  lockdownMs?: number;
  /** Máximo de eventos por tipo por minuto; o excesso vira um resumo. Padrão 100. */
  eventsPerMinute?: number;
  /**
   * Prova de trabalho para caminhos que o site ainda não serviu publicamente.
   * 'anomaly' (padrão): liga por `durationMs` quando há anomalia ou varredura distribuída.
   * 'always': sempre ligada. 'off': nunca.
   */
  challenge?: { mode?: 'off' | 'anomaly' | 'always'; difficulty?: number; passMs?: number; durationMs?: number };
  /**
   * Rotas públicas conhecidas de antemão (aceita `:id`, ex.: `/produtos/:id`): nunca exigem prova
   * de trabalho. As demais o escudo aprende sozinho ao vê-las responder 2xx/3xx.
   */
  publicPaths?: readonly string[];
  /**
   * Volume anômalo de dados (saída e entrada) por conta ou IP.
   * `respond`: 'alert' (padrão) só registra; 'quarantine' corta o acesso, inclusive de usuário logado.
   */
  volume?: (Omit<VolumeOptions, 'onEvent' | 'now'> & { respond?: 'alert' | 'quarantine' }) | false;
  /**
   * Estado compartilhado entre instâncias (veja `redisStore`). Exige o mesmo `secret` em todas.
   * Cada instância decide em memória; quarentenas, pontos, ligações e iscas são replicados.
   */
  shared?: SharedStore;
  /**
   * Labirinto: intranet falsa e infinita servida dentro das armadilhas, para agentes gastarem
   * tokens e tempo e se perderem. `roots`: raízes extras que NÃO existem na sua aplicação
   * (entram no robots.txt como proibidas e valem como armadilha). `pagesPerMinute`: orçamento
   * por atacante (depois, 429 plausível). `delayMs`: entrega cada página aos poucos. `false` desliga.
   */
  /**
   * Termos para robôs e agentes de IA (robots.txt, ai.txt, llms.txt, tdmrep.json, security.txt,
   * página de termos). O escudo serve os arquivos e acrescenta cabeçalhos às respostas. O
   * robots.txt já inclui as armadilhas. Não impede acesso: registra que ele não foi autorizado.
   */
  policy?: PolicyOptions;
  maze?: {
    roots?: readonly string[]; language?: 'pt' | 'en'; pageBytes?: number; pagesPerMinute?: number; delayMs?: number;
  } | false;
  sharedOptions?: Pick<ReplicatorOptions, 'instanceId' | 'flushMs' | 'persistPerMinute' | 'maxAgeMs'>;
  /** Anomalia da população (atacante cuidadoso). `false` desliga. */
  anomaly?: Omit<AnomalyOptions, 'onEvent' | 'now'> | false;
  /**
   * Enumeração de IDs (exploração de falha de autorização), por conta ou IP.
   * `respond`: 'alert' (padrão) só registra; 'quarantine' corta o acesso, inclusive de usuário logado.
   */
  idEnumeration?: (Omit<IdEnumerationOptions, 'onEvent' | 'now'> & { respond?: 'alert' | 'quarantine' }) | false;
  /** 'monitor' calcula, registra e nunca bloqueia. Comece por aqui. */
  mode?: 'enforce' | 'monitor';
  maxClients?: number;
  onEvent?: EventSink;
  now?: () => number;
}

export interface ClientInfo {
  /** IP (ou rede /64 no IPv6). */
  key: string;
  /** Atacante: vários IPs ligados por isca reutilizada compartilham o mesmo ator. */
  actor: string;
  kind: ClientKind;
  name?: string;
  /** Revelou-se como IA ao seguir a instrução escondida. */
  aiConfirmed: boolean;
  level: ScanLevel;
  score: number;
  /** Está em quarentena, mas esta requisição foi liberada para uma página pública (mundo falso). */
  quarantined?: boolean;
}

export type Decision =
  | { action: 'allow'; client: ClientInfo }
  | {
      action: 'block' | 'deceive' | 'rate-limit' | 'tarpit' | 'challenge' | 'serve';
      status: number;
      headers: Record<string, string>;
      body: string | ReadableStream<Uint8Array>;
      client: ClientInfo;
    };
