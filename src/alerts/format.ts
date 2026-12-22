/**
 * Alertas para SIEM: severidade, pseudonimização de IP e os formatos de saída (JSON, CEF, syslog).
 *
 * Os detalhes dos eventos trazem texto do atacante (caminho, User-Agent). Todo formato aqui escapa
 * o que o seu leitor trataria como estrutura: o atacante não consegue forjar campos, linhas ou
 * alertas inteiros no seu SIEM.
 */
import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import type { SecurityEvent } from '../core/events.ts';
import { subnetKey } from '../core/network.ts';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

/** Escala 0–10 (a do CEF). */
export const SEVERITY_SCORE: Record<Severity, number> = { info: 1, low: 3, medium: 5, high: 8, critical: 10 };

/** Severidade padrão de cada evento do escudo. */
export const EVENT_SEVERITY: Readonly<Record<string, Severity>> = {
  // prova de ataque: isca usada, quarentena, agente confirmado, Redis sem TLS
  'honeytoken.used': 'critical',
  'threat.quarantine': 'critical',
  'threat.account-quarantine': 'critical',
  'ai.agent-confirmed': 'critical',
  'ai.agent-token': 'critical',
  'shared.insecure': 'critical',
  'threat.hostile': 'high',
  'threat.lockdown': 'high',
  'threat.distributed-scan': 'high',
  'threat.group-hostile': 'high',
  'threat.id-enumeration': 'high',
  'threat.volume': 'high',
  'threat.authenticated-scan': 'high',
  'bot.spoofed': 'high',
  'challenge.ip-changed': 'high',
  'shared.invalid': 'high',
  'threat.suspicious': 'medium',
  'threat.anomaly': 'medium',
  'maze.progress': 'medium',
  'actor.linked': 'medium',
  'ai.agent-declared': 'medium',
  'http.rate-limit': 'medium',
  'http.config-warning': 'medium',
  'shared.error': 'medium',
  'shared.dropped': 'medium',
  'tool.denied': 'medium',
  'challenge.enabled': 'low',
  'challenge.issued': 'low',
  'challenge.solved': 'low',
  'tarpit.released': 'low',
  'events.suppressed': 'low',
  'bot.verified': 'info',
  'tool.allowed': 'info',
};

/** Evento desconhecido (de outra versão ou seu): ameaça vale alto, o resto, médio. */
export function severityOf(type: string, overrides?: Partial<Record<string, Severity>>): Severity {
  return overrides?.[type] ?? EVENT_SEVERITY[type] ?? (type.startsWith('threat.') ? 'high' : 'medium');
}

export interface Alert {
  /** ISO 8601, UTC. */
  timestamp: string;
  type: string;
  severity: Severity;
  /** 0–10. */
  score: number;
  /** Máquina que gerou o alerta. */
  host: string;
  app: string;
  detail: Record<string, string | number | boolean>;
}

/**
 * Como os IPs saem nos alertas. IP é dado pessoal (LGPD/GDPR):
 * - `full`: como chegou (o SIEM precisa dele para bloquear e investigar);
 * - `truncate`: só a rede (/24 no IPv4, /48 no IPv6);
 * - `hash`: HMAC do IP com uma chave sua; o mesmo IP dá sempre o mesmo código, então o SIEM ainda
 *   correlaciona, mas quem lê o alerta não descobre o IP sem a chave.
 */
export type IpMode = 'full' | 'truncate' | 'hash';

/** Pseudonimiza todos os IPs dentro de um texto (`1.2.3.4`, `a, b`, `2001:db8::/64`, `1.2.3.4:80`). */
export function ipMasker(mode: IpMode, key?: string): (text: string) => string {
  if (mode === 'full') return (text) => text;
  if (mode === 'hash' && (!key || key.length < 16)) {
    // sem chave, o IPv4 inteiro (4 bilhões) se desfaz por força bruta em minutos
    throw new Error('cibertron: ip "hash" exige `ipKey` com pelo menos 16 caracteres');
  }
  const one = (ip: string) => {
    if (mode === 'truncate') return subnetKey(ip);
    return `ip-${createHmac('sha256', key!).update(ip.toLowerCase()).digest('hex').slice(0, 16)}`;
  };
  // trechos com cara de IP; a classe única repetida é linear (sem ReDoS)
  return (text) =>
    text.replace(/[0-9A-Fa-f:.]{2,}/g, (token) => {
      if (isIP(token)) return one(token);
      // IPv4 com porta
      const colon = token.lastIndexOf(':');
      if (colon > 0 && isIP(token.slice(0, colon)) === 4 && /^\d{1,5}$/.test(token.slice(colon + 1))) {
        return `${one(token.slice(0, colon))}${token.slice(colon)}`;
      }
      return token;
    });
}

/** Tamanho máximo de cada texto do alerta: um campo gigante não estoura o SIEM nem o UDP. */
export const MAX_FIELD = 1024;

export function toAlert(
  event: SecurityEvent,
  options: { host: string; app: string; mask: (s: string) => string; overrides?: Partial<Record<string, Severity>> },
): Alert {
  const severity = severityOf(event.type, options.overrides);
  const detail: Alert['detail'] = {};
  for (const [k, v] of Object.entries(event.detail ?? {})) {
    if (typeof v === 'string') detail[k] = options.mask(v).slice(0, MAX_FIELD);
    else if (typeof v === 'number' || typeof v === 'boolean') detail[k] = v;
  }
  return {
    timestamp: new Date(Number.isFinite(event.at) ? event.at : Date.now()).toISOString(),
    type: String(event.type).slice(0, 64),
    severity,
    score: SEVERITY_SCORE[severity],
    host: options.host,
    app: options.app,
    detail,
  };
}

/** Uma linha JSON. `JSON.stringify` escapa quebras de linha: uma linha = um alerta. */
export function formatJson(alert: Alert): string {
  return JSON.stringify(alert);
}

// ---- CEF (ArcSight Common Event Format; lido por Splunk, QRadar, Sentinel, Elastic)

const cefHeader = (s: string) => s.replace(/[\\|]/g, (c) => `\\${c}`).replace(/[\r\n]/g, ' ');
const cefValue = (s: string) =>
  s.replace(/[\\=\r\n]/g, (c) => (c === '\r' ? '\\r' : c === '\n' ? '\\n' : `\\${c}`));

/** Campos do escudo → chaves padrão do CEF (o resto vai em `cs1`..`cs6` e `msg`). */
const CEF_KEYS: Record<string, string> = {
  ip: 'src', port: 'spt', method: 'requestMethod', path: 'request', userAgent: 'requestClientApplication',
};
const CEF_LABELS = ['client', 'actor', 'reason', 'identity', 'forwardedFor', 'tokenKind'];

export function formatCef(alert: Alert, version = '0'): string {
  const ext: string[] = [`rt=${Date.parse(alert.timestamp)}`, `dvchost=${cefValue(alert.host)}`];
  const rest: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(alert.detail)) {
    const key = CEF_KEYS[k];
    const label = CEF_LABELS.indexOf(k);
    if (key) ext.push(`${key}=${cefValue(String(v))}`);
    else if (label !== -1) ext.push(`cs${label + 1}Label=${k}`, `cs${label + 1}=${cefValue(String(v))}`);
    else if (k !== 'time') rest[k] = v;
  }
  if (Object.keys(rest).length) ext.push(`msg=${cefValue(JSON.stringify(rest))}`);
  const name = alert.type.replace(/[.-]/g, ' ');
  return `CEF:0|cibertron|${cefHeader(alert.app)}|${cefHeader(version)}|${cefHeader(alert.type)}|${cefHeader(name)}|${alert.score}|${ext.join(' ')}`;
}

// ---- syslog (RFC 5424)

/** Severidade do syslog: 2 crítico, 3 erro, 4 aviso, 5 nota, 6 informativo. */
const SYSLOG_LEVEL: Record<Severity, number> = { critical: 2, high: 3, medium: 4, low: 5, info: 6 };

/** Campos do cabeçalho: ASCII visível, sem espaço, tamanho do RFC. */
const token = (s: string, max: number) => s.replace(/[^\x21-\x7e]/g, '_').slice(0, max) || '-';

export interface SyslogFormat {
  /** Facility (padrão 10, authpriv: eventos de segurança). */
  facility?: number;
  appName?: string;
  /** Corpo da mensagem: JSON (padrão) ou CEF. */
  body?: 'json' | 'cef';
  version?: string;
}

export function formatSyslog(alert: Alert, options: SyslogFormat = {}): string {
  const { facility = 10, appName = alert.app, body = 'json', version } = options;
  const pri = Math.min(23, Math.max(0, Math.trunc(facility))) * 8 + SYSLOG_LEVEL[alert.severity];
  const msg = body === 'cef' ? formatCef(alert, version) : formatJson(alert);
  // PROCID e STRUCTURED-DATA vazios ("-"); MSGID = tipo do evento
  return `<${pri}>1 ${alert.timestamp} ${token(alert.host, 255)} ${token(appName, 48)} - ${token(alert.type, 32)} - ${msg}`;
}
