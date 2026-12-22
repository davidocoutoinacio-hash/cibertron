import { hostname } from 'node:os';
import type { EventSink, SecurityEvent } from '../core/events.ts';
import { type Alert, type IpMode, ipMasker, SEVERITY_SCORE, type Severity, severityOf, toAlert } from './format.ts';

export interface SinkStats {
  /** Entregues (ou aceitos pelo sistema operacional, no UDP e no TCP). */
  sent: number;
  /** Descartados sem tentar: fila cheia. */
  dropped: number;
  /** Desistidos depois das tentativas. */
  failed: number;
  /** Ainda na fila. */
  queued: number;
}

/** Destino dos alertas. `write` não pode bloquear: só enfileira. */
export interface AlertSink {
  readonly name: string;
  write(alert: Alert): void;
  /** Envia o que está na fila. */
  flush?(): Promise<void>;
  /** Envia o que está na fila e libera conexões e temporizadores. */
  close?(): Promise<void>;
  stats?(): SinkStats;
}

export interface AlertsOptions {
  sinks: AlertSink[];
  /** Abaixo disso não sai (padrão `low`: fica de fora só o informativo, como `bot.verified`). */
  minSeverity?: Severity;
  /** Severidade sua para tipos específicos. */
  severity?: Partial<Record<string, Severity>>;
  /** Filtro extra; devolva false para descartar. */
  include?: (event: SecurityEvent, severity: Severity) => boolean;
  /** Como os IPs saem (padrão `full`). Veja `IpMode`. */
  ip?: IpMode;
  /** Chave do HMAC para `ip: 'hash'` (16+ caracteres; guarde junto dos seus segredos). */
  ipKey?: string;
  /** Padrão: o nome da máquina. */
  host?: string;
  app?: string;
  /** Falha de um destino. Nunca recebe a URL nem segredos. Erros dentro dele são ignorados. */
  onError?: (sink: string, error: Error) => void;
}

/**
 * Liga os eventos do escudo ao seu SIEM:
 *
 * ```ts
 * const alerts = createAlerts({ sinks: [syslogSink({ host: 'siem.interno', protocol: 'tls' })] });
 * const shield = createHttpShield({ secret, onEvent: alerts.onEvent });
 * process.on('SIGTERM', () => alerts.close());
 * ```
 *
 * `onEvent` só converte e enfileira: um SIEM lento ou fora do ar nunca atrasa uma requisição.
 */
export function createAlerts(options: AlertsOptions) {
  const { sinks, minSeverity = 'low', severity: overrides, include, ip = 'full', ipKey, app = 'cibertron', onError } = options;
  if (!sinks?.length) throw new Error('cibertron: createAlerts precisa de pelo menos um destino (sinks)');
  const host = (options.host ?? hostname()).slice(0, 255);
  const mask = ipMasker(ip, ipKey);
  const min = SEVERITY_SCORE[minSeverity];
  const report = (sink: string, error: unknown) => {
    try {
      onError?.(sink, error instanceof Error ? error : new Error(String(error)));
    } catch {
      // o relatório de erro não pode derrubar nada
    }
  };
  let filtered = 0;

  const onEvent: EventSink = (event) => {
    try {
      const level = severityOf(event.type, overrides);
      if (SEVERITY_SCORE[level] < min || (include && !include(event, level))) {
        filtered++;
        return;
      }
      const alert = toAlert(event, { host, app, mask, overrides });
      for (const sink of sinks) {
        try {
          sink.write(alert);
        } catch (error) {
          report(sink.name, error); // um destino com defeito não impede os outros
        }
      }
    } catch (error) {
      report('alerts', error);
    }
  };

  const each = (fn: (s: AlertSink) => Promise<void> | undefined) =>
    Promise.all(sinks.map(async (s) => {
      try {
        await fn(s);
      } catch (error) {
        report(s.name, error);
      }
    })).then(() => undefined);

  return {
    onEvent,
    /** Espera os destinos enviarem o que está na fila. */
    flush: () => each((s) => s.flush?.()),
    /** Para desligar: envia o que falta e fecha as conexões. */
    close: () => each((s) => s.close?.()),
    stats: () => ({
      filtered,
      sinks: Object.fromEntries(sinks.map((s) => [s.name, s.stats?.() ?? { sent: 0, dropped: 0, failed: 0, queued: 0 }])),
    }),
  };
}

/** Uma linha JSON por alerta (stdout, arquivo): o formato que Vector, Fluent Bit, Filebeat e Loki leem. */
export function jsonLinesSink(
  stream: { write(chunk: string): unknown; writableLength?: number } = process.stdout,
  options: { maxBufferBytes?: number } = {},
): AlertSink {
  const { maxBufferBytes = 1024 * 1024 } = options;
  const stats = { sent: 0, dropped: 0, failed: 0, queued: 0 };
  return {
    name: 'json-lines',
    write(alert) {
      // destino travado (pipe cheio): descarta em vez de acumular memória sem limite
      if ((stream.writableLength ?? 0) > maxBufferBytes) {
        stats.dropped++;
        return;
      }
      stream.write(`${JSON.stringify(alert)}\n`);
      stats.sent++;
    },
    stats: () => ({ ...stats }),
  };
}
