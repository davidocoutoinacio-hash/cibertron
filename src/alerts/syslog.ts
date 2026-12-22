import { createSocket, type Socket as UdpSocket } from 'node:dgram';
import { isIP, connect as tcpConnect, type Socket } from 'node:net';
import { type ConnectionOptions, connect as tlsConnect } from 'node:tls';
import type { AlertSink } from './alerts.ts';
import { formatSyslog, type SyslogFormat } from './format.ts';

export interface SyslogOptions extends SyslogFormat {
  /** Padrão 127.0.0.1 (o rsyslog/syslog-ng local, que repassa). */
  host?: string;
  /** Padrão 514 (udp/tcp) ou 6514 (tls). */
  port?: number;
  /**
   * `udp` (RFC 5426): sem conexão, perde em silêncio se ninguém escuta.
   * `tcp` (RFC 6587, com contagem de bytes): reconecta sozinho.
   * `tls` (RFC 5425): o recomendado fora da máquina; os alertas levam IPs e caminhos.
   */
  protocol?: 'udp' | 'tcp' | 'tls';
  /** Opções do TLS (ca, cert, key, servername). O certificado do servidor é sempre verificado. */
  tls?: ConnectionOptions;
  /** Mensagens esperando conexão (tcp/tls); acima disso a mais antiga é descartada. Padrão 1000. */
  maxQueue?: number;
  /** Tamanho máximo de uma mensagem (padrão 8 KB); a maior é cortada. */
  maxMessageBytes?: number;
  /** Espera por conexão no `flush()` (padrão 5 s). */
  timeoutMs?: number;
  onError?: (error: Error) => void;
}

/** Alertas por syslog (rsyslog, syslog-ng, Graylog, Splunk, QRadar, Wazuh, Sentinel via AMA). */
export function syslogSink(options: SyslogOptions = {}): AlertSink {
  const {
    host = '127.0.0.1', protocol = 'udp', maxQueue = 1_000, maxMessageBytes = 8 * 1024, timeoutMs = 5_000, onError,
  } = options;
  const port = options.port ?? (protocol === 'tls' ? 6514 : 514);
  const format: SyslogFormat = {
    facility: options.facility, appName: options.appName, body: options.body, version: options.version,
  };
  const stats = { sent: 0, dropped: 0, failed: 0 };
  const fail = (message: string) => {
    try {
      onError?.(new Error(`syslog ${protocol}: ${message}`));
    } catch {
      // ignorado
    }
  };
  const encode = (text: string) => {
    const buf = Buffer.from(text);
    return buf.length > maxMessageBytes ? buf.subarray(0, maxMessageBytes) : buf;
  };

  if (protocol === 'udp') {
    let socket: UdpSocket | undefined;
    let pending = 0;
    let idle: Array<() => void> = [];
    const settle = () => {
      if (--pending === 0) {
        const waiting = idle;
        idle = [];
        for (const resolve of waiting) resolve();
      }
    };
    return {
      name: 'syslog',
      write(alert) {
        if (!socket) {
          socket = createSocket(host.includes(':') ? 'udp6' : 'udp4');
          socket.on('error', (e) => fail(e.message));
          socket.unref();
        }
        if (pending >= maxQueue) {
          stats.dropped++;
          return;
        }
        pending++;
        socket.send(encode(formatSyslog(alert, format)), port, host, (error) => {
          if (error) {
            stats.failed++;
            fail(error.message);
          } else stats.sent++;
          settle();
        });
      },
      flush: () => (pending ? new Promise<void>((resolve) => idle.push(resolve)) : Promise.resolve()),
      async close() {
        if (pending) await new Promise<void>((resolve) => idle.push(resolve));
        socket?.close();
        socket = undefined;
      },
      stats: () => ({ ...stats, queued: pending }),
    };
  }

  // ---- tcp / tls: fila enquanto desconectado, reconexão com espera crescente
  const queue: Buffer[] = [];
  let socket: Socket | undefined;
  let connected = false;
  let closed = false;
  let backoff = 1_000;
  let retry: ReturnType<typeof setTimeout> | undefined;
  let waiters: Array<() => void> = [];
  /** Escritas entregues ao socket e ainda não enviadas ao sistema operacional. */
  let inFlight = 0;
  const wake = () => {
    const w = waiters;
    waiters = [];
    for (const resolve of w) resolve();
  };

  const drainQueue = () => {
    while (connected && socket && queue.length) {
      const msg = queue.shift()!;
      // RFC 6587: "<tamanho> <mensagem>"; um \n no texto não divide a mensagem
      inFlight++;
      socket.write(Buffer.concat([Buffer.from(`${msg.length} `), msg]), () => {
        inFlight--;
        if (!inFlight) wake();
      });
      stats.sent++;
    }
    if (!queue.length && !inFlight) wake();
  };

  function open() {
    if (socket || closed) return;
    const s = protocol === 'tls'
      ? tlsConnect({ host, port, servername: isIP(host) ? undefined : host, ...options.tls, rejectUnauthorized: true })
      : tcpConnect({ host, port });
    socket = s;
    s.setKeepAlive(true, 30_000);
    s.unref(); // a conexão de log não segura o processo
    s.on(protocol === 'tls' ? 'secureConnect' : 'connect', () => {
      connected = true;
      backoff = 1_000;
      drainQueue();
    });
    s.on('data', () => {}); // o servidor não responde; ignora o que vier
    s.on('error', (e) => fail(e.message));
    s.on('close', () => {
      socket = undefined;
      connected = false;
      inFlight = 0;
      wake(); // quem espera no flush decide pelo tempo-limite
      if (!closed && queue.length && !retry) {
        retry = setTimeout(() => {
          retry = undefined;
          open();
        }, backoff);
        retry.unref();
        backoff = Math.min(backoff * 2, 30_000);
      }
    });
  }

  async function flush() {
    const deadline = Date.now() + timeoutMs;
    while ((queue.length || inFlight) && Date.now() < deadline) {
      if (queue.length) {
        if (retry) {
          clearTimeout(retry);
          retry = undefined;
        }
        open();
      }
      await new Promise<void>((resolve) => {
        waiters.push(resolve);
        setTimeout(resolve, Math.max(10, Math.min(250, deadline - Date.now())));
      });
    }
  }

  return {
    name: 'syslog',
    write(alert) {
      if (closed) return;
      // servidor lento: o buffer do socket não cresce sem limite
      if ((socket?.writableLength ?? 0) > 1024 * 1024) {
        stats.dropped++;
        return;
      }
      if (queue.length >= maxQueue) {
        queue.shift();
        stats.dropped++;
      }
      queue.push(encode(formatSyslog(alert, format)));
      if (connected) drainQueue();
      else if (!retry) open();
    },
    flush,
    async close() {
      await flush();
      closed = true;
      if (retry) clearTimeout(retry);
      stats.failed += queue.length;
      queue.length = 0;
      const s = socket;
      if (s) await new Promise<void>((resolve) => s.end(resolve));
      s?.destroy();
    },
    stats: () => ({ ...stats, queued: queue.length }),
  };
}
