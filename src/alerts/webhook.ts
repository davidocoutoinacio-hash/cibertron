import { createHmac, timingSafeEqual } from 'node:crypto';
import type { AlertSink } from './alerts.ts';
import { type Alert, formatJson } from './format.ts';

export interface WebhookOptions {
  /** https (http só para localhost, ou com `allowHttp`). Nunca aparece em erros nem em estatísticas. */
  url: string;
  /**
   * Corpo: `json` (padrão) é `{ "alerts": [...] }`; `slack` é `{ "text": "..." }` (Slack, Mattermost,
   * Rocket.Chat e compatíveis). Para outro serviço, passe `body`.
   */
  format?: 'json' | 'slack';
  body?: (alerts: Alert[]) => unknown;
  headers?: Record<string, string>;
  /**
   * Assina cada envio: `x-cibertron-signature: sha256=HMAC(segredo, "<timestamp>.<corpo>")` e
   * `x-cibertron-timestamp`. Quem recebe confere com `verifyWebhookSignature`.
   */
  secret?: string;
  /** Alertas por envio (padrão 50). */
  batchSize?: number;
  /** Espera para juntar alertas num envio (padrão 2 s). */
  flushMs?: number;
  /** Fila máxima; acima disso o mais antigo é descartado (padrão 1000). */
  maxQueue?: number;
  timeoutMs?: number;
  /** Novas tentativas em falha de rede, 429 e 5xx (padrão 3). 4xx não se repete. */
  retries?: number;
  retryBaseMs?: number;
  allowHttp?: boolean;
  /** Para testes ou para um cliente HTTP seu. */
  fetch?: typeof fetch;
  onError?: (error: Error) => void;
}

const LOCAL = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Alertas por HTTP POST, em lotes, com tentativas e assinatura. */
export function webhookSink(options: WebhookOptions): AlertSink {
  const {
    format = 'json', body, headers = {}, secret, batchSize = 50, flushMs = 2_000, maxQueue = 1_000,
    timeoutMs = 5_000, retries = 3, retryBaseMs = 500, allowHttp = false, onError,
  } = options;
  const doFetch = options.fetch ?? fetch;
  let url: URL;
  try {
    url = new URL(options.url);
  } catch {
    throw new Error('cibertron: webhook com URL inválida');
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (allowHttp || LOCAL.has(url.hostname)))) {
    // alertas levam IPs e caminhos: em http qualquer um no caminho lê (e altera)
    throw new Error('cibertron: webhook exige https (http só para localhost ou com allowHttp)');
  }
  const target = url.href;
  const queue: Alert[] = [];
  const stats = { sent: 0, dropped: 0, failed: 0 };
  let timer: ReturnType<typeof setTimeout> | undefined;
  let running: Promise<void> | undefined;

  const fail = (message: string) => {
    try {
      onError?.(new Error(`webhook: ${message}`));
    } catch {
      // ignorado
    }
  };

  const payload = (batch: Alert[]): string => {
    if (body) return JSON.stringify(body(batch));
    if (format === 'slack') return JSON.stringify({ text: slackText(batch) });
    return `{"alerts":[${batch.map(formatJson).join(',')}]}`;
  };

  /** true = entregue; false = desistir; número = tentar de novo depois de tantos ms. */
  async function attempt(text: string): Promise<true | false | number> {
    const h: Record<string, string> = { 'content-type': 'application/json', 'user-agent': 'cibertron-alerts', ...headers };
    if (secret) {
      const ts = String(Math.floor(Date.now() / 1000));
      h['x-cibertron-timestamp'] = ts;
      h['x-cibertron-signature'] = `sha256=${createHmac('sha256', secret).update(`${ts}.${text}`).digest('hex')}`;
    }
    try {
      // redirect manual: seguir levaria os alertas (e a assinatura) para outro endereço
      const res = await doFetch(target, { method: 'POST', headers: h, body: text, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
      await res.body?.cancel().catch(() => {});
      if (res.ok) return true;
      if (res.status === 429 || res.status >= 500) {
        const after = Number(res.headers.get('retry-after'));
        fail(`HTTP ${res.status}`);
        return Number.isFinite(after) && after > 0 ? Math.min(after * 1000, 30_000) : 0;
      }
      fail(`HTTP ${res.status} (sem nova tentativa)`);
      return false;
    } catch (error) {
      fail(error instanceof Error && error.name === 'TimeoutError' ? 'tempo esgotado' : 'falha de rede');
      return 0;
    }
  }

  async function send(batch: Alert[]) {
    const text = payload(batch);
    for (let i = 0; i <= retries; i++) {
      const r = await attempt(text);
      if (r === true) {
        stats.sent += batch.length;
        return;
      }
      if (r === false || i === retries) break;
      // sem unref: quem espera `flush()` no desligamento precisa que a espera aconteça
      await new Promise((resolve) => setTimeout(resolve, r || retryBaseMs * 2 ** i));
    }
    stats.failed += batch.length;
  }

  function pump(): Promise<void> {
    if (timer) {
      clearTimeout(timer);
      timer = undefined;
    }
    running ??= (async () => {
      try {
        while (queue.length) await send(queue.splice(0, batchSize));
      } finally {
        running = undefined;
      }
    })();
    return running;
  }

  return {
    name: 'webhook',
    write(alert) {
      if (queue.length >= maxQueue) {
        queue.shift();
        stats.dropped++;
      }
      queue.push(alert);
      if (running) return; // o laço em andamento pega este também
      if (queue.length >= batchSize) void pump();
      else if (!timer) {
        timer = setTimeout(() => void pump(), flushMs);
        timer.unref?.(); // um alerta na fila não segura o processo
      }
    },
    async flush() {
      while (queue.length || running) await pump();
    },
    async close() {
      while (queue.length || running) await pump();
    },
    stats: () => ({ ...stats, queued: queue.length }),
  };
}

/** Texto do Slack: `&`, `<` e `>` escapados, então o atacante não injeta `<!channel>`, menções nem links. */
function slackText(alerts: Alert[]): string {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const lines = alerts.map((a) => {
    const d = a.detail;
    const parts = ['ip', 'path', 'reason', 'actor', 'userAgent']
      .filter((k) => d[k] !== undefined && d[k] !== '')
      .map((k) => `${k}=${esc(String(d[k])).slice(0, 200)}`);
    return `*[${a.severity.toUpperCase()}]* ${esc(a.type)} em ${esc(a.host)}${parts.length ? ` · ${parts.join(' · ')}` : ''}`;
  });
  const text = lines.join('\n');
  return text.length > 3500 ? `${text.slice(0, 3500)}\n… (${alerts.length} alertas)` : text;
}

/**
 * Para quem recebe o webhook: confere a assinatura e recusa envios com mais de `toleranceSec`
 * (padrão 5 min), para que um envio capturado não possa ser repetido depois.
 */
export function verifyWebhookSignature(
  rawBody: string,
  headers: { get(name: string): string | null } | Record<string, string | string[] | undefined>,
  secret: string,
  options: { toleranceSec?: number; now?: number } = {},
): boolean {
  const { toleranceSec = 300, now = Date.now() } = options;
  const get = (n: string) => {
    if (typeof (headers as { get?: unknown }).get === 'function') return (headers as { get(n: string): string | null }).get(n) ?? '';
    const v = (headers as Record<string, string | string[] | undefined>)[n];
    return (Array.isArray(v) ? v[0] : v) ?? '';
  };
  const ts = get('x-cibertron-timestamp');
  const sig = get('x-cibertron-signature');
  if (!/^\d{1,12}$/.test(ts) || !sig.startsWith('sha256=')) return false;
  if (Math.abs(now / 1000 - Number(ts)) > toleranceSec) return false;
  const expected = Buffer.from(`sha256=${createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex')}`);
  const given = Buffer.from(sig);
  return given.length === expected.length && timingSafeEqual(given, expected);
}
