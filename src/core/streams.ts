import { randomBytes } from 'node:crypto';

/** Limite de respostas lentas simultâneas (tarpit e labirinto a conta-gotas dividem o mesmo). */
export function createSlots(max: number) {
  let active = 0;
  return {
    take(): boolean {
      if (active >= max) return false;
      active++;
      return true;
    },
    release: () => void active--,
    active: () => active,
  };
}

export type Slots = ReturnType<typeof createSlots>;

/** Resposta que nunca termina de carregar (até `durationMs`): prende o agente. */
export function tarpitStream(
  durationMs: number, intervalMs: number, onDone: (heldMs: number) => void,
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const started = Date.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    onDone(Date.now() - started);
  };
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode('<!doctype html><html><head><title>Loading</title></head><body>\n'));
    },
    pull(controller) {
      return new Promise<void>((resolve) => {
        timer = setTimeout(() => {
          controller.enqueue(encoder.encode(`<!-- ${randomBytes(16).toString('hex')} -->\n`));
          if (Date.now() - started >= durationMs) {
            controller.enqueue(encoder.encode('</body></html>\n'));
            controller.close();
            finish();
          }
          resolve();
        }, intervalMs);
      });
    },
    cancel: finish,
  });
}

/** Entrega o corpo em pedaços ao longo de `ms` (o agente espera; o servidor não segura CPU). */
export function drip(body: string, ms: number, onDone: () => void): ReadableStream<Uint8Array> {
  const bytes = new TextEncoder().encode(body);
  const parts = 8;
  const size = Math.ceil(bytes.length / parts);
  let i = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let done = false;
  const finish = () => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    onDone();
  };
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      return new Promise<void>((resolve) => {
        timer = setTimeout(() => {
          controller.enqueue(bytes.subarray(i * size, (i + 1) * size));
          if (++i >= parts) {
            controller.close();
            finish();
          }
          resolve();
        }, i === 0 ? 0 : ms / parts);
      });
    },
    cancel: finish,
  });
}
