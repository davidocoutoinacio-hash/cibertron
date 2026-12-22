import type { SharedStore } from './protocol.ts';

/**
 * Barramento em memória, para testes e para várias instâncias do escudo no mesmo processo.
 * Entrega as mensagens de forma assíncrona, como uma rede faria.
 */
export function createMemoryHub() {
  const listeners = new Set<(message: string) => void>();
  const state = new Map<string, string>();
  let inFlight = 0;
  let down = false;
  const idle: Array<() => void> = [];
  const settle = () => {
    if (inFlight === 0) for (const r of idle.splice(0)) r();
  };
  const fail = () => Promise.reject(new Error('hub fora do ar'));

  function store(): SharedStore {
    let mine: ((message: string) => void) | undefined;
    return {
      publish(message) {
        if (down) return fail();
        inFlight++;
        setImmediate(() => {
          for (const l of [...listeners]) l(message);
          inFlight--;
          settle();
        });
        return Promise.resolve(listeners.size);
      },
      async subscribe(onMessage) {
        if (down) return fail();
        mine = onMessage;
        listeners.add(onMessage);
      },
      async save(field, value) {
        if (down) return fail();
        state.set(field, value);
      },
      async load() {
        if (down) return fail();
        return [...state.entries()];
      },
      async remove(fields) {
        if (down) return fail();
        for (const f of fields) state.delete(f);
      },
      async close() {
        if (mine) listeners.delete(mine);
      },
    };
  }

  return {
    store,
    /** Espera todas as mensagens em trânsito serem entregues. */
    drain: () => new Promise<void>((resolve) => (inFlight === 0 ? setImmediate(resolve) : idle.push(resolve))),
    /** Simula queda do Redis. */
    setDown(value: boolean) {
      down = value;
    },
    /** Fatos gravados (para inspeção em testes). */
    state,
    /** Injeta uma mensagem crua (para testar mensagens forjadas). */
    inject: (message: string) => {
      for (const l of [...listeners]) l(message);
    },
  };
}
