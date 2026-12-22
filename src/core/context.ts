import { emit, type EventSink } from './events.ts';
import type { SharedOp } from '../shared/protocol.ts';

export const DAY = 24 * 60 * 60_000;

export type Fire = (type: string, detail: Record<string, string | number | boolean>) => void;

/** O que todas as partes do motor compartilham. Interno: não é exportado pelo pacote. */
export interface EngineContext {
  now: () => number;
  /** Emite um evento (com controle de enxurrada). */
  fire: Fire;
  /** Replica um fato para as outras instâncias. `persist`: nome do fato duradouro. */
  send: (op: SharedOp, persist?: string) => void;
  /** Insere com limite de tamanho (o mais antigo sai). */
  lru: <K, V>(map: Map<K, V>, key: K, value: V) => void;
  mode: 'enforce' | 'monitor';
  maxClients: number;
}

/** Eventos com controle de enxurrada: o atacante não consegue inundar o seu log. */
export function createEventGate(onEvent: EventSink | undefined, perMinute: number, now: () => number): Fire {
  const windows = new Map<string, { start: number; count: number; suppressed: number }>();
  return (type, detail) => {
    const t = now();
    let w = windows.get(type);
    if (!w || t - w.start >= 60_000) {
      if (w?.suppressed) emit(onEvent, 'events.suppressed', { type, count: w.suppressed });
      w = { start: t, count: 0, suppressed: 0 };
      windows.set(type, w);
    }
    if (++w.count > perMinute) {
      w.suppressed++;
      return;
    }
    emit(onEvent, type, detail);
  };
}

export function boundedInsert(max: number) {
  return <K, V>(map: Map<K, V>, key: K, value: V) => {
    map.delete(key);
    map.set(key, value);
    if (map.size > max) map.delete(map.keys().next().value!);
  };
}

export const capAdd = (set: Set<string>, value: string, max: number) => {
  if (set.size < max) set.add(value);
};
