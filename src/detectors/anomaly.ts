import { emit, type EventSink } from '../core/events.ts';

/**
 * Detector de anomalia da POPULAÇÃO, para o atacante cuidadoso que nenhum detector
 * individual pega: navegador real, IP novo a cada requisição, caminhos sem nome sensível.
 *
 * Cada requisição isolada parece um visitante comum. O que muda é o site como um todo: uma
 * enumeração produz muitos caminhos inexistentes NUNCA vistos antes. Num site normal, os 404
 * se repetem (links quebrados antigos, sempre os mesmos). O detector aprende quantos caminhos
 * inexistentes novos aparecem por janela no SEU site e alerta quando o volume foge do normal.
 *
 * Limite: precisa aprender antes (padrão: 6 janelas de 10 min). E um atacante que fique abaixo
 * do normal do site passa, ao custo de tempo: a 5 caminhos por janela, uma lista de 10 mil
 * caminhos leva cerca de duas semanas.
 */
export interface AnomalyOptions {
  windowMs?: number;
  /** Janelas observadas antes de alertar. Padrão 6. */
  warmupWindows?: number;
  /** Alerta quando os caminhos novos passam de `linha de base × multiplicador + 10`. Padrão 4. */
  multiplier?: number;
  /** Mínimo absoluto de caminhos novos para alertar. Padrão 25. */
  minCount?: number;
  /** Linha de base conhecida (pula o aprendizado). */
  baseline?: number;
  onEvent?: EventSink;
  now?: () => number;
  /** Chamado a cada caminho novo contado localmente (para replicar entre instâncias). */
  onNew?: (hash: number, client: string) => void;
}

export function fnv(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return h >>> 0;
}

export function createAnomalyDetector(options: AnomalyOptions = {}) {
  const {
    windowMs = 10 * 60_000, warmupWindows = 6, multiplier = 4, minCount = 25, onEvent, now = Date.now,
  } = options;
  let baseline = options.baseline;
  let windows = baseline === undefined ? 0 : warmupWindows;
  let start = now();
  let count = 0;
  let clients = new Set<string>();
  let alerted = false;
  const seen = new Set<number>();

  function roll(t: number) {
    // janelas longas sem tráfego: processa no máximo um dia e pula o resto
    if (t - start >= windowMs * 144) start = t - windowMs * 144;
    while (t - start >= windowMs) {
      // janela de ataque não contamina a linha de base
      if (!alerted) {
        baseline = baseline === undefined ? count : 0.9 * baseline + 0.1 * count;
        windows++;
      }
      start += windowMs;
      count = 0;
      clients = new Set();
      alerted = false;
    }
  }

  /** Registra um caminho inexistente. Devolve true quando esta observação dispara o alerta. */
  function observeMiss(path: string, client: string): boolean {
    return observeHash(fnv(path), client, false);
  }

  /** `silent`: veio de outra instância; só acumula, o alerta sai na próxima observação local. */
  function observeHash(hash: number, client: string, silent: boolean): boolean {
    const t = now();
    roll(t);
    if (seen.has(hash)) return false;
    if (seen.size >= 50_000) seen.clear();
    seen.add(hash);
    count++;
    if (clients.size < 10_000) clients.add(client);
    if (silent) return false;
    options.onNew?.(hash, client);
    const threshold = Math.max(minCount, (baseline ?? 0) * multiplier + 10);
    if (!alerted && windows >= warmupWindows && count >= threshold && clients.size >= 5) {
      alerted = true;
      emit(onEvent, 'threat.anomaly', {
        newMissingPaths: count,
        baseline: Math.round((baseline ?? 0) * 10) / 10,
        clients: clients.size,
      });
      return true;
    }
    return false;
  }

  return {
    observeMiss,
    /** Caminho novo visto por outra instância. */
    absorb: (hash: number, client: string) => observeHash(hash >>> 0, client, true),
    state: () => ({ baseline, windows, current: count, learning: windows < warmupWindows }),
  };
}
