import { emit, type EventSink } from '../core/events.ts';

/**
 * Volume anômalo de dados por identidade (conta ou IP), nos dois sentidos:
 * - saída: alguém baixando muito mais do que o normal (vazamento de dados, raspagem, IDOR explorado);
 * - entrada: alguém enviando muito mais do que o normal (upload de web shell, abuso, enchimento de payload).
 *
 * Compara de dois jeitos, porque cada um falha onde o outro acerta:
 * - contra a POPULAÇÃO: o p95 do volume por identidade por janela no seu site;
 * - contra o PRÓPRIO histórico: um pico súbito de quem costuma transferir pouco.
 *
 * Limite: exportação legítima em massa (relatórios, backups pelo painel) também gera pico. Por isso
 * o padrão é só alertar. E o volume só é medido onde o tamanho é conhecido (Content-Length ou bytes
 * efetivamente escritos no adaptador Node).
 */
export interface VolumeOptions {
  windowMs?: number;
  /** Janelas observadas antes de alertar. Padrão 3. */
  warmupWindows?: number;
  /** Quantas vezes acima da referência (p95 da população ou histórico próprio). Padrão 10. */
  multiplier?: number;
  /** Volume mínimo, por janela, para alertar na saída. Padrão 20 MB. */
  minBytesOut?: number;
  /** Volume mínimo, por janela, para alertar na entrada. Padrão 20 MB. */
  minBytesIn?: number;
  maxIdentities?: number;
  onEvent?: EventSink;
  now?: () => number;
}

export type Direction = 'out' | 'in';

interface Usage {
  out: number;
  in: number;
  alerted: Set<Direction>;
}

function p95(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))]!;
}

export function createVolumeDetector(options: VolumeOptions = {}) {
  const {
    windowMs = 10 * 60_000, warmupWindows = 3, multiplier = 10, minBytesOut = 20e6, minBytesIn = 20e6,
    maxIdentities = 20_000, onEvent, now = Date.now,
  } = options;
  let start = now();
  let windows = 0;
  let current = new Map<string, Usage>();
  const population: Record<Direction, number | undefined> = { out: undefined, in: undefined };
  const history = new Map<string, Record<Direction, number>>();

  const ewma = (old: number | undefined, value: number) => (old === undefined ? value : 0.8 * old + 0.2 * value);

  function roll(t: number) {
    if (t - start >= windowMs * 144) start = t - windowMs * 144;
    while (t - start >= windowMs) {
      if (current.size > 0) {
        for (const dir of ['out', 'in'] as const) {
          // janelas com alerta não contaminam a referência
          const normal = [...current.values()].filter((u) => !u.alerted.has(dir)).map((u) => u[dir]);
          if (normal.length >= 5) population[dir] = ewma(population[dir], p95(normal));
        }
        for (const [identity, usage] of current) {
          const h = history.get(identity) ?? { out: usage.out, in: usage.in };
          if (!usage.alerted.has('out')) h.out = 0.8 * h.out + 0.2 * usage.out;
          if (!usage.alerted.has('in')) h.in = 0.8 * h.in + 0.2 * usage.in;
          history.delete(identity);
          history.set(identity, h);
          if (history.size > maxIdentities) history.delete(history.keys().next().value!);
        }
        windows++;
      }
      start += windowMs;
      current = new Map();
    }
  }

  /** Registra bytes de uma requisição. Devolve as direções que dispararam alerta agora. */
  function record(identity: string, bytesOut: number, bytesIn: number, silent = false): Direction[] {
    const t = now();
    roll(t);
    let usage = current.get(identity);
    if (!usage) {
      if (current.size >= maxIdentities) return [];
      usage = { out: 0, in: 0, alerted: new Set() };
      current.set(identity, usage);
    }
    usage.out += Math.max(0, bytesOut || 0);
    usage.in += Math.max(0, bytesIn || 0);
    // dado de outra instância só acumula: o alerta sai na próxima requisição local
    if (silent || windows < warmupWindows) return [];

    const fired: Direction[] = [];
    for (const dir of ['out', 'in'] as const) {
      if (usage.alerted.has(dir)) continue;
      const bytes = usage[dir];
      if (bytes < (dir === 'out' ? minBytesOut : minBytesIn)) continue;
      const own = history.get(identity)?.[dir];
      const vsPopulation = bytes > (population[dir] ?? 0) * multiplier;
      // histórico próprio só conta se existir; sem ele, vale só a população
      const vsOwn = own === undefined || bytes > own * multiplier;
      if (vsPopulation && vsOwn) {
        usage.alerted.add(dir);
        fired.push(dir);
        emit(onEvent, 'threat.volume', {
          identity,
          direction: dir,
          megabytes: Math.round(bytes / 1e5) / 10,
          populationP95Megabytes: Math.round((population[dir] ?? 0) / 1e5) / 10,
          ownAverageMegabytes: own === undefined ? -1 : Math.round(own / 1e5) / 10,
        });
      }
    }
    return fired;
  }

  return {
    record,
    state: () => ({ windows, learning: windows < warmupWindows, populationP95: { ...population } }),
  };
}
