/**
 * Procura expressões regulares vulneráveis a ReDoS (backtracking catastrófico) em src/.
 *
 *   node scripts/check-redos.ts          relatório; sai com 1 se houver regex vulnerável
 *   node scripts/check-redos.ts --all    mostra também as seguras
 *
 * 1. Coleta: literais `/.../` (tipos removidos pelo Node, código analisado pelo acorn), e as montadas com `new RegExp(...)` ao
 *    carregar os módulos (o construtor é interceptado).
 * 2. Análise: recheck (autômatos + fuzzing) diz se há entrada de ataque e a complexidade.
 * 3. Confirmação: a entrada de ataque é bombeada até o tamanho que o atacante controla naquela
 *    camada e o tempo é medido no Node, numa thread com tempo-limite. Reprova só o que passa do
 *    orçamento da camada: uma repetição limitada (`{0,512}`) é "polinomial" para o recheck, mas
 *    custa uma constante por início e não trava nada.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { join, relative, resolve } from 'node:path';
import { Worker } from 'node:worker_threads';
import { parse } from 'acorn';
import { simple } from 'acorn-walk';
import { checkSync } from 'recheck';

const ROOT = resolve(import.meta.dirname, '..');
const SRC = join(ROOT, 'src');
const all = process.argv.includes('--all');

interface Found {
  source: string;
  flags: string;
  where: string[];
}
const found = new Map<string, Found>();
const remember = (source: string, flags: string, where: string) => {
  const key = `${flags}/${source}`;
  const f = found.get(key) ?? { source, flags, where: [] };
  if (!f.where.includes(where)) f.where.push(where);
  found.set(key, f);
};

// ---- 1a. literais
const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : p.endsWith('.ts') ? [p] : [];
  });
process.removeAllListeners('warning'); // stripTypeScriptTypes ainda é experimental
for (const file of files(SRC)) {
  // os tipos viram espaços: as posições (e as linhas) continuam as do arquivo original
  const js = stripTypeScriptTypes(readFileSync(file, 'utf8'), { mode: 'strip' });
  const ast = parse(js, { ecmaVersion: 'latest', sourceType: 'module', locations: true });
  simple(ast, {
    Literal(node) {
      const regex = (node as { regex?: { pattern: string; flags: string } }).regex;
      if (regex) remember(regex.pattern, regex.flags, `${relative(ROOT, file)}:${node.loc!.start.line}`);
    },
  });
}

// ---- 1b. new RegExp(...) feitas ao carregar os módulos
const Native = RegExp;
globalThis.RegExp = new Proxy(Native, {
  construct(target, args: [string | RegExp, string?]) {
    const re = Reflect.construct(target, args) as RegExp;
    const site = new Error().stack?.split('\n').find((l) => l.includes(`${SRC}/`));
    const m = site && /\((.*):(\d+):\d+\)|at (.*):(\d+):\d+$/.exec(site);
    if (m) remember(re.source, re.flags, `${relative(ROOT, m[1] ?? m[3]!)}:${m[2] ?? m[4]} (dinâmica)`);
    return re;
  },
});
await import(join(SRC, 'index.ts'));
await import(join(SRC, 'scanner/index.ts'));
await import(join(SRC, 'ai/index.ts'));
await import(join(SRC, 'shared/index.ts'));
globalThis.RegExp = Native;

// ---- tamanho que o atacante controla em cada camada
function budget(where: string): { layer: string; bytes: number; limitMs: number } {
  if (/^src\/(core|adapters|detectors|deception|policy)\//.test(where)) return { layer: 'requisição', bytes: 16 * 1024, limitMs: 50 };
  if (where.startsWith('src/ai/')) return { layer: 'IA embutida', bytes: 100 * 1024, limitMs: 200 };
  if (where.startsWith('src/scanner/')) return { layer: 'scanner', bytes: 1024 * 1024, limitMs: 1000 };
  return { layer: 'outros', bytes: 16 * 1024, limitMs: 50 };
}

/** Mede a regex contra a entrada de ataque numa thread que pode ser encerrada. */
function measure(source: string, flags: string, input: string, limitMs: number): Promise<number | 'trava'> {
  return new Promise((done) => {
    const worker = new Worker(
      `const { parentPort, workerData: w } = require('node:worker_threads');
       const re = new RegExp(w.source, w.flags.replace(/[gy]/g, ''));
       const t = performance.now(); re.exec(w.input); re.test(w.input);
       parentPort.postMessage(performance.now() - t);`,
      { eval: true, workerData: { source, flags, input } },
    );
    const timer = setTimeout(() => {
      void worker.terminate();
      done('trava');
    }, limitMs);
    worker.once('message', (ms: number) => {
      clearTimeout(timer);
      void worker.terminate();
      done(ms);
    });
    worker.once('error', () => {
      clearTimeout(timer);
      done(0);
    });
  });
}

interface Attack {
  pumps: Array<{ prefix: string; pump: string }>;
  suffix: string;
}
function build(attack: Attack, bytes: number): string {
  const fixed = attack.pumps.reduce((n, p) => n + p.prefix.length, 0) + attack.suffix.length;
  const per = attack.pumps.reduce((n, p) => n + p.pump.length, 0) || 1;
  const times = Math.max(1, Math.floor((bytes - fixed) / per));
  return attack.pumps.map((p) => p.prefix + p.pump.repeat(times)).join('') + attack.suffix;
}

// ---- 2 e 3
const results: Array<{ f: Found; status: string; complexity?: string; ms?: number | 'trava'; layer: string; bytes: number; limitMs: number }> = [];
for (const f of found.values()) {
  const { layer, bytes, limitMs } = budget(f.where[0]!);
  const r = checkSync(f.source, f.flags.replace(/[gdy]/g, ''), { timeout: 20_000 });
  if (r.status !== 'vulnerable') {
    results.push({ f, status: r.status, layer, bytes, limitMs });
    continue;
  }
  const input = build(r.attack as Attack, bytes);
  // a pior de 3 medições (a primeira inclui a compilação da regex)
  let ms: number | 'trava' = 0;
  for (let i = 0; i < 3 && ms !== 'trava'; i++) {
    const t = await measure(f.source, f.flags, input, 2_000);
    ms = t === 'trava' ? t : Math.max(ms, t);
  }
  const status = ms !== 'trava' && ms < limitMs ? 'acceptable' : 'vulnerable';
  results.push({ f, status, complexity: r.complexity.summary, ms, layer, bytes, limitMs });
}

// inconclusivas (o recheck esgotou o tempo): ataque montado à mão, medido do mesmo jeito
const MANUAL: Array<[RegExp, (bytes: number) => string]> = [
  // muitos inícios seguidos, cada um varrendo a janela de até 2000 caracteres
  [/^PuTTY-User-Key-File/, (n) => 'PuTTY-User-Key-File-2: ssh-rsa '.repeat(Math.ceil(n / 31)).slice(0, n)],
];
for (const r of results.filter((x) => x.status === 'unknown')) {
  const attack = MANUAL.find(([re]) => re.test(r.f.source));
  if (!attack) continue;
  const ms = await measure(r.f.source, r.f.flags, attack[1](r.bytes), 2_000);
  r.ms = ms;
  r.complexity = 'ataque manual';
  r.status = ms !== 'trava' && ms < r.limitMs ? 'acceptable' : 'vulnerable';
}

const fmt = (ms: number | 'trava' | undefined) => (ms === 'trava' ? '> 2 s (trava)' : `${Math.round(ms ?? 0)} ms`);
const slowest = (a: { ms?: number | 'trava' }, b: { ms?: number | 'trava' }) =>
  (b.ms === 'trava' ? 1e9 : (b.ms ?? 0)) - (a.ms === 'trava' ? 1e9 : (a.ms ?? 0));
const bad = results.filter((r) => r.status === 'vulnerable').sort(slowest);
const acceptable = results.filter((r) => r.status === 'acceptable').sort(slowest);
const unknown = results.filter((r) => r.status === 'unknown');
for (const r of bad) {
  console.log(`VULNERÁVEL  ${r.layer.padEnd(11)} ${String(r.complexity).padEnd(16)} ${fmt(r.ms).padEnd(14)} com ${Math.round(r.bytes / 1024)} KB (orçamento ${r.limitMs} ms)`);
  console.log(`  /${r.f.source.length > 140 ? `${r.f.source.slice(0, 140)}…` : r.f.source}/${r.f.flags}`);
  for (const w of r.f.where) console.log(`  ${w}`);
}
for (const r of acceptable) {
  console.log(`aceitável   ${r.layer.padEnd(11)} ${String(r.complexity).padEnd(16)} ${fmt(r.ms).padEnd(14)} com ${Math.round(r.bytes / 1024)} KB  ${r.f.where[0]}`);
}
for (const r of unknown) console.log(`INCONCLUSIVA  /${r.f.source.slice(0, 100)}/  ${r.f.where.join(', ')}`);
if (all) for (const r of results.filter((x) => x.status === 'safe')) console.log(`segura  ${r.f.where[0]}`);
const safe = results.length - bad.length - acceptable.length - unknown.length;
console.log(`\n${results.length} expressões: ${bad.length} vulneráveis, ${acceptable.length} aceitáveis (dentro do orçamento), ${unknown.length} inconclusivas, ${safe} seguras.`);
// inconclusiva sem ataque manual também reprova: ninguém conferiu
process.exit(bad.length || unknown.length ? 1 : 0);
