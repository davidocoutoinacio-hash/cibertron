// Garante as regras de dependência entre camadas e a ausência de ciclos.
// Uso: node scripts/check-architecture.ts
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..', 'src');

/** Camada → o que ela pode importar (além dela mesma). */
const allowed: Record<string, string[]> = {
  // primitivas neutras: não dependem de nada do projeto
  'core/events.ts': [],
  'core/network.ts': [],
  // detectores e enganação são peças independentes: só eventos
  detectors: ['core/events.ts', 'core/network.ts'],
  deception: ['core/events.ts'],
  // replicação não conhece o motor; só o protocolo dela
  shared: [],
  // IA embutida não depende do escudo HTTP
  ai: ['core/events.ts', 'core/network.ts'],
  // o motor orquestra as peças, mas não conhece adaptadores nem a IA embutida
  core: ['detectors', 'deception', 'shared', 'policy'],
  // alertas para SIEM: recebem eventos, não conhecem o motor
  alerts: ['core/events.ts', 'core/network.ts'],
  // termos para robôs: texto e formatos, nada do escudo
  policy: [],
  adapters: ['core'],
  // varredura de credenciais: ferramenta de desenvolvimento, independente do escudo
  scanner: [],
  'cli.ts': ['core'],
  'secrets-cli.ts': ['scanner'],
  'index.ts': ['core', 'adapters', 'detectors', 'deception', 'shared', 'ai', 'policy', 'alerts'],
};

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith('.ts') ? [join(dir, e.name)] : []);
}

/** Regra mais específica que cobre o arquivo (arquivo exato antes da pasta). */
function layerOf(file: string): string {
  if (file in allowed) return file;
  const top = file.split('/')[0]!;
  if (top in allowed) return top;
  throw new Error(`sem camada definida: ${file}`);
}

const covers = (rule: string, file: string) => file === rule || file.startsWith(`${rule}/`);

const graph = new Map<string, string[]>();
const problems: string[] = [];

for (const abs of files(root)) {
  const file = relative(root, abs);
  const imports = [...readFileSync(abs, 'utf8').matchAll(/^(?:import|export)\s[^;]*?from\s+'(\.[^']+)'/gms)]
    .map((m) => relative(root, resolve(dirname(abs), m[1]!)));
  graph.set(file, imports);
  const layer = layerOf(file);
  for (const target of imports) {
    if (layerOf(target) === layer || covers(layer, target)) continue;
    if (!allowed[layer]!.some((rule) => covers(rule, target))) problems.push(`${file} → ${target}: camada "${layer}" não pode depender disso`);
  }
}

// ciclos
const state = new Map<string, 'visiting' | 'done'>();
function visit(file: string, path: string[]) {
  if (state.get(file) === 'done') return;
  if (state.get(file) === 'visiting') {
    problems.push(`ciclo: ${[...path.slice(path.indexOf(file)), file].join(' → ')}`);
    return;
  }
  state.set(file, 'visiting');
  for (const next of graph.get(file) ?? []) visit(next, [...path, file]);
  state.set(file, 'done');
}
for (const file of graph.keys()) visit(file, []);

if (problems.length) {
  console.error(`Arquitetura: ${problems.length} problema(s)\n  ${problems.join('\n  ')}`);
  process.exit(1);
}
console.log(`Arquitetura ok: ${graph.size} módulos, camadas respeitadas, sem ciclos.`);
