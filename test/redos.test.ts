/**
 * ReDoS e custo quadrático: cada função recebe a entrada de ataque no maior tamanho que o atacante
 * controla naquela camada (URL e cabeçalhos: 16 KB; saída de modelo: 100 KB; arquivo: 1 MB).
 * Antes das correções, cada uma destas entradas levava de segundos a minutos. O tempo-limite faz o
 * teste falhar em vez de travar o CI se o problema voltar.
 *
 * `scripts/check-redos.ts` confere todas as expressões isoladamente; aqui é a função de verdade.
 */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { analyzeLogs } from '../src/cli.ts';
import { createShieldEngine, fingerprint, normalizePath, type RequestMeta, redactSecrets, sanitizeOutput } from '../src/index.ts';
import { MAX_FINDINGS_PER_FILE, RULES, scanDirectory, scanText } from '../src/scanner/index.ts';
import { isPlaceholder } from '../src/scanner/validators.ts';

const KB = 1024;
const MB = 1024 * KB;
const T = { timeout: 15_000 };

/** Tempo da chamada (a pior de 3, descontando a primeira compilação). */
function time(fn: () => unknown): number {
  fn();
  let worst = 0;
  for (let i = 0; i < 3; i++) {
    const t = performance.now();
    fn();
    worst = Math.max(worst, performance.now() - t);
  }
  return worst;
}
const fill = (unit: string, bytes: number) => unit.repeat(Math.ceil(bytes / unit.length)).slice(0, bytes);

// orçamentos com folga para CI lento; antes das correções eram ordens de grandeza maiores
const REQUEST_MS = 100;
const AI_MS = 300;

test('requisição: User-Agent e URL montados não travam o escudo', T, () => {
  // pior caso gerado pelo recheck: `(\d+)` e `.*` disputam os mesmos dígitos
  const ua = `Mozilla/5.0 Version/${'0'.repeat(16 * KB)}`;
  assert.ok(time(() => fingerprint({ header: (n) => (n === 'user-agent' ? ua : undefined) })) < REQUEST_MS, 'User-Agent');

  for (const url of [`/${fill('/', 16 * KB)}a`, fill('/a', 16 * KB), `${fill('/', 16 * KB)}`]) {
    assert.ok(time(() => normalizePath(url)) < REQUEST_MS, `URL ${url.slice(0, 10)}…`);
  }

  const engine = createShieldEngine({ secret: 's', verifiedBots: false });
  const meta = (ip: string): RequestMeta => ({
    ip, method: 'GET', url: `/${fill('a/', 16 * KB)}x`, header: (n) => (n === 'user-agent' ? ua : n === 'host' ? 'loja.example' : undefined),
  });
  let n = 0;
  assert.ok(time(() => engine.before(meta(`198.51.100.${n++ % 250}`))) < REQUEST_MS, 'before()');
  // origem montada pela aplicação a partir do Host (controlado pelo atacante)
  const origin = `https://${fill('/', 16 * KB)}a`;
  assert.ok(time(() => engine.trapHtml(meta('198.51.100.9'), origin)) < REQUEST_MS, 'trapHtml()');
});

test('IA embutida: saída de modelo montada não trava a sanitização', T, () => {
  const policy = { allowHosts: ['app.exemplo.example'] };
  const attacks = {
    // ^ com /m recomeça depois de \r e \u2028; o rótulo atravessava essas quebras
    'referência com \\r': `[${fill('a\r[', 100 * KB)}`,
    'referência com \\u2028': `[${fill('a\u2028[', 100 * KB)}`,
    // `.` não casa \u2028: a cerca de código voltava atrás em cada crase
    'cerca com \\u2028': `${fill('`', 100 * KB)}\u2028x`,
    'link inline': `](${fill(' ', 100 * KB)}`,
  };
  for (const [name, text] of Object.entries(attacks)) {
    assert.ok(time(() => sanitizeOutput(text, policy)) < AI_MS, name);
  }
  // JWT: recomeçava a cada -eyJ dentro de um trecho longo
  assert.ok(time(() => redactSecrets(fill('-eyJAAAAAAAAA', 100 * KB))) < AI_MS, 'JWT');
});

test('cibertron-logs: linha de log montada pelo atacante não trava a análise', T, async () => {
  const line = `203.0.113.7 - - [22/Dec/2026:10:00:00 +0000] "GET ${fill('a', 16 * KB)}`;
  const t = performance.now();
  await analyzeLogs([Readable.from([`${line}\n`.repeat(20)])]);
  assert.ok(performance.now() - t < 1000, `${Math.round(performance.now() - t)} ms`);
});

test('scanner: cada regra contra o seu pior caso em 1 MB', T, () => {
  const RULE_MS = 600; // por regra; a pior aceitável mede ~350 ms, as vulneráveis passavam de 2 s
  const rule = (id: number) => RULES.find((r) => r.ids.includes(id))!;
  const scan = (id: number, text: string) => time(() => [...text.matchAll(rule(id).pattern)]);
  const cases: Array<[string, number]> = [
    // cada cabeçalho repetido abria uma janela de 2000 caracteres sobre os seguintes
    ['PuTTY', scan(241, fill('PuTTY-User-Key-File-2: ssh-rsa ', MB))],
    ['SQL Server', scan(216, fill('Server=a;Database=b;', MB))],
    ['JDBC', scan(217, fill('jdbc:mysql://h/db?x=1&', MB))],
    ['Azure Service Bus', scan(13, fill('Endpoint=sb://', MB))],
    // começava depois de cada _ de um identificador gigante
    ['genérica', scan(0, `${fill('a_', MB - 20)}password = "x"`)],
  ];
  // validações rodam sobre o valor casado, que pode ter quase 1 MB
  const basic = Buffer.from(`${fill('a:', 700 * KB)}\n`).toString('base64');
  const validate = rule(247).validate!;
  cases.push(['Basic (validação)', time(() => validate(basic, [basic] as unknown as RegExpMatchArray))]);
  cases.push(['valor de exemplo', time(() => isPlaceholder(fill('<a', MB)))]);
  for (const [name, ms] of cases) assert.ok(ms < RULE_MS, `${name}: ${Math.round(ms)} ms`);
});

test('scanner: milhares de candidatos numa linha só não deixam a varredura quadrática', T, () => {
  const rnd = (n: number) => Array.from(randomBytes(n), (b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b % 32]).join('');
  // linha de 1 MB comum, para comparar
  const baseline = time(() => scanText(fill('const valor = calcula(a, b); ', MB), 'src/x.ts'));
  const cases: Record<string, string> = {
    // descartados (valor de exemplo): não contam para o limite de achados, então sem a memória por
    // linha cada um recortava e varria a linha inteira de novo
    'candidatos descartados': fill('AKIAXXXXXXXXXXXXXXXX ', MB),
    'candidatos reais': Array.from({ length: 50_000 }, () => `AKIA${rnd(16)}`).join(' ').slice(0, MB),
  };
  for (const [name, text] of Object.entries(cases)) {
    let found: unknown[] = [];
    const ms = time(() => {
      found = scanText(text, 'src/x.ts');
    });
    assert.ok(ms < baseline * 4 + 1000, `${name}: ${Math.round(ms)} ms (linha comum: ${Math.round(baseline)} ms)`);
    if (name === 'candidatos reais') assert.equal(found.length, MAX_FINDINGS_PER_FILE);
  }
});

test('scanner: .gitignore e .dockerignore enormes não travam a checagem do .env', T, (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'cibertron-redos-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, '.env'), 'X=1\n');
  writeFileSync(join(dir, 'Dockerfile'), 'FROM node\n');
  // \s atravessava linhas: cada linha em branco recomeçava a busca até o fim do arquivo
  writeFileSync(join(dir, '.gitignore'), `${'\n'.repeat(MB)}x`);
  writeFileSync(join(dir, '.dockerignore'), `${' \n'.repeat(MB / 2)}x`);
  const start = performance.now();
  const r = scanDirectory(dir, { allFiles: true, maxFileBytes: 1 });
  assert.ok(performance.now() - start < 2000, `${Math.round(performance.now() - start)} ms`);
  assert.ok(r.envProblems.some((p) => p.file === '.gitignore'));
});
