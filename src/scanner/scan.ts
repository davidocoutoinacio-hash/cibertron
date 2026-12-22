import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join, relative, sep } from 'node:path';
import { gitList, gitRoot } from './git.ts';
import { entropy, isPlaceholder } from './validators.ts';
import { RULES, type Rule, type Severity } from './rules.ts';

export interface Finding {
  file: string;
  line: number;
  column: number;
  /** Números da lista de formatos (0 = segredo atribuído direto no código). */
  ids: number[];
  name: string;
  category: string;
  severity: Severity;
  /** Começo do valor e tamanho. O segredo nunca é mostrado inteiro (o relatório vai para logs de CI). */
  preview: string;
  /** Impressão do valor (sha256 curto): acha o mesmo segredo em outros arquivos sem expô-lo. */
  fingerprint: string;
  /** Outras regras que também explicam o trecho. */
  alsoMatches?: string[];
}

export interface EnvProblem {
  file: string;
  severity: Severity;
  message: string;
}

export interface SecretScanOptions {
  /** Inclui chaves feitas para serem públicas (Stripe pk_, Supabase anon...). Padrão false. */
  includePublic?: boolean;
  /**
   * Varre todos os arquivos, inclusive os que o .gitignore exclui (exceto node_modules e .git).
   * Padrão: num repositório git, só o que iria para o repositório.
   */
  allFiles?: boolean;
  /** Arquivos maiores são pulados. Padrão 1 MB. */
  maxFileBytes?: number;
  /** Caminhos a ignorar (glob: `*`, `**`, `?`). Somam-se aos do `.cibertronignore`. */
  ignore?: readonly string[];
}

export interface SecretScanResult {
  root: string;
  mode: 'git' | 'filesystem';
  filesScanned: number;
  filesSkipped: number;
  findings: Finding[];
  envProblems: EnvProblem[];
}

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt', '.output',
  '.svelte-kit', '.turbo', '.cache', '.parcel-cache', '.venv', 'venv', '__pycache__', 'vendor', 'target', 'bower_components',
]);
export const BINARY_EXT = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|psd|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|so|dylib|dll|exe|bin|o|a|wasm|woff2?|ttf|otf|eot|mp[34]|mov|avi|mkv|webm|wav|flac|ogg|sqlite|db|lockb)$/i;
const SUPPRESS = 'cibertron-ignore';

/** Arquivo de variáveis de ambiente: é onde os segredos DEVEM estar, então não é varrido. */
export function isEnvFile(path: string): boolean {
  const name = basename(path);
  if (/\.(?:example|sample|template|dist|defaults?|schema)$/i.test(name)) return false;
  return /^\.env(?:\..+)?$/i.test(name) || /\.env$/i.test(name);
}

export function globToRegex(glob: string): RegExp {
  let g = glob.trim().replace(/^\.\//, '');
  const dir = g.endsWith('/');
  if (dir) g = g.slice(0, -1);
  const anchored = g.includes('/');
  const body = g.replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\/?/g, '\uE000').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\uE000/g, '.*');
  return new RegExp(`${anchored ? '^' : '(?:^|/)'}${body}${dir ? '/' : '(?:$|/)'}`);
}

const lineStartsOf = (text: string) => {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
};

/**
 * Achados por arquivo. Acima disso o arquivo é um despejo gerado (o CI já falha), e continuar
 * comparando cada candidato com os anteriores tornaria a varredura quadrática.
 */
export const MAX_FINDINGS_PER_FILE = 1000;

function position(starts: number[], index: number): { line: number; column: number } {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= index) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: index - starts[lo]! + 1 };
}

const mask = (value: string) => `${value.slice(0, Math.min(8, Math.floor(value.length / 3)))}…(${value.length})`;
const fingerprintOf = (value: string) => createHash('sha256').update(value).digest('hex').slice(0, 12);

/**
 * Procura credenciais num texto. `file` só identifica os achados.
 * Valores com cara de exemplo (`xxxx`, `<sua-chave>`, `${VAR}`) e linhas com `cibertron-ignore` são ignorados.
 */
export function scanText(text: string, file = '<texto>', options: Pick<SecretScanOptions, 'includePublic'> = {}): Finding[] {
  const starts = lineStartsOf(text);
  const lineAt = (n: number) => text.slice(starts[n - 1] ?? 0, (starts[n] ?? text.length + 1) - 1);
  // por linha, calculado uma vez: num arquivo de uma linha só com milhares de candidatos, recortar
  // e varrer a linha a cada candidato seria quadrático
  const suppressedLines = new Map<number, boolean>();
  const suppressed = (n: number) => {
    let v = suppressedLines.get(n);
    if (v === undefined) {
      v = lineAt(n).includes(SUPPRESS);
      suppressedLines.set(n, v);
    }
    return v;
  };
  const taken: Array<{ from: number; to: number; finding: Finding }> = [];
  const findings: Finding[] = [];

  for (const rule of RULES as Rule[]) {
    if (findings.length >= MAX_FINDINGS_PER_FILE) break;
    if (rule.severity === 'publica' && !options.includePublic) continue;
    if (rule.skipFiles?.test(file)) continue;
    const contextLines = new Map<number, boolean>();
    const inContext = (n: number) => {
      let v = contextLines.get(n);
      if (v === undefined) {
        v = rule.context!.test(lineAt(n));
        contextLines.set(n, v);
      }
      return v;
    };
    for (const m of text.matchAll(rule.pattern)) {
      if (findings.length >= MAX_FINDINGS_PER_FILE) break;
      const from = m.index;
      const to = from + m[0].length;
      const value = (rule.group !== undefined ? m[rule.group] : m.slice(1).find((g) => g !== undefined)) ?? m[0];
      if (!value) continue;
      const { line, column } = position(starts, from);
      if (suppressed(line) || (line > 1 && suppressed(line - 1))) continue;
      if (rule.context && !inContext(line) && !(line > 1 && inContext(line - 1))) continue;
      if (!rule.allowRepeats && isPlaceholder(value)) continue;
      if (rule.minEntropy !== undefined && entropy(value) < rule.minEntropy) continue;
      const verdict = rule.validate ? rule.validate(value, m) : true;
      if (verdict === false) continue;
      const fix = typeof verdict === 'object' ? verdict : {};
      const severity = fix.severity ?? rule.severity;
      if (severity === 'publica' && !options.includePublic) continue;
      const name = fix.name ?? rule.name;

      const overlap = taken.find((t) => from < t.to && to > t.from);
      if (overlap) {
        // o mesmo trecho já foi explicado por uma regra mais específica
        if (!rule.generic && overlap.finding.name !== name) {
          overlap.finding.alsoMatches = [...(overlap.finding.alsoMatches ?? []), name];
        }
        continue;
      }
      const finding: Finding = {
        file, line, column, ids: fix.ids ?? rule.ids, name, category: rule.category, severity,
        preview: mask(value), fingerprint: fingerprintOf(value),
      };
      taken.push({ from, to, finding });
      findings.push(finding);
    }
  }
  return findings.sort((a, b) => a.line - b.line || a.column - b.column);
}

function walk(dir: string, root: string, out: string[]) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(full, root, out);
    } else if (entry.isFile()) out.push(relative(root, full).split(sep).join('/'));
  }
}

/** Os arquivos .env estão fora do repositório e da imagem Docker? */
function checkEnvFiles(root: string, mode: 'git' | 'filesystem', listed: string[], envOnDisk: string[]): EnvProblem[] {
  const problems: EnvProblem[] = [];
  if (mode === 'git') {
    const tracked = new Set(gitList(root, []));
    for (const file of listed.filter(isEnvFile)) {
      problems.push(tracked.has(file)
        ? { file, severity: 'alta', message: 'já está no repositório: remova com `git rm --cached`, troque as credenciais (continuam no histórico) e inclua no .gitignore' }
        : { file, severity: 'alta', message: 'não está no .gitignore: o próximo `git add .` envia as credenciais' });
    }
  } else if (envOnDisk.length > 0) {
    const ignore = existsSync(join(root, '.gitignore')) ? readFileSync(join(root, '.gitignore'), 'utf8') : '';
    if (!/^[ \t]*\/?(?:\*\*\/)?\.env(?:\*|\.\*)?[ \t]*\r?$/m.test(ignore) && !/^[ \t]*\*\.env[ \t]*\r?$/m.test(ignore)) {
      problems.push({ file: '.gitignore', severity: 'media', message: 'não há regra para .env (a pasta não é um repositório git; confira antes de versionar)' });
    }
  }
  if (envOnDisk.length > 0 && existsSync(join(root, 'Dockerfile'))) {
    const di = existsSync(join(root, '.dockerignore')) ? readFileSync(join(root, '.dockerignore'), 'utf8') : '';
    if (!/^[ \t]*(?:\*\*\/)?\.env/m.test(di) && !/^[ \t]*\*\*?\/?\*?\.env/m.test(di)) {
      problems.push({ file: '.dockerignore', severity: 'alta', message: 'o .env não é excluído: um `COPY . .` no Dockerfile coloca as credenciais dentro da imagem' });
    }
  }
  return problems;
}

/** Varre uma pasta à procura de credenciais escritas fora do .env. */
export function scanDirectory(dir: string, options: SecretScanOptions = {}): SecretScanResult {
  const { maxFileBytes = 1024 * 1024, includePublic = false, allFiles = false } = options;
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new Error(`pasta não encontrada: ${dir}`);
  const inGit = gitRoot(dir) !== undefined;
  const mode: 'git' | 'filesystem' = inGit && !allFiles ? 'git' : 'filesystem';

  let files: string[];
  if (mode === 'git') files = gitList(dir, ['-co', '--exclude-standard']);
  else {
    files = [];
    walk(dir, dir, files);
  }
  const ignoreFile = join(dir, '.cibertronignore');
  const patterns = [
    ...(existsSync(ignoreFile) ? readFileSync(ignoreFile, 'utf8').split('\n') : []),
    ...(options.ignore ?? []),
  ].map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).map(globToRegex);

  const envOnDisk: string[] = [];
  walkEnv(dir, dir, envOnDisk);
  const findings: Finding[] = [];
  let scanned = 0;
  let skipped = 0;

  for (const file of files) {
    if (isEnvFile(file)) continue;
    if (patterns.some((p) => p.test(file)) || BINARY_EXT.test(file)) {
      skipped++;
      continue;
    }
    const full = join(dir, file);
    let data: Buffer;
    try {
      const st = statSync(full);
      if (!st.isFile() || st.size > maxFileBytes) {
        skipped++;
        continue;
      }
      data = readFileSync(full);
    } catch {
      skipped++; // apagado depois de listado, sem permissão etc.
      continue;
    }
    if (data.subarray(0, 8000).includes(0)) {
      skipped++;
      continue;
    }
    scanned++;
    findings.push(...scanText(data.toString('utf8'), file, { includePublic }));
  }

  return {
    root: dir, mode, filesScanned: scanned, filesSkipped: skipped, findings,
    envProblems: checkEnvFiles(dir, mode, files, envOnDisk),
  };
}

/** .env presentes na pasta (mesmo os ignorados pelo git), para as checagens de .gitignore e Docker. */
function walkEnv(dir: string, root: string, out: string[], depth = 0) {
  if (depth > 6) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walkEnv(join(dir, entry.name), root, out, depth + 1);
    } else if (isEnvFile(entry.name)) out.push(relative(root, join(dir, entry.name)));
  }
}
