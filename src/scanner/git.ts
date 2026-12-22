import { execFileSync, spawnSync } from 'node:child_process';
import { devNull } from 'node:os';

const opts = { encoding: 'utf8' as const, maxBuffer: 512 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] as ['ignore', 'pipe', 'ignore'] };

/**
 * O `.git/config` de um repositório pode mandar o git executar programas (ex.: `core.fsmonitor`).
 * Quem analisa uma pasta recebida pronta (zip, pendrive) não pode rodar código de um estranho só
 * por usar o scanner. A linha de comando vence o arquivo do repositório, então anulamos aqui
 * tudo que executa algo nos comandos de leitura que o scanner usa.
 */
const SAFE_CONFIG = [
  'core.fsmonitor=false', `core.hooksPath=${devNull}`, 'core.pager=cat', 'log.showSignature=false',
  'core.alternateRefsCommand=', 'protocol.ext.allow=never', 'protocol.fd.allow=never', 'gc.auto=0', 'maintenance.auto=false',
].flatMap((c) => ['-c', c]);

/** Argumentos do git com as configurações perigosas anuladas. */
export const gitArgs = (dir: string, args: readonly string[]) => [...SAFE_CONFIG, '-C', dir, ...args];

/** Executa git na pasta. Lança se falhar. */
export const git = (dir: string, args: string[]) => execFileSync('git', gitArgs(dir, args), opts);

/**
 * Configurações do PRÓPRIO repositório (não as suas, globais) que executam programas durante um
 * `git fetch`. Elas não podem ser simplesmente anuladas porque há usos legítimos (ex.: uma chave
 * SSH por repositório), então a busca de PRs se recusa a rodar e explica.
 */
const RISKY_FOR_FETCH = /^(?:credential\..*helper|core\.(?:sshcommand|askpass|gitproxy)|remote\..*\.(?:uploadpack|receivepack|vcs))$/i;

export function riskyRepoConfig(dir: string): string[] {
  let listing: string;
  try {
    listing = git(dir, ['config', '--list', '--show-scope', '--includes', '-z']);
  } catch {
    return [];
  }
  // com -z, o git alterna: escopo \0 chave\nvalor \0 escopo \0 ...
  const keys = new Set<string>();
  const parts = listing.split('\0');
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const scope = parts[i]!;
    const key = parts[i + 1]!.split('\n')[0]!;
    if ((scope === 'local' || scope === 'worktree') && RISKY_FOR_FETCH.test(key)) keys.add(key);
  }
  return [...keys];
}

export function gitRoot(dir: string): string | undefined {
  try {
    return git(dir, ['rev-parse', '--show-toplevel']).trim();
  } catch {
    return undefined;
  }
}

export const gitList = (dir: string, args: string[]) => git(dir, ['ls-files', '-z', ...args]).split('\0').filter(Boolean);

/** Envia linhas para `git cat-file --batch` e devolve o conteúdo de cada objeto. */
export function readBlobs(dir: string, ids: readonly string[]): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  if (ids.length === 0) return out;
  const res = spawnSync('git', gitArgs(dir, ['cat-file', '--batch']), { input: `${ids.join('\n')}\n`, maxBuffer: 1024 * 1024 * 1024 });
  if (res.status !== 0) throw new Error(`git cat-file falhou: ${res.stderr?.toString().trim()}`);
  const buf = res.stdout;
  let pos = 0;
  while (pos < buf.length) {
    const nl = buf.indexOf(10, pos);
    if (nl < 0) break;
    const [id = '', type, size] = buf.subarray(pos, nl).toString('utf8').split(' ');
    if (type === 'missing' || size === undefined) {
      pos = nl + 1;
      continue;
    }
    const n = Number(size);
    out.set(id, buf.subarray(nl + 1, nl + 1 + n));
    pos = nl + 1 + n + 1;
  }
  return out;
}
