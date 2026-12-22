import { execFileSync, spawnSync } from 'node:child_process';

const opts = { encoding: 'utf8' as const, maxBuffer: 512 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] as ['ignore', 'pipe', 'ignore'] };

/** Executa git na pasta. Lança se falhar. */
export const git = (dir: string, args: string[]) => execFileSync('git', ['-C', dir, ...args], opts);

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
  const res = spawnSync('git', ['-C', dir, 'cat-file', '--batch'], { input: `${ids.join('\n')}\n`, maxBuffer: 1024 * 1024 * 1024 });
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
