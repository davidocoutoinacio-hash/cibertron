import { spawnSync } from 'node:child_process';
import { git, gitArgs, gitList, gitRoot, readBlobs, riskyRepoConfig } from './git.ts';
import { BINARY_EXT, globToRegex, isEnvFile, scanText, type EnvProblem, type Finding } from './scan.ts';

export interface HistoryFinding extends Finding {
  /** 'file': conteúdo de algum arquivo; 'commit-message': texto da mensagem de commit. */
  where: 'file' | 'commit-message';
  /** Commit que introduziu o valor (o mais antigo em que ele aparece). */
  commit: string;
  author: string;
  date: string;
  subject: string;
  /** O mesmo valor continua na versão atual (HEAD), em qualquer arquivo. */
  inHead: boolean;
  /** Branches, tags e PRs que contêm o commit (até 5). */
  refs: string[];
  /** Quantas versões de arquivo (ou commits) tinham este mesmo valor. */
  versions: number;
}

export interface HistoryScanOptions {
  includePublic?: boolean;
  /** Versões de arquivo maiores são puladas. Padrão 1 MB. */
  maxFileBytes?: number;
  ignore?: readonly string[];
  /**
   * Baixa as referências de todas as PRs (GitHub `refs/pull/*`) e merge requests (GitLab
   * `refs/merge-requests/*`) do `remote`, inclusive fechadas e de forks. Acessa a rede.
   */
  fetchPullRequests?: boolean;
  /** Padrão `origin`. */
  remote?: string;
  /**
   * Busca as PRs mesmo que o `.git/config` do próprio repositório defina algo que executa programas
   * no `git fetch` (ajudante de credenciais, `core.sshCommand`, `remote.*.uploadpack`). Só para
   * repositório seu: num repositório de terceiros, use um clone novo (o clone não copia o config).
   */
  trustRepoConfig?: boolean;
  /** Inclui commits que só existem no reflog local (amend, rebase, reset). Padrão true. */
  reflog?: boolean;
}

export interface HistoryScanResult {
  root: string;
  commits: number;
  refs: number;
  blobsScanned: number;
  blobsSkipped: number;
  findings: HistoryFinding[];
  envProblems: EnvProblem[];
  pullRequests?: { fetched: number; errors: string[] };
}

const SEP = '\x1f';
const END = '\x1e';

interface CommitInfo {
  /** Posição na ordem topológica (menor = mais antigo). Datas empatam em rebase e scripts. */
  order: number;
  commit: string;
  author: string;
  date: string;
  subject: string;
}

const parseCommit = (line: string, order: ReadonlyMap<string, number>): CommitInfo => {
  const [hash = '', author = '', date = '', subject = ''] = line.split(SEP);
  return { order: order.get(hash) ?? Number.MAX_SAFE_INTEGER, commit: hash.slice(0, 10), author, date: date.slice(0, 10), subject: subject.slice(0, 120) };
};

/** Baixa as refs de PRs/MRs. Erros (ex.: remote que não é GitHub nem GitLab) só são relatados. */
function fetchPullRequests(root: string, remote: string) {
  const errors: string[] = [];
  for (const [spec, label] of [
    [`+refs/pull/*/head:refs/remotes/${remote}/pr/*`, 'GitHub'],
    [`+refs/merge-requests/*/head:refs/remotes/${remote}/mr/*`, 'GitLab'],
  ] as const) {
    const res = spawnSync('git', gitArgs(root, ['fetch', '--no-tags', '--quiet', '--', remote, spec]), { encoding: 'utf8' });
    if (res.status !== 0) errors.push(`${label}: ${(res.stderr || '').trim().split('\n').at(-1) ?? 'falhou'}`);
  }
  const fetched = git(root, ['for-each-ref', '--format=x', `refs/remotes/${remote}/pr`, `refs/remotes/${remote}/mr`])
    .split('\n').filter(Boolean).length;
  return { fetched, errors };
}

/**
 * Varre o histórico inteiro do repositório: todas as versões de todos os arquivos em todos os
 * commits alcançáveis (branches, tags, remotos, PRs baixadas e reflog) e as mensagens de commit.
 * Um segredo apagado depois continua no histórico e em todo clone: é isso que se procura aqui.
 */
export function scanHistory(dir: string, options: HistoryScanOptions = {}): HistoryScanResult {
  const { includePublic = false, maxFileBytes = 1024 * 1024, reflog = true, remote = 'origin' } = options;
  const root = gitRoot(dir);
  if (!root) throw new Error(`não é um repositório git: ${dir}`);
  // nome de remote com cara de opção (`--upload-pack=...`) viraria argumento do git
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(remote)) throw new Error(`nome de remote inválido: ${remote}`);
  if (options.fetchPullRequests && !options.trustRepoConfig) {
    const risky = riskyRepoConfig(root);
    if (risky.length) {
      throw new Error(
        `a configuração do próprio repositório (.git/config) define ${risky.join(', ')}, que executa programas no git fetch. `
        + 'Por segurança, as PRs não foram buscadas. Se o repositório é seu e você confia nessa configuração, '
        + 'use --trust-repo-config; se é de terceiros, faça um clone novo (o clone não copia o .git/config).',
      );
    }
  }
  const pullRequests = options.fetchPullRequests ? fetchPullRequests(root, remote) : undefined;
  const revs = ['--all', ...(reflog ? ['--reflog'] : [])];
  const patterns = (options.ignore ?? []).map(globToRegex);

  let commits = 0;
  try {
    commits = Number(git(root, ['rev-list', '--count', ...revs]).trim());
  } catch {
    commits = 0; // repositório sem nenhum commit
  }
  const refs = git(root, ['for-each-ref', '--format=x']).split('\n').filter(Boolean).length;
  if (commits === 0) return { root, commits, refs, blobsScanned: 0, blobsSkipped: 0, findings: [], envProblems: [], pullRequests };

  const order = new Map<string, number>();
  for (const [i, hash] of git(root, ['rev-list', '--topo-order', '--reverse', ...revs]).split('\n').filter(Boolean).entries()) {
    order.set(hash, i);
  }

  // ---- todas as versões de arquivo (blobs) do histórico, com um caminho para cada
  const objects = git(root, ['rev-list', '--objects', ...revs]).split('\n').filter(Boolean);
  const pathOf = new Map<string, string>();
  for (const line of objects) {
    const space = line.indexOf(' ');
    if (space > 0 && !pathOf.has(line.slice(0, space))) pathOf.set(line.slice(0, space), line.slice(space + 1));
  }
  const check = spawnSync('git', gitArgs(root, ['cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)']), {
    input: `${[...pathOf.keys()].join('\n')}\n`, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024,
  });
  const blobs: Array<{ id: string; path: string; size: number }> = [];
  for (const line of check.stdout.split('\n')) {
    const [id = '', type, size] = line.split(' ');
    if (type === 'blob') blobs.push({ id, path: pathOf.get(id) ?? '', size: Number(size) });
  }

  const envPaths = new Set<string>();
  const toScan: typeof blobs = [];
  let skipped = 0;
  for (const b of blobs) {
    if (isEnvFile(b.path)) envPaths.add(b.path);
    else if (b.size > maxFileBytes || BINARY_EXT.test(b.path) || patterns.some((p) => p.test(b.path))) skipped++;
    else toScan.push(b);
  }

  // ---- conteúdo, em lotes (o histórico pode ser grande)
  const raw: Array<Finding & { blob: string }> = [];
  let scanned = 0;
  for (let i = 0; i < toScan.length;) {
    const batch: typeof toScan = [];
    for (let bytes = 0; i < toScan.length && bytes < 64 * 1024 * 1024; i++) {
      batch.push(toScan[i]!);
      bytes += toScan[i]!.size;
    }
    const contents = readBlobs(root, batch.map((b) => b.id));
    for (const b of batch) {
      const data = contents.get(b.id);
      if (!data || data.subarray(0, 8000).includes(0)) {
        skipped++;
        continue;
      }
      scanned++;
      for (const f of scanText(data.toString('utf8'), b.path, { includePublic })) raw.push({ ...f, blob: b.id });
    }
  }

  // ---- o que ainda está na versão atual
  const headBlobs = new Set<string>();
  try {
    for (const line of git(root, ['ls-tree', '-r', 'HEAD']).split('\n')) {
      const id = line.split(/\s+/)[2];
      if (id) headBlobs.add(id);
    }
  } catch {
    // HEAD sem commit (branch órfã)
  }
  const inHead = new Set(raw.filter((f) => headBlobs.has(f.blob)).map((f) => f.fingerprint));

  // ---- em que commit cada valor entrou (só para os blobs com achado)
  const introduced = new Map<string, CommitInfo>();
  const introOf = (blob: string): CommitInfo | undefined => {
    if (!introduced.has(blob)) {
      const lines = git(root, ['log', ...revs, `--format=%H${SEP}%an${SEP}%aI${SEP}%s`, `--find-object=${blob}`])
        .split('\n').filter(Boolean);
      const oldest = lines.map((l) => parseCommit(l, order)).sort((a, b) => a.order - b.order)[0];
      if (oldest) introduced.set(blob, oldest);
    }
    return introduced.get(blob);
  };
  const refsCache = new Map<string, string[]>();
  const refsOf = (commit: string) => {
    if (!refsCache.has(commit)) {
      refsCache.set(commit, git(root, ['for-each-ref', '--contains', commit, '--count=5', '--format=%(refname:short)'])
        .split('\n').filter(Boolean));
    }
    return refsCache.get(commit)!;
  };

  // o mesmo valor no mesmo arquivo em várias versões vira um achado só (o mais antigo)
  const grouped = new Map<string, { finding: HistoryFinding; versions: number; order: number }>();
  for (const f of raw) {
    const info = introOf(f.blob);
    if (!info) continue;
    const key = `${f.fingerprint}|${f.file}`;
    const current = grouped.get(key);
    const { blob: _blob, ...finding } = f;
    if (!current) {
      grouped.set(key, {
        versions: 1, order: info.order,
        finding: { ...finding, where: 'file', ...info, inHead: inHead.has(f.fingerprint), refs: [], versions: 1 },
      });
    } else {
      current.versions++;
      if (info.order < current.order) {
        current.order = info.order;
        Object.assign(current.finding, { ...finding, ...info });
      }
    }
  }

  // ---- mensagens de commit
  const messages = git(root, ['log', ...revs, `--format=%H${SEP}%an${SEP}%aI${SEP}%s${SEP}%B${END}`]).split(END);
  for (const entry of messages) {
    const parts = entry.replace(/^\n/, '').split(SEP);
    if (parts.length < 5) continue;
    const info = parseCommit(parts.slice(0, 4).join(SEP), order);
    for (const f of scanText(parts.slice(4).join(SEP), `mensagem do commit ${info.commit}`, { includePublic })) {
      const key = `${f.fingerprint}|msg`;
      const current = grouped.get(key);
      if (current) {
        current.versions++;
        if (info.order < current.order) {
          current.order = info.order;
          Object.assign(current.finding, { ...f, ...info });
        }
      } else {
        grouped.set(key, { versions: 1, order: info.order, finding: { ...f, where: 'commit-message', ...info, inHead: false, refs: [], versions: 1 } });
      }
    }
  }

  const findings = [...grouped.values()]
    .sort((a, b) => a.order - b.order)
    .map(({ finding, versions }) => {
      const { order: _order, ...rest } = finding as HistoryFinding & { order?: number };
      return { ...rest, versions, refs: refsOf(finding.commit) };
    });

  // ---- arquivos .env que algum dia foram commitados
  const tracked = new Set(gitList(root, []));
  const envProblems: EnvProblem[] = [...envPaths].map((path) => {
    const first = git(root, ['log', ...revs, '--diff-filter=A', `--format=%h${SEP}%aI`, '--', path]).split('\n').filter(Boolean).at(-1);
    const [hash = '?', date = ''] = (first ?? '').split(SEP);
    return {
      file: path, severity: 'alta' as const,
      message: tracked.has(path)
        ? `está no repositório desde o commit ${hash} (${date.slice(0, 10)}): troque TODAS as credenciais dele`
        : `foi commitado em ${hash} (${date.slice(0, 10)}) e removido depois, mas continua no histórico: troque as credenciais`,
    };
  });

  return { root, commits, refs, blobsScanned: scanned, blobsSkipped: skipped, findings, envProblems, pullRequests };
}
