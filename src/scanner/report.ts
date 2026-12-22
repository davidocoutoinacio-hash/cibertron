import type { Severity } from './rules.ts';
import type { HistoryScanResult } from './history.ts';
import type { SecretScanResult } from './scan.ts';

const LABEL: Record<Severity, string> = { alta: 'ALTA ', media: 'MÉDIA', publica: 'PÚBL.' };
const COLOR: Record<Severity, string> = { alta: '\x1b[31m', media: '\x1b[33m', publica: '\x1b[36m' };

/** Relatório para o terminal. O segredo nunca aparece inteiro. */
export function formatReport(result: SecretScanResult, color = false): string {
  const c = (sev: Severity, text: string) => (color ? `${COLOR[sev]}${text}\x1b[0m` : text);
  const dim = (text: string) => (color ? `\x1b[2m${text}\x1b[0m` : text);
  const bold = (text: string) => (color ? `\x1b[1m${text}\x1b[0m` : text);
  const out: string[] = [];
  const { findings, envProblems } = result;
  const files = new Set(findings.map((f) => f.file));
  const where = result.mode === 'git' ? 'arquivos que iriam para o repositório' : 'arquivos';

  if (findings.length === 0 && envProblems.length === 0) {
    out.push(`Nenhuma credencial encontrada fora do .env (${result.filesScanned} ${where} verificados).`);
    return out.join('\n');
  }
  out.push(bold(`${findings.length} credencial(is) fora do .env em ${files.size} arquivo(s)`)
    + dim(` · ${result.filesScanned} ${where} verificados`));

  for (const file of files) {
    out.push('', bold(file));
    for (const f of findings.filter((x) => x.file === file)) {
      const id = f.ids[0] ? `#${f.ids.join('/#')}` : '';
      const also = f.alsoMatches?.length ? dim(` (ou ${f.alsoMatches.join(', ')})`) : '';
      out.push(`  ${`${f.line}:${f.column}`.padEnd(9)} ${c(f.severity, LABEL[f.severity])}  ${`${id} ${f.name}`.trim()}${also}  ${dim(f.preview)}`);
    }
  }

  if (envProblems.length) {
    out.push('', bold('Arquivos .env'));
    for (const p of envProblems) out.push(`  ${c(p.severity, LABEL[p.severity])}  ${p.file}: ${p.message}`);
  }

  const seen = new Map<string, number>();
  for (const f of findings) seen.set(f.fingerprint, (seen.get(f.fingerprint) ?? 0) + 1);
  const repeated = [...seen.values()].filter((n) => n > 1).length;
  if (repeated) out.push('', dim(`${repeated} valor(es) aparecem em mais de um lugar (mesma impressão digital).`));

  out.push(
    '',
    'Como corrigir:',
    '  1. Mova o valor para o .env (fora do git) e leia com process.env.NOME (ou o equivalente da sua linguagem).',
    '  2. Se já foi commitado ou publicado, TROQUE a credencial no provedor: apagar do código não apaga do histórico.',
    dim('  Falso positivo? Escreva "cibertron-ignore" na linha (ou na anterior) ou coloque o caminho no .cibertronignore.'),
  );
  return out.join('\n');
}

/** Relatório do histórico do git. */
export function formatHistoryReport(result: HistoryScanResult, color = false): string {
  const c = (sev: Severity, text: string) => (color ? `${COLOR[sev]}${text}\x1b[0m` : text);
  const dim = (text: string) => (color ? `\x1b[2m${text}\x1b[0m` : text);
  const bold = (text: string) => (color ? `\x1b[1m${text}\x1b[0m` : text);
  const out: string[] = [];
  const { findings, envProblems, pullRequests } = result;
  const scope = `${result.commits} commits, ${result.refs} referências (branches, tags, remotos${pullRequests ? ', PRs' : ''})`;

  out.push(bold('Histórico do git') + dim(` · ${scope} · ${result.blobsScanned} versões de arquivo verificadas`));
  if (pullRequests) {
    out.push(dim(`  PRs/MRs baixadas: ${pullRequests.fetched}`) + (pullRequests.errors.length && pullRequests.fetched === 0
      ? dim(` (${pullRequests.errors.join('; ')})`) : ''));
  }
  if (findings.length === 0 && envProblems.length === 0) {
    out.push('Nenhuma credencial encontrada no histórico.');
    return out.join('\n');
  }
  const live = findings.filter((f) => f.inHead).length;
  out.push(`${findings.length} credencial(is) no histórico: ${live} ainda no código atual, ${findings.length - live} só no histórico.`);

  for (const f of findings) {
    const id = f.ids[0] ? `#${f.ids.join('/#')}` : '';
    const where = f.where === 'commit-message' ? f.file : `${f.file}:${f.line}`;
    const state = f.inHead ? c('alta', 'no código atual') : dim('só no histórico');
    out.push(
      '',
      `  ${c(f.severity, LABEL[f.severity])}  ${`${id} ${f.name}`.trim()}  ${dim(f.preview)}  ${state}`,
      `         ${where}`,
      dim(`         entrou em ${f.commit} (${f.date}, ${f.author}): ${f.subject}`),
      dim(`         em: ${f.refs.join(', ') || 'só no reflog local'}${f.versions > 1 ? ` · ${f.versions} versões` : ''}`),
    );
  }

  if (envProblems.length) {
    out.push('', bold('Arquivos .env commitados'));
    for (const p of envProblems) out.push(`  ${c(p.severity, LABEL[p.severity])}  ${p.file}: ${p.message}`);
  }

  out.push(
    '',
    'O que fazer:',
    '  1. TROQUE cada credencial listada no provedor. Apagar do código não basta: todo clone, fork e PR já tem o histórico.',
    '  2. Tire do código atual o que ainda está lá (mova para o .env).',
    dim('  3. Opcional: reescrever o histórico (git filter-repo) exige force push e que todos reclonem;'),
    dim('     no GitHub, as PRs antigas guardam cópia própria e só o suporte remove. Não substitui o passo 1.'),
  );
  return out.join('\n');
}
