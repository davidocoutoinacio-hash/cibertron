#!/usr/bin/env node
/**
 * cibertron-secrets: procura credenciais escritas no código-fonte, fora do .env.
 *
 *   cibertron-secrets [pasta] [--history] [--fetch-prs] [--json] [--public] [--all-files] [--fail-on alta|media] [--ignore glob]...
 *
 * Saída 0: nada encontrado. 1: credencial encontrada (bloqueie o commit/deploy). 2: erro.
 */
import { resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { formatHistoryReport, formatReport, scanDirectory, scanHistory, type Severity } from './scanner/index.ts';

const HELP = `uso: cibertron-secrets [pasta] [opções]

Procura credenciais (chaves de API, tokens, senhas, chaves privadas, strings de conexão)
escritas no código-fonte, fora dos arquivos .env. Sem pasta, pergunta qual verificar.

  --history          varre também TODO o histórico do git: cada versão de cada arquivo em todos os
                     commits de todas as branches, tags e remotos, o reflog e as mensagens de commit
  --fetch-prs        baixa antes as PRs do GitHub (refs/pull/*) e merge requests do GitLab, inclusive
                     fechadas e de forks, para varrê-las também (acessa a rede; implica --history)
  --remote NOME      remote das PRs (padrão: origin)
  --trust-repo-config  busca as PRs mesmo que o .git/config do repositório defina algo que executa
                     programas no git fetch. Só em repositório seu; em repositório de terceiros,
                     use um clone novo

  --json             saída em JSON (para CI e outras ferramentas)
  --public           mostra também chaves feitas para serem públicas (Stripe pk_, Supabase anon...)
  --all-files        num repositório git, varre também o que o .gitignore exclui
  --fail-on NÍVEL    alta | media (padrão: media). Achados abaixo do nível não mudam o código de saída
  --ignore GLOB      ignora caminhos (repita a opção). Também lê .cibertronignore na pasta
  --max-size MB      pula arquivos maiores (padrão 1)

Saída: 0 = nada encontrado, 1 = credencial encontrada, 2 = erro.
Falso positivo: "cibertron-ignore" na linha (ou na anterior).`;

async function main(argv: string[]): Promise<number> {
  const args = [...argv];
  const flag = (name: string) => {
    const i = args.indexOf(name);
    if (i < 0) return false;
    args.splice(i, 1);
    return true;
  };
  const values = (name: string) => {
    const out: string[] = [];
    for (let i = args.indexOf(name); i >= 0; i = args.indexOf(name)) {
      const v = args[i + 1];
      if (v === undefined || v.startsWith('--')) throw new Error(`${name} precisa de um valor`);
      out.push(v);
      args.splice(i, 2);
    }
    return out;
  };
  if (flag('--help') || flag('-h')) {
    console.log(HELP);
    return 0;
  }
  const json = flag('--json');
  const includePublic = flag('--public');
  const allFiles = flag('--all-files');
  const failOn = (values('--fail-on').at(-1) ?? 'media') as Severity;
  if (failOn !== 'alta' && failOn !== 'media') throw new Error('--fail-on aceita alta ou media');
  const ignore = values('--ignore');
  const fetchPrs = flag('--fetch-prs');
  const trustRepoConfig = flag('--trust-repo-config');
  const history = flag('--history') || fetchPrs;
  const remote = values('--remote').at(-1) ?? 'origin';
  const maxSize = Number(values('--max-size').at(-1) ?? 1);
  if (!(maxSize > 0)) throw new Error('--max-size precisa ser um número maior que zero');
  const unknown = args.find((a) => a.startsWith('-'));
  if (unknown) throw new Error(`opção desconhecida: ${unknown}`);

  let dir = args[0];
  if (!dir && process.stdin.isTTY && !json) {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    dir = (await rl.question('Pasta para verificar (Enter = pasta atual): ')).trim();
    rl.close();
  }
  const root = resolve(dir || '.');

  const maxFileBytes = maxSize * 1024 * 1024;
  const color = Boolean(process.stdout.isTTY && !process.env.NO_COLOR);
  const blocking = (s: Severity) => s === 'alta' || (failOn === 'media' && s === 'media');
  const fails = (r: { findings: Array<{ severity: Severity }>; envProblems: Array<{ severity: Severity }> }) =>
    r.findings.some((f) => blocking(f.severity)) || r.envProblems.some((p) => blocking(p.severity));

  const current = scanDirectory(root, { includePublic, allFiles, ignore, maxFileBytes });
  if (!json) console.log(formatReport(current, color));
  let past: ReturnType<typeof scanHistory> | undefined;
  if (history) {
    if (!json) console.log('');
    past = scanHistory(root, { includePublic, ignore, maxFileBytes, fetchPullRequests: fetchPrs, remote, trustRepoConfig });
    if (!json) console.log(formatHistoryReport(past, color));
  }
  const failed = fails(current) || (past !== undefined && fails(past));
  if (json) console.log(JSON.stringify({ ...current, history: past, failed }, null, 2));
  return failed ? 1 : 0;
}

main(process.argv.slice(2)).then(
  (code) => (process.exitCode = code),
  (e: Error) => {
    console.error(`cibertron-secrets: ${e.message}`);
    process.exitCode = 2;
  },
);
