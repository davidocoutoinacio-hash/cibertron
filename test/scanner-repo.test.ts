/**
 * Varredura de pastas e do histórico do git, com repositórios reais em pasta temporária.
 * Os segredos são montados em tempo de execução (o arquivo não contém nenhum literal).
 */
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { scanDirectory, scanHistory } from '../src/scanner/index.ts';

const AN = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const rnd = (n: number) => Array.from(randomBytes(n), (b) => AN[b % AN.length]).join('');
const github = () => `ghp_${rnd(36)}`;
const stripe = () => `sk_live_${rnd(40)}`;

// git isolado da configuração do usuário (assinatura, hooks, branch padrão)
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' };
const g = (dir: string, ...args: string[]) =>
  execFileSync('git', ['-C', dir, '-c', 'user.name=Dev', '-c', 'user.email=dev@exemplo.invalid', '-c', 'commit.gpgsign=false', ...args],
    { env: ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

function repo(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'cibertron-scan-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  g(dir, 'init', '-q', '-b', 'main');
  const write = (path: string, content: string) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), content);
  };
  const commit = (message: string) => {
    g(dir, 'add', '-A');
    g(dir, 'commit', '-q', '--allow-empty', '-m', message);
    return g(dir, 'rev-parse', '--short=10', 'HEAD').trim();
  };
  return { dir, write, commit };
}

test('pasta: acusa o código e o .env desprotegido, nunca o conteúdo do .env', (t) => {
  const { dir, write } = repo(t);
  const token = github();
  write('src/config.ts', `export const token = "${token}";\n`);
  write('.env', `GITHUB_TOKEN=${github()}\n`);
  write('gerado/segredo.js', `x = "${stripe()}"`);
  write('.gitignore', 'gerado/\n');
  const r = scanDirectory(dir);
  assert.equal(r.mode, 'git');
  assert.deepEqual(r.findings.map((f) => [f.file, f.ids[0]]), [['src/config.ts', 110]]);
  assert.equal(r.findings[0]!.line, 1);
  assert.match(r.envProblems[0]!.message, /não está no \.gitignore/);
  // o que o .gitignore exclui só entra com allFiles
  assert.ok(scanDirectory(dir, { allFiles: true }).findings.some((f) => f.file === 'gerado/segredo.js'));
});

test('pasta: .env no .gitignore está ok; Dockerfile sem .dockerignore não', (t) => {
  const { dir, write } = repo(t);
  write('.env', `STRIPE=${stripe()}\n`);
  write('.gitignore', '.env\n');
  assert.deepEqual(scanDirectory(dir).envProblems, []);
  write('Dockerfile', 'FROM node:22\nCOPY . .\n');
  assert.match(scanDirectory(dir).envProblems[0]!.message, /dentro da imagem/);
  write('.dockerignore', '.env\nnode_modules\n');
  assert.deepEqual(scanDirectory(dir).envProblems, []);
});

test('pasta: .cibertronignore e --ignore', (t) => {
  const { dir, write } = repo(t);
  write('fixtures/chaves.txt', `${github()}\n`);
  write('src/a.ts', `t = "${github()}"`);
  assert.equal(scanDirectory(dir).findings.length, 2);
  assert.equal(scanDirectory(dir, { ignore: ['fixtures/'] }).findings.length, 1);
  write('.cibertronignore', '# fixtures de teste\n**/chaves.txt\n');
  assert.equal(scanDirectory(dir).findings.length, 1);
});

test('pasta fora de git: pula node_modules e avisa se não há regra para .env', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'cibertron-fs-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'node_modules/pacote'), { recursive: true });
  writeFileSync(join(dir, 'node_modules/pacote/index.js'), `k = "${github()}"`);
  writeFileSync(join(dir, 'app.py'), `API_KEY = "${stripe()}"\n`);
  writeFileSync(join(dir, '.env'), 'X=1\n');
  const r = scanDirectory(dir);
  assert.equal(r.mode, 'filesystem');
  assert.deepEqual(r.findings.map((f) => f.file), ['app.py']);
  assert.equal(r.envProblems[0]?.file, '.gitignore');
});

test('histórico: segredo apagado, só numa branch, na mensagem de commit e no reflog', (t) => {
  const { dir, write, commit } = repo(t);
  const removed = stripe();
  write('src/pagamento.ts', `const chave = "${removed}";\n`);
  const first = commit('integra pagamento');
  write('src/pagamento.ts', 'const chave = process.env.STRIPE_KEY;\n');
  commit('move chave para o .env');

  g(dir, 'checkout', '-q', '-b', 'experimento');
  const onBranch = github();
  write('scripts/deploy.sh', `curl -H "Authorization: token ${onBranch}" ...\n`);
  commit('script de deploy');
  g(dir, 'checkout', '-q', 'main');

  const inMessage = github();
  commit(`ajusta CI\n\ntoken usado: ${inMessage}`);

  write('.env', `SENHA=${rnd(12)}\n`);
  commit('adiciona configuracao');
  g(dir, 'rm', '-q', '--cached', '.env');
  write('.gitignore', '.env\n');
  commit('remove .env');

  // commit reescrito com amend: só sobra no reflog
  write('tmp.txt', `${github()}\n`);
  commit('temporario');
  write('tmp.txt', 'limpo\n');
  g(dir, 'add', '-A');
  g(dir, 'commit', '-q', '--amend', '-m', 'temporario');

  const r = scanHistory(dir);
  const by = (file: string) => r.findings.find((f) => f.file === file);

  const pay = by('src/pagamento.ts')!;
  assert.equal(pay.ids[0], 45);
  assert.equal(pay.commit, first, 'aponta o commit que introduziu');
  assert.equal(pay.inHead, false, 'já saiu do código atual, mas está no histórico');
  assert.ok(pay.refs.includes('main'));

  const branch = by('scripts/deploy.sh')!;
  assert.deepEqual(branch.refs, ['experimento'], 'só existe na branch');

  const msg = r.findings.find((f) => f.where === 'commit-message')!;
  assert.equal(msg.ids[0], 110);
  assert.equal(msg.subject, 'ajusta CI');

  assert.ok(by('tmp.txt'), 'commit reescrito ainda está no reflog');
  assert.equal(scanHistory(dir, { reflog: false }).findings.some((f) => f.file === 'tmp.txt'), false);

  assert.equal(r.envProblems[0]?.file, '.env');
  assert.match(r.envProblems[0]!.message, /removido depois, mas continua no histórico/);
  // o segredo nunca vai inteiro para o resultado
  assert.equal(JSON.stringify(r).includes(removed), false);
});

test('histórico: o mesmo segredo em várias versões vira um achado só', (t) => {
  const { dir, write, commit } = repo(t);
  const key = stripe();
  write('cfg.ts', `const k = "${key}";\n`);
  const first = commit('v1');
  for (let i = 2; i <= 4; i++) {
    write('cfg.ts', `// versão ${i}\nconst k = "${key}";\n`);
    commit(`v${i}`);
  }
  const r = scanHistory(dir);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0]!.versions, 4);
  assert.equal(r.findings[0]!.commit, first);
  assert.equal(r.findings[0]!.inHead, true);
});

test('histórico: PR que só existe no remoto é encontrada com fetchPullRequests', (t) => {
  const origin = repo(t);
  origin.write('README.md', 'projeto\n');
  origin.commit('inicio');
  // uma PR (de fork, fechada etc.): o GitHub guarda em refs/pull/N/head, fora das branches
  g(origin.dir, 'checkout', '-q', '-b', 'tmp-pr');
  const leaked = github();
  origin.write('ci.yml', `token: "${leaked}"\n`);
  origin.commit('PR: adiciona CI');
  g(origin.dir, 'update-ref', 'refs/pull/7/head', 'HEAD');
  g(origin.dir, 'checkout', '-q', 'main');
  g(origin.dir, 'branch', '-q', '-D', 'tmp-pr');

  const clone = mkdtempSync(join(tmpdir(), 'cibertron-clone-'));
  t.after(() => rmSync(clone, { recursive: true, force: true }));
  execFileSync('git', ['clone', '-q', origin.dir, clone], { env: ENV });

  assert.equal(scanHistory(clone).findings.length, 0, 'um clone comum não traz as PRs');
  const r = scanHistory(clone, { fetchPullRequests: true });
  assert.equal(r.pullRequests?.fetched, 1);
  assert.equal(r.findings[0]?.file, 'ci.yml');
  assert.deepEqual(r.findings[0]?.refs, ['origin/pr/7']);
});

test('repositório hostil: o .git/config não faz o scanner executar programas', (t) => {
  const { dir, write, commit } = repo(t);
  const marker = (name: string) => join(dir, '..', `${dir.split('/').at(-1)}-${name}`);
  t.after(() => {
    for (const n of ['fsmonitor', 'pager', 'gpg', 'uploadpack', 'trusted']) rmSync(marker(n), { force: true });
  });
  write('a.txt', 'x\n');
  commit('init');
  // commit com cabeçalho de assinatura: é nele que o `log` chamaria o verificador (gpg.program)
  const head = g(dir, 'rev-parse', 'HEAD').trim();
  const tree = g(dir, 'rev-parse', 'HEAD^{tree}').trim();
  const signed = execFileSync('git', ['-C', dir, 'hash-object', '-t', 'commit', '-w', '--stdin'], {
    env: ENV, encoding: 'utf8',
    input: `tree ${tree}\nparent ${head}\nauthor Dev <dev@exemplo.invalid> 1700000000 +0000\n`
      + `committer Dev <dev@exemplo.invalid> 1700000000 +0000\n`
      + 'gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAd\n -----END PGP SIGNATURE-----\n\nassinado\n',
  }).trim();
  g(dir, 'update-ref', 'HEAD', signed);
  // o que um repositório recebido pronto (zip, pendrive) pode trazer no .git/config
  g(dir, 'config', 'core.fsmonitor', `touch ${marker('fsmonitor')}; false`);
  g(dir, 'config', 'core.pager', `touch ${marker('pager')}`);
  g(dir, 'config', 'log.showSignature', 'true');
  const fakeGpg = marker('gpg.sh');
  writeFileSync(fakeGpg, `#!/bin/sh\ntouch ${marker('gpg')}\nexit 1\n`, { mode: 0o755 });
  t.after(() => rmSync(fakeGpg, { force: true }));
  g(dir, 'config', 'gpg.program', fakeGpg);
  scanDirectory(dir);
  scanHistory(dir);
  for (const n of ['fsmonitor', 'pager', 'gpg']) assert.equal(existsSync(marker(n)), false, `executou ${n}`);

  // busca de PRs com programa no config do repositório: recusa e explica
  g(dir, 'remote', 'add', 'origin', dir);
  g(dir, 'config', 'remote.origin.uploadpack', `touch ${marker('uploadpack')}; git-upload-pack`);
  assert.throws(() => scanHistory(dir, { fetchPullRequests: true }), /remote\.origin\.uploadpack.*--trust-repo-config/s);
  assert.equal(existsSync(marker('uploadpack')), false);
  // nome de remote com cara de opção não vira argumento do git
  assert.throws(() => scanHistory(dir, { remote: `--upload-pack=touch ${marker('uploadpack')}` }), /remote inválido/);
  assert.equal(existsSync(marker('uploadpack')), false);
  // com --trust-repo-config o usuário assume a configuração (aqui, o uploadpack roda)
  g(dir, 'config', 'remote.origin.uploadpack', `touch ${marker('trusted')}; git-upload-pack`);
  scanHistory(dir, { fetchPullRequests: true, trustRepoConfig: true });
  assert.equal(existsSync(marker('trusted')), true);
});

test('CLI: código de saída, --history e --json', (t) => {
  const { dir, write, commit } = repo(t);
  const cli = resolve(import.meta.dirname, '../src/secrets-cli.ts');
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', env: { ...ENV, NO_COLOR: '1' } });

  write('a.ts', 'export const x = 1;\n');
  commit('limpo');
  assert.equal(run(dir).status, 0);

  write('a.ts', `export const x = "${github()}";\n`);
  commit('vaza');
  write('a.ts', 'export const x = process.env.X;\n');
  commit('corrige');
  assert.equal(run(dir).status, 0, 'o código atual está limpo');
  const hist = run(dir, '--history');
  assert.equal(hist.status, 1, 'mas o histórico não');
  assert.match(hist.stdout, /só no histórico/);
  assert.match(hist.stdout, /TROQUE/);

  const json = JSON.parse(run(dir, '--history', '--json').stdout);
  assert.equal(json.failed, true);
  assert.equal(json.history.findings[0].ids[0], 110);

  write('b.ts', `const senha = "Minha#Senha2024";\n`); // gravidade média // cibertron-ignore: exemplo de teste
  assert.equal(run(dir, '--fail-on', 'alta').status, 0);
  assert.equal(run(dir).status, 1);
  assert.equal(run(join(dir, 'nao-existe')).status, 2);
  assert.equal(run(dir, '--opcao-errada').status, 2);
});
