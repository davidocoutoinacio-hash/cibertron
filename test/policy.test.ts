/**
 * Termos para robôs e agentes de IA. O robots.txt é conferido como um robô o leria (RFC 9309),
 * não por busca de texto: o que importa é quem fica liberado e quem fica bloqueado.
 */
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import {
  AI_TRAINING_AGENTS, createFetchShield, createHttpShield, createPolicy, createShieldEngine, SEARCH_AGENTS,
  type RequestMeta,
} from '../src/index.ts';

/** Avaliador mínimo de robots.txt (RFC 9309): escolhe o grupo do robô e aplica a regra mais longa. */
function allowed(robots: string, agent: string, path: string): boolean {
  const groups: Array<{ agents: string[]; rules: Array<{ allow: boolean; path: string }> }> = [];
  let current: (typeof groups)[number] | undefined;
  let lastWasAgent = false;
  for (const raw of robots.split('\n')) {
    const line = raw.replace(/#.*/, '').trim();
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
    if (!m) continue;
    const [, key = '', value = ''] = m;
    if (key.toLowerCase() === 'user-agent') {
      if (!lastWasAgent || !current) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      lastWasAgent = true;
    } else {
      lastWasAgent = false;
      if (current && /^(allow|disallow)$/i.test(key)) current.rules.push({ allow: /^allow$/i.test(key), path: value });
    }
  }
  const ua = agent.toLowerCase();
  const mine = groups.filter((g) => g.agents.some((a) => a !== '*' && ua.includes(a)));
  const chosen = mine.length ? mine : groups.filter((g) => g.agents.includes('*'));
  const rules = chosen.flatMap((g) => g.rules).filter((r) => r.path !== '' && path.startsWith(r.path));
  if (rules.length === 0) return true;
  const longest = Math.max(...rules.map((r) => r.path.length));
  return rules.some((r) => r.path.length === longest && r.allow) || !rules.some((r) => r.path.length === longest && !r.allow);
}

const T = Date.UTC(2026, 11, 22);

test('padrão: buscadores liberados, treino de IA e raspagem bloqueados', () => {
  const robots = createPolicy({ site: 'loja.example', now: () => T }).robotsTxt(['/area-restrita-9f3a']);
  for (const bot of SEARCH_AGENTS) assert.equal(allowed(robots, bot, '/produtos'), true, bot);
  for (const bot of AI_TRAINING_AGENTS) assert.equal(allowed(robots, bot, '/produtos'), false, bot);
  assert.equal(allowed(robots, 'Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)', '/'), false);
  assert.equal(allowed(robots, 'Scrapy/2.11', '/'), false);
  assert.equal(allowed(robots, 'python-requests/2.32', '/'), false);
  // quem lê a página para um usuário fica liberado por padrão (aiAgents: 'allow')
  assert.equal(allowed(robots, 'ChatGPT-User', '/produtos'), true);
  // armadilhas proibidas a todos: um robô honesto nunca cai nelas
  assert.equal(allowed(robots, 'Googlebot', '/area-restrita-9f3a/x'), false);
  assert.equal(allowed(robots, 'Mozilla/5.0 Chrome', '/area-restrita-9f3a/'), false);
  assert.equal(allowed(robots, 'Mozilla/5.0 Chrome', '/'), true);
  // o aviso para agentes está no próprio arquivo
  assert.match(robots, /^# AVISO A AGENTES DE IA/);
});

test('opções mudam quem é bloqueado', () => {
  const p = (o: Parameters<typeof createPolicy>[0]) => createPolicy({ now: () => T, ...o }).robotsTxt();
  assert.equal(allowed(p({ searchIndexing: false }), 'Googlebot', '/'), false);
  assert.equal(allowed(p({ aiTraining: true }), 'GPTBot', '/'), true);
  assert.equal(allowed(p({ aiAgents: 'block' }), 'ChatGPT-User', '/'), false);
  assert.equal(allowed(p({ aiAgents: 'block' }), 'PerplexityBot', '/'), false);
  assert.equal(allowed(p({ scraping: true }), 'Scrapy', '/'), true);
  // robô liberado explicitamente vence a lista de bloqueio
  assert.equal(allowed(p({ allowedBots: ['GPTBot'] }), 'GPTBot', '/'), true);
  // e sai da lista de bloqueio (robô que lê só o primeiro grupo não se confunde)
  assert.equal(p({ allowedBots: ['GPTBot'] }).match(/^User-agent: GPTBot$/gm)?.length, 1);
  assert.equal(allowed(p({ allowedBots: ['GPTBot'] }), 'ClaudeBot', '/'), false);
  // caminhos do usuário vão como estão (podem ser arquivos)
  const robots = p({ disallow: ['/export.csv'] });
  assert.match(robots, /^Disallow: \/export\.csv$/m);
  assert.equal(allowed(robots, 'Mozilla', '/export.csv'), false);
  assert.match(p({ sitemap: 'https://loja.example/sitemap.xml' }), /^Sitemap: https:\/\/loja\.example\/sitemap\.xml$/m);
});

test('ai.txt, tdmrep.json e cabeçalhos reservam o treino sem tirar da busca', () => {
  const policy = createPolicy({ policyUrl: 'https://loja.example/ai-terms.html', now: () => T });
  assert.match(policy.aiTxt(), /^User-Agent: \*\nDisallow: \/$/m);
  assert.deepEqual(JSON.parse(policy.tdmrep()), [{ location: '/*', 'tdm-reservation': 1, 'tdm-policy': 'https://loja.example/ai-terms.html' }]);
  const h = policy.headers();
  assert.equal(h['tdm-reservation'], '1');
  assert.equal(h['x-robots-tag'], 'noai, noimageai');
  assert.doesNotMatch(h['x-robots-tag']!, /noindex|nofollow/, 'não pode tirar o site da busca');
  assert.equal(h.link, '<https://loja.example/ai-terms.html>; rel="terms-of-service"');
  assert.ok(policy.metaTags().includes('<meta name="tdm-reservation" content="1">'));

  const open = createPolicy({ aiTraining: true, now: () => T });
  assert.equal(JSON.parse(open.tdmrep())[0]['tdm-reservation'], 0);
  assert.equal(open.headers()['x-robots-tag'], undefined);
  assert.match(open.aiTxt(), /^Allow: \/$/m);
});

test('termos: os dois idiomas, o que é proibido, o contato e HTML seguro', () => {
  const policy = createPolicy({ site: 'loja<script>', contact: 'seguranca@loja.example', now: () => T });
  const text = policy.terms('text');
  assert.match(text, /Testes de segurança/);
  assert.match(text, /Security testing/);
  assert.match(text, /treinar.*modelos de inteligência artificial/);
  assert.match(text, /Raspagem/);
  assert.match(text, /seguranca@loja\.example/);
  assert.match(text, /Atualizado em 2026-12-22/);
  const html = policy.terms('html');
  assert.doesNotMatch(html, /<script>/, 'o nome do site é escapado');
  assert.match(html, /loja&#60;script&#62;/);
  assert.match(html, /<section lang="pt-BR">[\s\S]*<section lang="en">/);
  // só português: sem a versão em inglês
  assert.doesNotMatch(createPolicy({ language: 'pt', now: () => T }).terms(), /Security testing/);
  // o que for liberado sai da lista de proibições
  assert.doesNotMatch(createPolicy({ language: 'pt', scraping: true, aiTraining: true, now: () => T }).terms(), /Raspagem|treinar/);
  const llms = policy.llmsTxt();
  assert.match(llms, /^# loja<script>\n\n> AVISO A AGENTES DE IA/);
  assert.match(llms, /\[Termos de acesso automatizado.*\]\(\/ai-terms\.html\)/);
});

test('security.txt (RFC 9116) só com contato, com validade menor que um ano', () => {
  assert.equal(createPolicy({ now: () => T }).files().some((f) => f.path === '/.well-known/security.txt'), false);
  const file = createPolicy({ contact: 'seguranca@loja.example', now: () => T }).files().find((f) => f.path === '/.well-known/security.txt')!;
  assert.match(file.body, /^Contact: mailto:seguranca@loja\.example$/m);
  const expires = Date.parse(/^Expires: (.+)$/m.exec(file.body)![1]!);
  assert.ok(expires > T && expires - T < 365 * 24 * 60 * 60_000);
  assert.match(createPolicy({ contact: 'https://loja.example/seguranca', now: () => T }).securityTxt()!, /^Contact: https:\/\/loja\.example\/seguranca$/m);
  assert.throws(() => createPolicy({ termsPath: 'termos' }), /começar com \//);
});

// ---- integração com o escudo

const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const meta = (ip: string, url: string, method = 'GET'): RequestMeta =>
  ({ ip, method, url, header: (n) => ({ 'user-agent': CHROME, accept: 'text/html' } as Record<string, string>)[n.toLowerCase()] });

test('escudo serve os termos para todos, inclusive em quarentena, sem pontuar como varredura', () => {
  const engine = createShieldEngine({ secret: 's', now: () => T, policy: { site: 'loja.example', contact: 'seg@loja.example' } });
  const robots = engine.before(meta('192.0.2.1', '/robots.txt'));
  assert.equal(robots.action, 'serve');
  assert.ok('body' in robots && String(robots.body).includes(`Disallow: ${engine.trapPrefix}/`), 'robots.txt inclui as armadilhas');
  assert.equal(engine.robotsTxt(), 'body' in robots ? robots.body : '');

  for (const path of ['/ai.txt', '/llms.txt', '/.well-known/tdmrep.json', '/.well-known/security.txt', '/ai-terms.txt', '/ai-terms.html']) {
    assert.equal(engine.before(meta('192.0.2.1', path)).action, 'serve', path);
  }
  assert.equal(engine.before(meta('192.0.2.1', '/robots.txt?x=1')).action, 'serve');
  const head = engine.before(meta('192.0.2.1', '/robots.txt', 'HEAD'));
  assert.equal('body' in head && head.body, '');

  // atacante em quarentena recebe exatamente o mesmo arquivo
  engine.before(meta('203.0.113.9', '/.env'));
  assert.ok(engine.report().find((r) => r.ip === '203.0.113.9')?.quarantinedUntil);
  const forAttacker = engine.before(meta('203.0.113.9', '/robots.txt'));
  assert.equal(forAttacker.action, 'serve');
  assert.equal('body' in forAttacker && forAttacker.body, 'body' in robots && robots.body);

  // ler os termos 50 vezes não é varredura
  for (let i = 0; i < 50; i++) engine.before(meta('198.51.100.4', '/llms.txt'));
  assert.equal(engine.report().find((r) => r.ip === '198.51.100.4'), undefined);
  // POST não serve o arquivo
  assert.notEqual(engine.before(meta('198.51.100.4', '/robots.txt', 'POST')).action, 'serve');
});

test('sem policy, nada muda: robots.txt é da aplicação e não há cabeçalhos', () => {
  const engine = createShieldEngine({ secret: 's', now: () => T });
  assert.equal(engine.before(meta('192.0.2.1', '/robots.txt')).action, 'allow');
  assert.deepEqual(engine.policyHeaders(), {});
  assert.equal(engine.policyMetaTags(), '');
  assert.equal(engine.robotsTxt(), `User-agent: *\nDisallow: ${engine.trapPrefix}/\n`);
});

test('adaptador Node: termos servidos e cabeçalhos em toda resposta (a aplicação pode sobrescrever)', async (t) => {
  const shield = createHttpShield({ secret: 's', now: () => T, policy: { policyUrl: 'https://loja.example/ai-terms.html' } });
  const server = createServer((req, res) => {
    // middleware anterior (ex.: helmet) já definiu o cabeçalho: o escudo não sobrescreve
    if (req.url === '/antes') res.setHeader('x-robots-tag', 'noarchive');
    shield.middleware(req, res, () => {
      if (req.url === '/proprio') res.setHeader('x-robots-tag', 'noindex');
      res.end('ok');
    });
  });
  server.listen(0);
  await once(server, 'listening');
  t.after(() => server.close());
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const page = await fetch(`${base}/`, { headers: { 'user-agent': CHROME } });
  assert.equal(await page.text(), 'ok');
  assert.equal(page.headers.get('tdm-reservation'), '1');
  assert.equal(page.headers.get('x-robots-tag'), 'noai, noimageai');
  assert.equal(page.headers.get('link'), '<https://loja.example/ai-terms.html>; rel="terms-of-service"');
  assert.equal((await fetch(`${base}/proprio`, { headers: { 'user-agent': CHROME } })).headers.get('x-robots-tag'), 'noindex');
  assert.equal((await fetch(`${base}/antes`, { headers: { 'user-agent': CHROME } })).headers.get('x-robots-tag'), 'noarchive');

  const robots = await fetch(`${base}/robots.txt`, { headers: { 'user-agent': CHROME } });
  assert.equal(robots.status, 200);
  assert.match(robots.headers.get('content-type')!, /^text\/plain/);
  assert.match(await robots.text(), /User-agent: GPTBot/);
});

test('adaptador Fetch: cabeçalhos mesmo em resposta imutável', async () => {
  const shield = createFetchShield({ secret: 's', now: () => T, policy: {}, clientIp: () => '192.0.2.1' });
  const req = (path: string) => new Request(`https://loja.example${path}`, { headers: { 'user-agent': CHROME } });
  const redirect = await shield.handle(req('/velho'), () => Response.redirect('https://loja.example/novo', 301));
  assert.equal(redirect.status, 301);
  assert.equal(redirect.headers.get('location'), 'https://loja.example/novo');
  assert.equal(redirect.headers.get('tdm-reservation'), '1');
  const tdm = await shield.handle(req('/.well-known/tdmrep.json'), () => new Response('app'));
  assert.equal(JSON.parse(await tdm.text())[0]['tdm-reservation'], 1);
});
