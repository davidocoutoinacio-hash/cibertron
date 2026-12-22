/**
 * Verificação de buscadores. O DNS é simulado: cada teste diz o que o DNS reverso e o direto
 * respondem, inclusive o que um atacante consegue configurar (o DNS reverso do próprio IP).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  type BotResolver, canonicalIp, claimedBot, createBotVerifier, createShieldEngine, type RequestMeta,
  type SecurityEvent, SEARCH_BOT_PROVIDERS, verifyBot,
} from '../src/index.ts';

const GOOGLE = SEARCH_BOT_PROVIDERS.find((p) => p.name === 'Google')!;
const GOOGLEBOT_UA = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const fail = (code: string) => Promise.reject(Object.assign(new Error(code), { code }));

/** DNS simulado: `ptr` é o DNS reverso (que o dono do IP controla), `a` o direto (que o dono do nome controla). */
function dns(ptr: Record<string, string[] | string>, a: Record<string, string[] | string> = {}) {
  const calls = { reverse: [] as string[], resolve: [] as string[] };
  const resolver: BotResolver = {
    reverse: (ip) => {
      calls.reverse.push(ip);
      const r = ptr[ip];
      return r === undefined ? fail('ENOTFOUND') : typeof r === 'string' ? (r === 'never' ? new Promise(() => {}) : fail(r)) : Promise.resolve(r);
    },
    resolve: (host) => {
      calls.resolve.push(host);
      const r = a[host];
      return r === undefined ? fail('ENOTFOUND') : typeof r === 'string' ? fail(r) : Promise.resolve(r);
    },
  };
  return { resolver, calls };
}

test('Googlebot verdadeiro: DNS reverso no domínio e DNS direto de volta ao mesmo IP', async () => {
  const { resolver } = dns({ '66.249.66.1': ['crawl-66-249-66-1.googlebot.com.'] }, { 'crawl-66-249-66-1.googlebot.com': ['66.249.66.1'] });
  assert.deepEqual(await verifyBot('66.249.66.1', GOOGLE, { resolver }), {
    provider: 'Google', status: 'verified', host: 'crawl-66-249-66-1.googlebot.com',
  });
  // IPv4 mapeado em IPv6 (como o Node às vezes entrega o endereço do socket)
  assert.equal((await verifyBot('::ffff:66.249.66.1', GOOGLE, { resolver })).status, 'verified');
});

test('fraudes: DNS reverso forjado, domínio parecido, nuvem do Google, sem DNS reverso', async () => {
  const cases: Array<[string, Record<string, string[] | string>, Record<string, string[] | string>, RegExp]> = [
    // o atacante configura o DNS reverso do próprio IP, mas não controla googlebot.com
    ['203.0.113.7', { '203.0.113.7': ['crawl-1.googlebot.com'] }, { 'crawl-1.googlebot.com': ['66.249.66.1'] }, /não confirma/],
    // e um nome que não existe no DNS direto também não serve
    ['203.0.113.7', { '203.0.113.7': ['crawl-9.googlebot.com'] }, {}, /não confirma/],
    // domínio do atacante que só contém o nome do buscador
    ['203.0.113.7', { '203.0.113.7': ['crawl.googlebot.com.evil.example'] }, { 'crawl.googlebot.com.evil.example': ['203.0.113.7'] }, /fora do domínio/],
    ['203.0.113.7', { '203.0.113.7': ['notgooglebot.com'] }, { 'notgooglebot.com': ['203.0.113.7'] }, /fora do domínio/],
    // máquina de cliente do Google Cloud: o nome é do Google, mas qualquer um consegue um
    ['34.1.2.3', { '34.1.2.3': ['3.2.1.34.bc.googleusercontent.com'] }, { '3.2.1.34.bc.googleusercontent.com': ['34.1.2.3'] }, /fora do domínio/],
    ['198.51.100.9', {}, {}, /sem DNS reverso/],
  ];
  for (const [ip, ptr, a, reason] of cases) {
    const v = await verifyBot(ip, GOOGLE, { resolver: dns(ptr, a).resolver });
    assert.equal(v.status, 'spoofed', `${ip} ${JSON.stringify(ptr)}`);
    assert.match(v.reason!, reason);
  }
});

test('DNS fora do ar ou lento: inconclusivo, nunca fraude', async () => {
  const unknown = async (ptr: Record<string, string[] | string>, a: Record<string, string[] | string> = {}) =>
    (await verifyBot('66.249.66.1', GOOGLE, { resolver: dns(ptr, a).resolver, timeoutMs: 20 })).status;
  assert.equal(await unknown({ '66.249.66.1': 'ESERVFAIL' }), 'unknown');
  assert.equal(await unknown({ '66.249.66.1': 'ETIMEOUT' }), 'unknown');
  assert.equal(await unknown({ '66.249.66.1': 'never' }), 'unknown', 'tempo esgotado');
  assert.equal(await unknown({ '66.249.66.1': ['crawl-1.googlebot.com'] }, { 'crawl-1.googlebot.com': 'ESERVFAIL' }), 'unknown');
});

test('IPv6 em forma longa e curta, faixas publicadas e reconhecimento pelo User-Agent', async () => {
  assert.equal(canonicalIp('2001:4860:4801:0010:0000:0000:0000:0001'), '2001:4860:4801:10::1');
  const { resolver } = dns(
    { '2001:4860:4801:10::1': ['crawl-2001-4860-4801-10--1.googlebot.com'] },
    { 'crawl-2001-4860-4801-10--1.googlebot.com': ['2001:4860:4801:0010:0000:0000:0000:0001'] },
  );
  assert.equal((await verifyBot('2001:4860:4801:0010::1', GOOGLE, { resolver })).status, 'verified');

  // robô que publica faixas de IP em vez de DNS reverso
  const gptbot = { name: 'GPTBot', userAgent: /\bGPTBot\b/i, ranges: ['192.0.2.64/28'] };
  assert.equal((await verifyBot('192.0.2.70', gptbot, { resolver })).status, 'verified');
  assert.equal((await verifyBot('192.0.2.99', gptbot, { resolver })).status, 'spoofed');

  assert.equal(claimedBot(GOOGLEBOT_UA)?.name, 'Google');
  assert.equal(claimedBot('Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)')?.name, 'Bing');
  assert.equal(claimedBot('Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)')?.name, 'Yandex');
  assert.equal(claimedBot(CHROME), undefined);
  assert.equal(claimedBot(undefined), undefined);
});

test('verificador: uma consulta por IP, limite de consultas simultâneas, nova tentativa após inconclusivo', async () => {
  let t = 0;
  const { resolver, calls } = dns(
    { '66.249.66.1': ['crawl-66-249-66-1.googlebot.com'], '66.249.66.2': 'ESERVFAIL' },
    { 'crawl-66-249-66-1.googlebot.com': ['66.249.66.1'] },
  );
  const verifier = createBotVerifier({ resolver, now: () => t });
  assert.equal(verifier.check('66.249.66.1', CHROME), undefined, 'não diz ser robô: nem consulta');
  assert.deepEqual(verifier.check('66.249.66.1', GOOGLEBOT_UA), { provider: 'Google' }, 'primeira vez: sem resultado ainda');
  for (let i = 0; i < 20; i++) verifier.check('66.249.66.1', GOOGLEBOT_UA);
  await verifier.settled();
  assert.equal(verifier.check('66.249.66.1', GOOGLEBOT_UA)?.verdict?.status, 'verified');
  assert.equal(calls.reverse.length, 1);

  verifier.check('66.249.66.2', GOOGLEBOT_UA);
  await verifier.settled();
  assert.equal(verifier.check('66.249.66.2', GOOGLEBOT_UA)?.verdict?.status, 'unknown');
  t += 6 * 60_000;
  verifier.check('66.249.66.2', GOOGLEBOT_UA);
  await verifier.settled();
  assert.equal(calls.reverse.filter((ip) => ip === '66.249.66.2').length, 2, 'inconclusivo tenta de novo depois de 5 min');

  // enxurrada de Googlebots falsos de IPs diferentes: no máximo maxPending consultas de uma vez
  const slow = dns(Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`198.51.100.${i}`, 'never'])));
  // tempo-limite curto: a contagem abaixo acontece antes dele, e o processo não fica esperando
  const limited = createBotVerifier({ resolver: slow.resolver, maxPending: 4, timeoutMs: 50 });
  for (let i = 0; i < 50; i++) limited.check(`198.51.100.${i}`, GOOGLEBOT_UA);
  assert.equal(slow.calls.reverse.length, 4);
});

// ---- no escudo

const meta = (ip: string, url: string, ua: string): RequestMeta =>
  ({ ip, method: 'GET', url, header: (n) => ({ 'user-agent': ua, accept: 'text/html' } as Record<string, string>)[n.toLowerCase()] });

function shield(extra: Parameters<typeof createShieldEngine>[0] = {}) {
  const events: SecurityEvent[] = [];
  const { resolver } = dns(
    { '66.249.66.1': ['crawl-66-249-66-1.googlebot.com'], '203.0.113.7': ['crawl-1.googlebot.com'] },
    { 'crawl-66-249-66-1.googlebot.com': ['66.249.66.1'], 'crawl-1.googlebot.com': ['66.249.66.1'] },
  );
  const engine = createShieldEngine({
    secret: 's', perMinute: 30, verifiedBots: { resolver }, onEvent: (e) => events.push(e), ...extra,
  });
  return { engine, events };
}

test('Googlebot verificado: passa por 404 em massa, limite de taxa e prova de trabalho, e nunca vê o mundo falso', async () => {
  const { engine, events } = shield({ challenge: { mode: 'always' } });
  engine.before(meta('66.249.66.1', '/', GOOGLEBOT_UA));
  await engine.settleBotChecks();
  for (let i = 0; i < 200; i++) {
    const m = meta('66.249.66.1', `/produto-antigo-${i}`, GOOGLEBOT_UA);
    assert.equal(engine.before(m).action, 'allow', `requisição ${i}`);
    engine.after(m, 404);
  }
  // link velho para um caminho isca: vai para a aplicação (404 real), não para o conteúdo falso
  assert.equal(engine.before(meta('66.249.66.1', '/.env', GOOGLEBOT_UA)).action, 'allow');
  // só a primeira requisição (antes do DNS responder) foi tratada como cliente comum; as 201 seguintes não contam
  const entry = engine.report().find((r) => r.ip === '66.249.66.1');
  assert.equal(entry?.requests, 1);
  assert.equal(entry?.level, 'ok');
  assert.equal(entry?.quarantinedUntil, undefined);
  assert.deepEqual(events.filter((e) => e.type.startsWith('bot.')).map((e) => [e.type, e.detail.host]), [
    ['bot.verified', 'crawl-66-249-66-1.googlebot.com'],
  ]);
});

test('Googlebot falso: pontuação de suspeito, sem nenhum privilégio, e as iscas continuam valendo', async () => {
  const { engine, events } = shield();
  engine.before(meta('203.0.113.7', '/', GOOGLEBOT_UA));
  await engine.settleBotChecks();
  const spoofed = events.find((e) => e.type === 'bot.spoofed');
  assert.equal(spoofed?.detail.bot, 'Google');
  assert.match(String(spoofed?.detail.reason), /não confirma/);
  const entry = engine.report().find((r) => r.ip === '203.0.113.7');
  assert.ok(entry && entry.score >= 8, `pontuação ${entry?.score}`);
  // quatro 404 bastam para a quarentena (um navegador comum precisaria de muito mais)
  for (let i = 0; i < 4; i++) {
    const m = meta('203.0.113.7', `/admin-${i}`, GOOGLEBOT_UA);
    engine.before(m);
    engine.after(m, 404);
  }
  assert.ok(engine.report().find((r) => r.ip === '203.0.113.7')?.quarantinedUntil, 'em quarentena');
  assert.equal(engine.before(meta('203.0.113.7', '/.env', GOOGLEBOT_UA)).action, 'deceive');
});

test('enquanto a verificação não termina, quem diz ser Googlebot é um cliente comum', () => {
  const { engine } = shield();
  // sem esperar a verificação: caminho isca recebe o mundo falso normalmente
  assert.equal(engine.before(meta('66.249.66.1', '/.env', GOOGLEBOT_UA)).action, 'deceive');
});

test('verifiedBots: false não consulta DNS e não dá privilégio a ninguém', async () => {
  const { engine, events } = shield({ verifiedBots: false });
  engine.before(meta('66.249.66.1', '/', GOOGLEBOT_UA));
  await engine.settleBotChecks();
  for (let i = 0; i < 40; i++) engine.before(meta('66.249.66.1', '/', GOOGLEBOT_UA));
  assert.equal(engine.before(meta('66.249.66.1', '/', GOOGLEBOT_UA)).action, 'rate-limit');
  assert.equal(events.some((e) => e.type.startsWith('bot.')), false);
});
