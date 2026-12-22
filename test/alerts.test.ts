import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type IncomingMessage } from 'node:http';
import { type AddressInfo, createServer as createTcpServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createServer as createTlsServer } from 'node:tls';
import {
  type Alert, type AlertSink, createAlerts, createShieldEngine, formatCef, formatSyslog, ipMasker, jsonLinesSink,
  type RequestMeta, type SecurityEvent, severityOf, syslogSink, verifyWebhookSignature, webhookSink,
} from '../src/index.ts';

const event = (type: string, detail: SecurityEvent['detail'] = {}): SecurityEvent => ({ type, detail, at: Date.parse('2026-12-22T10:00:00Z') });

/** Destino de teste: guarda o que recebe. */
function memory(): AlertSink & { got: Alert[] } {
  const got: Alert[] = [];
  return { name: 'memória', got, write: (a) => void got.push(a) };
}

test('severidade, filtro e conversão do evento', () => {
  assert.equal(severityOf('honeytoken.used'), 'critical');
  assert.equal(severityOf('bot.verified'), 'info');
  assert.equal(severityOf('threat.novo-tipo'), 'high', 'ameaça desconhecida vale alto');
  assert.equal(severityOf('outro.qualquer'), 'medium');

  const sink = memory();
  const alerts = createAlerts({ sinks: [sink], host: 'web-1', severity: { 'http.rate-limit': 'info' } });
  alerts.onEvent(event('bot.verified'));
  alerts.onEvent(event('http.rate-limit'));
  alerts.onEvent(event('threat.quarantine', { ip: '203.0.113.7', certain: true, port: 443 }));
  assert.equal(sink.got.length, 1);
  assert.deepEqual(sink.got[0], {
    timestamp: '2026-12-22T10:00:00.000Z', type: 'threat.quarantine', severity: 'critical', score: 10,
    host: 'web-1', app: 'cibertron', detail: { ip: '203.0.113.7', certain: true, port: 443 },
  });
  assert.equal(alerts.stats().filtered, 2);

  const only = memory();
  createAlerts({ sinks: [only], minSeverity: 'critical', include: (e) => e.detail.ip !== '192.0.2.1' }).onEvent(
    event('honeytoken.used', { ip: '192.0.2.1' }),
  );
  assert.equal(only.got.length, 0);
  assert.throws(() => createAlerts({ sinks: [] }), /pelo menos um destino/);
});

test('IPs: completo, só a rede, ou HMAC com chave', () => {
  const text = 'cliente 203.0.113.7, via 198.51.100.2:8080 e 2001:db8:1:2::9 (rede 2001:db8:1:2::/64) às 10:00:00.000';
  assert.equal(ipMasker('full')(text), text);
  assert.equal(
    ipMasker('truncate')(text),
    'cliente 203.0.113.0/24, via 198.51.100.0/24:8080 e 2001:db8:1::/48 (rede 2001:db8:1::/48/64) às 10:00:00.000',
  );
  const key = randomBytes(16).toString('hex');
  const hashed = ipMasker('hash', key)(text);
  assert.ok(!/203\.0\.113|198\.51|2001:db8/.test(hashed), hashed);
  assert.match(hashed, /^cliente ip-[0-9a-f]{16}, via ip-[0-9a-f]{16}:8080 e ip-[0-9a-f]{16} /);
  // o mesmo IP dá o mesmo código (o SIEM correlaciona); outra chave, outro código
  assert.equal(ipMasker('hash', key)('203.0.113.7'), ipMasker('hash', key)('203.0.113.7'));
  assert.notEqual(ipMasker('hash', key)('203.0.113.7'), ipMasker('hash', `${key}x`)('203.0.113.7'));
  assert.throws(() => ipMasker('hash'), /ipKey/);
  assert.throws(() => ipMasker('hash', 'curta'), /ipKey/);

  const sink = memory();
  createAlerts({ sinks: [sink], ip: 'hash', ipKey: key }).onEvent(
    event('actor.linked', { actor: '203.0.113.7', clients: '203.0.113.7 198.51.100.2' }),
  );
  assert.ok(!JSON.stringify(sink.got).includes('203.0.113.7'));
});

test('CEF e syslog: texto do atacante não forja campos, linhas nem alertas', () => {
  const sink = memory();
  createAlerts({ sinks: [sink], host: 'web 1' }).onEvent(
    event('threat.hostile', {
      ip: '203.0.113.7', path: '/a|b=c\\d\nCEF:0|falso|x|1|y|z|10|src=1.1.1.1', userAgent: 'x=y', client: '203.0.113.7', score: 42,
    }),
  );
  const alert = sink.got[0]!;
  const cef = formatCef(alert, '0.2.0');
  assert.ok(!cef.includes('\n'));
  assert.ok(cef.startsWith('CEF:0|cibertron|cibertron|0.2.0|threat.hostile|threat hostile|8|'));
  // a extensão volta ao original quando lida com as regras de escape do CEF
  const ext = cef.split('|').slice(7).join('|');
  const pairs = [...ext.matchAll(/(\w+)=((?:\\.|[^\\=])*?)(?= \w+=|$)/g)].map((m) => [
    m[1]!, m[2]!.replace(/\\(.)/g, (_, c: string) => (c === 'n' ? '\n' : c === 'r' ? '\r' : c)),
  ]);
  const fields = Object.fromEntries(pairs);
  assert.equal(fields.request, alert.detail.path);
  assert.equal(fields.requestClientApplication, 'x=y');
  assert.equal(fields.src, '203.0.113.7', 'o src é o verdadeiro, não o forjado');
  assert.equal(fields.cs1Label, 'client');
  assert.deepEqual(JSON.parse(fields.msg!), { score: 42 });

  // cabeçalho: um tipo de evento seu (ou o nome do app) com | não cria colunas novas
  const forged = formatCef({ ...alert, type: 'meu|evento', app: 'app|x', detail: {} }, '1|2');
  assert.equal(forged.split(/(?<!\\)\|/).length, 8, forged);
  assert.ok(forged.startsWith('CEF:0|cibertron|app\\|x|1\\|2|meu\\|evento|'));

  const line = formatSyslog(alert, { facility: 10 });
  assert.match(line, /^<83>1 2026-12-22T10:00:00\.000Z web_1 cibertron - threat.hostile - \{/);
  assert.ok(!line.includes('\n'));
  assert.deepEqual(JSON.parse(line.slice(line.indexOf('{'))), alert);
  assert.match(formatSyslog({ ...alert, severity: 'info' }, { body: 'cef', facility: 99 }), /^<190>1 .* - CEF:0\|/);
});

test('JSON por linha: uma linha por alerta, e descarta se o destino travar', () => {
  const lines: string[] = [];
  const stream = { writableLength: 0, write: (s: string) => void lines.push(s) };
  const sink = jsonLinesSink(stream, { maxBufferBytes: 100 });
  const alerts = createAlerts({ sinks: [sink] });
  alerts.onEvent(event('threat.hostile', { path: 'a\nb' }));
  assert.equal(lines.length, 1);
  assert.ok(lines[0]!.endsWith('}\n') && lines[0]!.split('\n').length === 2);
  stream.writableLength = 101;
  alerts.onEvent(event('threat.hostile'));
  assert.deepEqual(alerts.stats().sinks['json-lines'], { sent: 1, dropped: 1, failed: 0, queued: 0 });
});

test('um destino com defeito não afeta os outros nem o escudo', () => {
  const errors: string[] = [];
  const good = memory();
  const bad: AlertSink = { name: 'ruim', write: () => { throw new Error('quebrou'); } };
  const alerts = createAlerts({ sinks: [bad, good], onError: (s, e) => { errors.push(`${s}: ${e.message}`); throw new Error('e o onError também'); } });
  alerts.onEvent(event('threat.hostile'));
  assert.equal(good.got.length, 1);
  assert.deepEqual(errors, ['ruim: quebrou']);
});

/** Servidor HTTP local que responde com os status da lista, em ordem. */
async function receiver(statuses: number[] = [200], extra?: (res: import('node:http').ServerResponse) => void) {
  const got: Array<{ body: string; headers: IncomingMessage['headers'] }> = [];
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    got.push({ body, headers: req.headers });
    const status = statuses[Math.min(got.length - 1, statuses.length - 1)]!;
    if (status === 302) res.setHeader('location', 'https://outro.example/roubar');
    extra?.(res);
    res.writeHead(status).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { got, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/alertas`, close: () => server.close() };
}

test('webhook: lotes, assinatura verificável e recusa de reenvio antigo', async (t) => {
  const r = await receiver();
  t.after(r.close);
  const secret = randomBytes(24).toString('base64url');
  const sink = webhookSink({ url: r.url, secret, batchSize: 3, flushMs: 60_000 });
  const alerts = createAlerts({ sinks: [sink] });
  for (let i = 0; i < 4; i++) alerts.onEvent(event('threat.hostile', { n: i }));
  await alerts.flush();
  assert.deepEqual(r.got.map((g) => JSON.parse(g.body).alerts.length), [3, 1]);
  const { body, headers } = r.got[0]!;
  assert.equal(verifyWebhookSignature(body, headers, secret), true);
  assert.equal(verifyWebhookSignature(`${body} `, headers, secret), false, 'corpo alterado');
  assert.equal(verifyWebhookSignature(body, headers, `${secret}x`), false, 'outro segredo');
  assert.equal(verifyWebhookSignature(body, headers, secret, { now: Date.now() + 10 * 60_000 }), false, 'reenvio antigo');
  assert.equal(verifyWebhookSignature(body, new Headers(headers as Record<string, string>), secret), true);
  assert.equal(verifyWebhookSignature(body, {}, secret), false);
  assert.deepEqual(sink.stats!(), { sent: 4, dropped: 0, failed: 0, queued: 0 });
});

test('webhook: tenta de novo em 5xx, desiste em 4xx, não segue redirecionamento', async (t) => {
  const errors: string[] = [];
  const retry = await receiver([503, 500, 200]);
  t.after(retry.close);
  const a = webhookSink({ url: retry.url, retryBaseMs: 1, onError: (e) => errors.push(e.message) });
  a.write(createAlertsSample());
  await a.flush!();
  assert.equal(retry.got.length, 3);
  assert.deepEqual(a.stats!(), { sent: 1, dropped: 0, failed: 0, queued: 0 });
  assert.deepEqual(errors, ['webhook: HTTP 503', 'webhook: HTTP 500']);

  for (const status of [400, 302]) {
    const r = await receiver([status]);
    t.after(r.close);
    const s = webhookSink({ url: r.url, retryBaseMs: 1 });
    s.write(createAlertsSample());
    await s.flush!();
    assert.equal(r.got.length, 1, `${status}: uma tentativa só`);
    assert.equal(s.stats!().failed, 1);
  }
  const msgs: string[] = [];
  const down = webhookSink({ url: 'http://127.0.0.1:9/x', retries: 1, retryBaseMs: 1, onError: (e) => msgs.push(e.message) });
  down.write(createAlertsSample());
  await down.flush!();
  assert.equal(down.stats!().failed, 1);
  assert.ok(msgs.every((m) => !m.includes('127.0.0.1')), 'o erro não expõe a URL');
});

test('webhook: exige https, fila limitada, formato Slack sem injeção', async (t) => {
  assert.throws(() => webhookSink({ url: 'http://siem.example/x' }), /https/);
  assert.throws(() => webhookSink({ url: 'não é url' }), /inválida/);
  webhookSink({ url: 'http://siem.example/x', allowHttp: true });
  webhookSink({ url: 'https://siem.example/x' });

  const r = await receiver();
  t.after(r.close);
  const full = webhookSink({ url: r.url, maxQueue: 2, batchSize: 10, flushMs: 60_000 });
  for (let i = 0; i < 5; i++) full.write({ ...createAlertsSample(), detail: { n: i } });
  assert.deepEqual(full.stats!(), { sent: 0, dropped: 3, failed: 0, queued: 2 });
  await full.close!();
  assert.deepEqual(JSON.parse(r.got[0]!.body).alerts.map((a: Alert) => a.detail.n), [3, 4], 'ficam os mais novos');

  const slack = await receiver();
  t.after(slack.close);
  const s = webhookSink({ url: slack.url, format: 'slack' });
  s.write({ ...createAlertsSample(), detail: { ip: '203.0.113.7', path: '/<!channel> <@U123|admin> <https://mal.example|clique> &' } });
  await s.flush!();
  const { text } = JSON.parse(slack.got[0]!.body);
  assert.ok(text.startsWith('*[CRITICAL]* honeytoken.used em web-1 · ip=203.0.113.7 · path='));
  assert.ok(!/[<>]/.test(text), text);
  assert.ok(text.includes('&lt;!channel&gt;') && text.includes('&amp;'));

  const custom = await receiver();
  t.after(custom.close);
  const c = webhookSink({ url: custom.url, body: (list) => ({ summary: list[0]!.type, n: list.length }) });
  c.write(createAlertsSample());
  await c.flush!();
  assert.deepEqual(JSON.parse(custom.got[0]!.body), { summary: 'honeytoken.used', n: 1 });
});

function createAlertsSample(): Alert {
  const sink = memory();
  createAlerts({ sinks: [sink], host: 'web-1' }).onEvent(event('honeytoken.used', { ip: '203.0.113.7' }));
  return sink.got[0]!;
}

test('syslog UDP: RFC 5424, uma mensagem por datagrama', async (t) => {
  const server = createSocket('udp4');
  server.bind(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const got: string[] = [];
  server.on('message', (m) => got.push(m.toString()));
  const sink = syslogSink({ port: server.address().port, body: 'cef', maxMessageBytes: 300 });
  const alerts = createAlerts({ sinks: [sink], host: 'web-1' });
  alerts.onEvent(event('honeytoken.used', { ip: '203.0.113.7' }));
  alerts.onEvent(event('threat.hostile', { path: 'x'.repeat(1000) }));
  await alerts.close();
  while (got.length < 2) await new Promise((r) => setTimeout(r, 5));
  assert.match(got[0]!, /^<82>1 2026-12-22T10:00:00\.000Z web-1 cibertron - honeytoken.used - CEF:0\|cibertron\|/);
  assert.equal(Buffer.byteLength(got[1]!), 300, 'mensagem grande é cortada');
  assert.deepEqual(sink.stats!(), { sent: 2, dropped: 0, failed: 0, queued: 0 });
});

/** Servidor syslog TCP/TLS com contagem de bytes (RFC 6587). */
function frames(socket: Socket, out: string[]) {
  let buf = Buffer.alloc(0);
  socket.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    for (;;) {
      const sp = buf.indexOf(32);
      if (sp === -1) return;
      const len = Number(buf.subarray(0, sp).toString());
      if (buf.length < sp + 1 + len) return;
      out.push(buf.subarray(sp + 1, sp + 1 + len).toString());
      buf = buf.subarray(sp + 1 + len);
    }
  });
}

test('syslog TCP: guarda na fila enquanto o servidor está fora e entrega quando volta', async (t) => {
  // reserva uma porta e libera, para começar com o servidor fora do ar
  const probe = createTcpServer().listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = (probe.address() as AddressInfo).port;
  probe.close();
  await once(probe, 'close');

  const errors: string[] = [];
  const sink = syslogSink({ protocol: 'tcp', port, timeoutMs: 3000, onError: (e) => errors.push(e.message) });
  const alerts = createAlerts({ sinks: [sink], host: 'web-1' });
  alerts.onEvent(event('honeytoken.used', { path: 'com\nquebra' }));
  await new Promise((r) => setTimeout(r, 50));
  assert.ok(errors.some((e) => e.includes('ECONNREFUSED')));
  assert.equal(sink.stats!().queued, 1);

  const got: string[] = [];
  const server = createTcpServer((s) => frames(s, got)).listen(port, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  alerts.onEvent(event('threat.hostile'));
  await alerts.flush();
  while (got.length < 2) await new Promise((r) => setTimeout(r, 5));
  assert.equal(got.length, 2, 'a quebra de linha não dividiu a mensagem');
  assert.ok(got[0]!.includes('honeytoken.used') && got[1]!.includes('threat.hostile'));
  await alerts.close();
  assert.deepEqual(sink.stats!(), { sent: 2, dropped: 0, failed: 0, queued: 0 });
});

test('syslog TLS: verifica o certificado do servidor', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'cibertron-tls-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  try {
    // certificado de teste gerado na hora (nenhuma chave fica no repositório)
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'),
    ], { stdio: 'ignore' });
  } catch {
    t.skip('openssl indisponível');
    return;
  }
  const cert = readFileSync(join(dir, 'c.pem'));
  const got: string[] = [];
  const server = createTlsServer({ key: readFileSync(join(dir, 'k.pem')), cert }, (s) => frames(s, got)).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const port = (server.address() as AddressInfo).port;

  const trusted = syslogSink({ protocol: 'tls', host: 'localhost', port, tls: { ca: cert } });
  trusted.write(createAlertsSample());
  await trusted.flush!();
  while (!got.length) await new Promise((r) => setTimeout(r, 5));
  assert.match(got[0]!, /honeytoken\.used/);
  await trusted.close!();

  // sem a CA, e mesmo pedindo para não verificar, não conecta
  const errors: string[] = [];
  const untrusted = syslogSink({ protocol: 'tls', host: 'localhost', port, timeoutMs: 300, tls: { rejectUnauthorized: false }, onError: (e) => errors.push(e.message) });
  untrusted.write(createAlertsSample());
  await untrusted.close!();
  assert.equal(got.length, 1);
  assert.ok(errors.some((e) => /certificate/i.test(e)), errors.join('; '));
  assert.equal(untrusted.stats!().failed, 1);
});

test('integração: quarentena do escudo vira alerta crítico', async () => {
  const sink = memory();
  const slow: AlertSink = { name: 'lento', write: () => {}, flush: () => new Promise((r) => setTimeout(r, 50)) };
  const alerts = createAlerts({ sinks: [sink, slow], ip: 'truncate' });
  const engine = createShieldEngine({ secret: 's', onEvent: alerts.onEvent, respond: { heuristic: 'block' }, verifiedBots: false });
  const ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const meta = (url: string): RequestMeta => ({
    ip: '198.51.100.10', method: 'GET', url, header: (n) => ({ 'user-agent': ua, accept: 'text/html', 'accept-language': 'pt-BR' })[n],
  });
  for (const url of ['/adm', '/admin', '/administrator', '/painel', '/backup', '/old']) {
    const d = engine.before(meta(url));
    if (d.action === 'allow') engine.after(meta(url), 404);
  }
  const q = sink.got.find((a) => a.type === 'threat.quarantine');
  assert.ok(q, sink.got.map((a) => a.type).join(', '));
  assert.equal(q.severity, 'critical');
  assert.equal(q.detail.ip, '198.51.100.0/24');
  assert.match(String(q.detail.path), /^\/(adm|admin|administrator|painel|backup|old)$/);
  await alerts.close();
});
