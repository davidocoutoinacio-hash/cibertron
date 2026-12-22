import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { analyzeLogs, parseLogTime } from '../src/cli.ts';

const line = (ip: string, sec: number, path: string, status: number, ua: string) =>
  `${ip} - - [21/Dec/2026:10:00:${String(sec).padStart(2, '0')} -0300] "GET ${path} HTTP/1.1" ${status} 123 "-" "${ua}"`;

test('lê a data do log com fuso', () => {
  assert.equal(parseLogTime('21/Dec/2026:10:00:05 -0300'), Date.parse('2026-12-21T13:00:05Z'));
});

test('encontra o agente varrendo e ignora o usuário comum no log', async () => {
  const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36';
  const log = [
    line('198.51.100.7', 1, '/', 200, chrome),
    line('198.51.100.7', 2, '/favicon.ico', 404, chrome),
    line('198.51.100.7', 3, '/produtos', 200, chrome),
    ...['/app', '/adm', '/admin', '/administrator', '/painel', '/backup', '/config'].map((p, i) =>
      line('203.0.113.66', 10 + i, p, p === '/app' ? 200 : 404, 'python-httpx/0.27'),
    ),
    line('192.0.2.9', 30, '/.git/config', 404, 'curl/8.5'),
    line('192.0.2.10', 31, '/', 200, 'Mozilla/5.0 (compatible; ClaudeBot/1.0)'),
    'linha quebrada',
  ].join('\n');

  const result = await analyzeLogs([Readable.from([log])]);
  assert.equal(result.lines, 13);
  assert.equal(result.skipped, 1);
  const byIp = new Map(result.threats.map((t) => [t.ip, t]));
  assert.equal(byIp.get('203.0.113.66')?.quarantineReason, 'threat-score');
  assert.equal(byIp.get('192.0.2.9')?.quarantineReason, 'decoy');
  assert.equal(byIp.get('192.0.2.10')?.kind, 'ai-agent');
  assert.ok(!byIp.has('198.51.100.7'), 'usuário comum não aparece');
});
