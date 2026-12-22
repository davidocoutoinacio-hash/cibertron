#!/usr/bin/env node
/**
 * Analisa logs de acesso (formato "combined" do nginx/Apache) e aponta varreduras,
 * scanners, agentes de IA e acessos a caminhos isca que já aconteceram.
 *
 *   cibertron-logs /var/log/nginx/access.log [outro.log ...] [--json] [--limit 30]
 *   zcat access.log.*.gz | cibertron-logs - --json
 */
import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { createShieldEngine, type RequestMeta } from './core/engine.ts';
import type { SecurityEvent } from './core/events.ts';

// método e caminho não contêm espaço nem aspas: sem sobreposição entre os trechos, sem ReDoS
const LINE = /^(\S+) \S+ \S+ \[([^\]]+)\] "([^\s"]+) ([^\s"]+)(?: [^"]*)?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/;
const MONTHS: Record<string, string> = {
  Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
  Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12',
};

/** "10/Oct/2025:13:55:36 -0300" -> epoch ms */
export function parseLogTime(value: string): number {
  const m = /^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{2})(\d{2})$/.exec(value);
  if (!m) return Number.NaN;
  return Date.parse(`${m[3]}-${MONTHS[m[2]!]}-${m[1]}T${m[4]}${m[5]}:${m[6]}`);
}

export async function analyzeLogs(sources: NodeJS.ReadableStream[], limit = 30) {
  let clock = 0;
  const events: SecurityEvent[] = [];
  const engine = createShieldEngine({
    // sem verificação de buscador: análise de logs antigos não deve consultar DNS de milhares de IPs
    deception: false, challenge: { mode: 'off' }, perMinute: Number.MAX_SAFE_INTEGER, now: () => clock, verifiedBots: false,
    onEvent: (e) => events.push(e),
  });
  let lines = 0;
  let skipped = 0;
  for (const source of sources) {
    for await (const line of createInterface({ input: source, crlfDelay: Infinity })) {
      lines++;
      const m = LINE.exec(line);
      const time = m ? parseLogTime(m[2]!) : Number.NaN;
      if (!m || Number.isNaN(time)) {
        skipped++;
        continue;
      }
      // logs fora de ordem não podem voltar o relógio
      clock = Math.max(clock, time);
      const headers: Record<string, string | undefined> = { 'user-agent': m[8], referer: m[7] };
      const meta: RequestMeta = {
        ip: m[1]!,
        method: m[3]!,
        url: m[4]!,
        header: (name) => (headers[name] && headers[name] !== '-' ? headers[name] : undefined),
        partialHeaders: true,
      };
      if (engine.before(meta).action === 'allow') engine.after(meta, Number(m[5]), undefined, { out: Number(m[6]) || 0 });
    }
  }
  // achados que não são por IP: anomalia da população, volume, enumeração de IDs
  const findings = events.filter((e) => /^threat\.(anomaly|volume|id-enumeration|distributed-scan)$/.test(e.type));
  return { lines, skipped, threats: engine.report(limit), findings };
}

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const limitIndex = args.indexOf('--limit');
  const limit = limitIndex >= 0 ? Number(args[limitIndex + 1]) : 30;
  const files = args.filter((a, i) => (a === '-' || !a.startsWith('--')) && !(limitIndex >= 0 && i === limitIndex + 1));
  if (files.length === 0) {
    console.error('uso: cibertron-logs <access.log | -> [...] [--json] [--limit N]');
    process.exit(2);
  }
  const sources = files.map((f) => (f === '-' ? process.stdin : createReadStream(f)));
  const result = await analyzeLogs(sources, limit);

  if (json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  console.log(`${result.lines} linhas analisadas (${result.skipped} ignoradas por formato)\n`);
  for (const f of result.findings) {
    console.log(`[${new Date(f.at).toISOString()}] ${f.type} ${JSON.stringify(f.detail)}`);
  }
  if (result.findings.length) console.log('');
  if (result.threats.length === 0) {
    console.log('Nenhuma ameaça encontrada.');
    return;
  }
  for (const t of result.threats) {
    const label = t.quarantinedUntil ? `QUARENTENA (${t.quarantineReason})` : t.level.toUpperCase();
    const who = t.name ? `${t.kind}: ${t.name}` : t.kind;
    console.log(`${t.ip.padEnd(40)} ${label.padEnd(34)} risco ${String(t.score).padStart(5)}  ${who}`);
    console.log(`  ${t.requests} requisições, ${t.firstSeen} → ${t.lastSeen}`);
    if (t.recentMisses.length) console.log(`  caminhos inexistentes: ${t.recentMisses.join(' ')}`);
    if (t.userAgents.length) console.log(`  user-agent: ${t.userAgents[0]}`);
    console.log('');
  }
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('cibertron-logs')) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  });
}
