/**
 * Classificação do cliente por cabeçalhos.
 *
 * Honestidade sobre o alcance: tudo aqui é declarado pelo cliente e pode ser falsificado.
 * Serve para (1) identificar quem se declara (agentes de IA bem-comportados, scanners
 * preguiçosos) e (2) apontar inconsistências de quem finge ser navegador. A detecção forte
 * de IA vem das armadilhas (deception.ts), não daqui.
 */

export type ClientKind =
  | 'ai-agent' // agente/crawler de IA que se declara
  | 'scanner' // ferramenta ofensiva conhecida
  | 'automation' // biblioteca HTTP, navegador headless
  | 'browser'
  | 'unknown';

export interface Fingerprint {
  kind: ClientKind;
  /** Nome do agente ou ferramenta reconhecido. */
  name?: string;
  /** Sinais de inconsistência, com os pontos sugeridos para a pontuação de risco. */
  signals: Array<{ reason: string; points: number }>;
}

export interface HeaderSource {
  header(name: string): string | undefined;
  /** A requisição chegou por HTTPS (navegadores só mandam sec-fetch-* e client hints em HTTPS). */
  secure?: boolean;
  /** Só parte dos cabeçalhos é conhecida (ex.: linha de log): desliga as checagens de ausência. */
  partialHeaders?: boolean;
}

// Agentes e crawlers de IA que se identificam no User-Agent.
const AI_AGENTS: ReadonlyArray<readonly [string, RegExp]> = [
  ['OpenAI', /\b(GPTBot|ChatGPT-User|OAI-SearchBot|ChatGPT Agent)\b/i],
  ['Anthropic', /\b(ClaudeBot|Claude-User|Claude-SearchBot|Claude-Web|anthropic-ai)\b/i],
  ['Perplexity', /\b(PerplexityBot|Perplexity-User)\b/i],
  ['Google AI', /\b(Google-Extended|GoogleAgent|Gemini-Deep-Research|Google-CloudVertexBot)\b/i],
  ['Meta AI', /\b(meta-externalagent|meta-externalfetcher)\b/i],
  ['Mistral', /\bMistralAI-User\b/i],
  ['Cohere', /\bcohere-(ai|training-data-crawler)\b/i],
  ['ByteDance', /\bBytespider\b/i],
  ['Common Crawl', /\bCCBot\b/i],
  ['Amazon', /\bAmazonbot\b/i],
  ['DuckDuckGo AI', /\bDuckAssistBot\b/i],
  ['You.com', /\bYouBot\b/i],
  ['AI2', /\bAI2Bot\b/i],
  ['Diffbot', /\bDiffbot\b/i],
  ['Browser agent', /\b(browser-use|BrowserUse|Stagehand|Browserbase|Skyvern|MultiOn|AgentQL|Firecrawl|Crawl4AI|Jina-Reader)\b/i],
];

// Ferramentas ofensivas que se identificam por padrão.
const SCANNERS =
  /\b(sqlmap|nikto|nuclei|ffuf|gobuster|dirbuster|dirb|feroxbuster|wfuzz|masscan|zgrab|nmap|nessus|openvas|acunetix|netsparker|invicti|wpscan|joomscan|arachni|w3af|skipfish|whatweb|commix|xsstrike|dalfox|katana|hakrawler|gospider|jaeles|zap|burp(suite)?|metasploit|hydra|medusa|interactsh)\b/i;

const AUTOMATION =
  /\b(python-requests|python-httpx|python-urllib|aiohttp|httpx|urllib|curl|wget|Go-http-client|okhttp|axios|node-fetch|undici|got\b|Java\/|Apache-HttpClient|libwww-perl|Scrapy|HeadlessChrome|PhantomJS|Playwright|Puppeteer|Selenium|Mechanize|RestSharp|Postman|insomnia|reqwest|hyper\/|Dart\/|libcurl|PowerShell)\b/i;

/**
 * Classifica a requisição. Também reconhece o cabeçalho `Signature-Agent` do padrão
 * Web Bot Auth, que agentes usam para se declarar (a assinatura em si não é verificada aqui).
 */
export function fingerprint(req: HeaderSource): Fingerprint {
  const ua = req.header('user-agent') ?? '';
  const signals: Fingerprint['signals'] = [];

  const signatureAgent = req.header('signature-agent');
  for (const [name, pattern] of AI_AGENTS) {
    if (pattern.test(ua)) return { kind: 'ai-agent', name, signals };
  }
  if (signatureAgent) {
    return { kind: 'ai-agent', name: `signature-agent:${signatureAgent.replace(/[^\x21-\x7e]/g, '').slice(0, 80)}`, signals };
  }

  const scanner = SCANNERS.exec(ua);
  if (scanner) {
    signals.push({ reason: 'scanner-user-agent', points: 10 });
    return { kind: 'scanner', name: scanner[1]!.toLowerCase(), signals };
  }

  if (!ua) {
    signals.push({ reason: 'missing-user-agent', points: 2 });
    return { kind: 'automation', signals };
  }

  const tool = AUTOMATION.exec(ua);
  if (tool) {
    signals.push({ reason: 'automation-user-agent', points: 1 });
    return { kind: 'automation', name: tool[1]!.toLowerCase(), signals };
  }

  // Diz ser navegador: confere se se comporta como um.
  const chromium = /\b(Chrome|Chromium|Edg|OPR)\/(\d+)/.exec(ua);
  const firefox = /\bFirefox\/(\d+)/.exec(ua);
  // em dois passos: `Version\/(\d+).*Safari\/` é quadrática num User-Agent montado (ReDoS)
  const version = /\bVersion\/(\d+)/.exec(ua);
  const safari = version && ua.includes('Safari/', version.index) ? version : null;
  if (!chromium && !firefox && !safari && !/\bMozilla\/5\.0\b/.test(ua)) return { kind: 'unknown', signals };
  if (req.partialHeaders) return { kind: 'browser', signals };

  if (!req.header('accept-language')) signals.push({ reason: 'browser-without-accept-language', points: 2 });
  if (!req.header('accept')) signals.push({ reason: 'browser-without-accept', points: 2 });

  if (req.secure) {
    const modernChromium = chromium && Number(chromium[2]) >= 90;
    const modern = modernChromium || (firefox && Number(firefox[1]) >= 90) || (safari && Number(safari[1]) >= 17);
    // navegadores modernos sempre mandam sec-fetch-* em HTTPS
    if (modern && !req.header('sec-fetch-mode')) signals.push({ reason: 'browser-without-sec-fetch', points: 3 });
    // Chromium manda client hints em HTTPS; Firefox e Safari não
    if (modernChromium && !/\bFirefox\b/.test(ua) && !req.header('sec-ch-ua')) {
      signals.push({ reason: 'chromium-without-client-hints', points: 2 });
    }
    const hints = req.header('sec-ch-ua') ?? '';
    if (/HeadlessChrome/i.test(hints)) signals.push({ reason: 'headless-client-hints', points: 3 });
  }

  return { kind: signals.length > 0 ? 'automation' : 'browser', signals };
}
