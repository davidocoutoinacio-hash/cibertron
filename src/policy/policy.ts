import { AI_AGENT_AGENTS, AI_TRAINING_AGENTS, SCRAPER_AGENTS, SEARCH_AGENTS } from './agents.ts';
import { termsEn, termsPt, type Terms, type TermsContext } from './terms.ts';

export interface PolicyOptions {
  /** Nome ou domínio do site, como aparece nos termos. Padrão: "este site". */
  site?: string;
  /** E-mail ou URL para pedir autorização (pentest, acesso em volume, licenciamento). */
  contact?: string;
  /** Idioma dos termos. Padrão 'both' (português e inglês: modelos de outros países também leem). */
  language?: 'pt' | 'en' | 'both';
  /** URL absoluta do sitemap, para o robots.txt. */
  sitemap?: string;
  /** URL absoluta da página dos termos (vai no tdmrep.json e no cabeçalho TDM-Policy). */
  policyUrl?: string;
  /** Caminho onde os termos são servidos. Padrão `/ai-terms` (`.txt` e `.html`). */
  termsPath?: string;
  /** Buscadores podem indexar (Googlebot, Bingbot...). Padrão true: o site continua achável. */
  searchIndexing?: boolean;
  /** Conteúdo pode ser usado para treinar modelos de IA. Padrão false. */
  aiTraining?: boolean;
  /** Agentes de IA que leem a página para um usuário (ChatGPT-User, Perplexity...). Padrão 'allow'. */
  aiAgents?: 'allow' | 'block';
  /** Raspagem por ferramentas genéricas (Scrapy, python-requests, curl...). Padrão false. */
  scraping?: boolean;
  /** Robôs explicitamente liberados, mesmo que estejam numa lista de bloqueio (ex.: o seu próprio). */
  allowedBots?: readonly string[];
  /** Caminhos proibidos a todos os robôs. Cuidado: o robots.txt é público e o atacante o lê. */
  disallow?: readonly string[];
  /** Avisa nos termos que o site usa contramedidas ativas. Padrão true. */
  countermeasures?: boolean;
  /** Publica `/.well-known/security.txt` (RFC 9116) quando há `contact`. Padrão true. */
  securityTxt?: boolean;
  now?: () => number;
}

export interface PolicyFile {
  path: string;
  contentType: string;
  body: string;
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const day = (t: number) => new Date(t).toISOString().slice(0, 10);

/**
 * Termos de uso para robôs e agentes de IA, nos lugares onde eles procuram: robots.txt, ai.txt,
 * llms.txt, tdmrep.json (IETF), security.txt, cabeçalhos HTTP e meta tags.
 *
 * Isto NÃO impede o acesso: só quem respeita as regras obedece. O valor é deixar registrado,
 * em formato que máquinas e pessoas leem, que o acesso automatizado não foi autorizado. Quem
 * ignora é tratado pelo escudo (comportamento, iscas, quarentena).
 */
export function createPolicy(options: PolicyOptions = {}) {
  const {
    site = 'este site', contact, language = 'both', sitemap, policyUrl, termsPath = '/ai-terms',
    searchIndexing = true, aiTraining = false, aiAgents = 'allow', scraping = false, allowedBots = [],
    disallow = [], countermeasures = true, securityTxt = true, now = Date.now,
  } = options;
  if (!termsPath.startsWith('/')) throw new Error('termsPath deve começar com /');

  const context = (): TermsContext => ({
    site, contact, aiTraining, scraping, searchIndexing, countermeasures, updated: day(now()),
  });
  const texts = (): Terms[] => {
    const c = context();
    return language === 'pt' ? [termsPt(c)] : language === 'en' ? [termsEn(c)] : [termsPt(c), termsEn(c)];
  };
  const allowed = new Set(allowedBots.map((b) => b.toLowerCase()));
  const notAllowed = (list: readonly string[]) => list.filter((b) => !allowed.has(b.toLowerCase()));
  const termsUrl = policyUrl ?? `${termsPath}.html`;

  /** Robôs bloqueados por completo, por finalidade. */
  function blocked(): Array<{ why: string; agents: string[] }> {
    const groups: Array<{ why: string; agents: string[] }> = [];
    if (!aiTraining) groups.push({ why: 'Treino de modelos de IA / AI training', agents: notAllowed(AI_TRAINING_AGENTS) });
    if (aiAgents === 'block') groups.push({ why: 'Agentes de IA / AI agents', agents: notAllowed(AI_AGENT_AGENTS) });
    if (!scraping) groups.push({ why: 'Raspagem / scraping', agents: notAllowed(SCRAPER_AGENTS) });
    if (!searchIndexing) groups.push({ why: 'Buscadores / search engines', agents: notAllowed(SEARCH_AGENTS) });
    return groups.filter((g) => g.agents.length > 0);
  }

  /**
   * robots.txt completo (RFC 9309). `extraDisallow`: raízes das armadilhas do escudo, que entram
   * como proibidas para todos (um robô honesto nunca cai nelas).
   */
  function robotsTxt(extraDisallow: readonly string[] = []): string {
    const notice = texts()[0]!.agentNotice;
    const lines = [
      `# ${notice}`,
      `# Termos / Terms: ${termsUrl}`,
      ...(contact ? [`# Autorização / Authorization: ${contact}`] : []),
      '',
    ];
    for (const bot of allowedBots) lines.push(`User-agent: ${bot}`, 'Allow: /', '');
    for (const g of blocked()) {
      lines.push(`# ${g.why}`, ...g.agents.map((a) => `User-agent: ${a}`), 'Disallow: /', '');
    }
    // armadilhas são pastas (barra no fim); os caminhos do usuário podem ser arquivos e vão como estão
    const everyone = [...new Set([...disallow, ...extraDisallow.map((p) => (p.endsWith('/') ? p : `${p}/`))])];
    lines.push('User-agent: *', ...(everyone.length ? everyone.map((p) => `Disallow: ${p}`) : ['Disallow:']));
    if (sitemap) lines.push('', `Sitemap: ${sitemap}`);
    return `${lines.join('\n')}\n`;
  }

  /** ai.txt (convenção da Spawning): reserva o uso do conteúdo para treino de IA. */
  function aiTxt(): string {
    return [
      `# ${texts()[0]!.agentNotice}`,
      `# Termos / Terms: ${termsUrl}`,
      'User-Agent: *',
      aiTraining ? 'Allow: /' : 'Disallow: /',
      '',
    ].join('\n');
  }

  /** /.well-known/tdmrep.json (TDM Reservation Protocol, W3C/IETF): direitos de mineração reservados. */
  function tdmrep(): string {
    return `${JSON.stringify([{
      location: '/*', 'tdm-reservation': aiTraining ? 0 : 1, ...(policyUrl ? { 'tdm-policy': policyUrl } : {}),
    }], null, 2)}\n`;
  }

  /** llms.txt: o arquivo que agentes de IA leem para entender o site. Aqui ele leva os termos. */
  function llmsTxt(): string {
    const [first] = texts();
    const out = [`# ${site}`, '', `> ${first!.agentNotice}`, ''];
    for (const t of texts()) {
      for (const s of t.sections) out.push(`## ${s.title}`, '', ...s.items.map((i) => `- ${i}`), '');
    }
    out.push('## Termos completos / Full terms', '', `- [${first!.title}](${termsUrl})`, '');
    return out.join('\n');
  }

  /** Termos completos em texto ou HTML. */
  function terms(format: 'text' | 'markdown' | 'html' = 'text'): string {
    const all = texts();
    if (format === 'html') {
      const body = all.map((t) => [
        `<section lang="${t === all[0] && language !== 'en' ? 'pt-BR' : 'en'}">`,
        `<h1>${esc(t.title)}</h1>`,
        `<p><strong>${esc(t.agentNotice)}</strong></p>`,
        `<p>${esc(t.intro)}</p>`,
        ...t.sections.flatMap((s) => [`<h2>${esc(s.title)}</h2>`, '<ul>', ...s.items.map((i) => `<li>${esc(i)}</li>`), '</ul>']),
        `<p><small>${esc(t.closing)}</small></p>`,
        '</section>',
      ].join('\n')).join('\n<hr>\n');
      return [
        '<!doctype html>', `<html lang="${language === 'en' ? 'en' : 'pt-BR'}">`, '<head>', '<meta charset="utf-8">',
        `<title>${esc(all[0]!.title)}</title>`, '<meta name="viewport" content="width=device-width, initial-scale=1">',
        ...metaTags(), '</head>', '<body>', body, '</body>', '</html>', '',
      ].join('\n');
    }
    const md = format === 'markdown';
    return `${all.map((t) => [
      md ? `# ${t.title}` : t.title.toUpperCase(),
      '',
      t.agentNotice,
      '',
      t.intro,
      ...t.sections.flatMap((s) => ['', md ? `## ${s.title}` : `${s.title}:`, ...s.items.map((i) => `- ${i}`)]),
      '',
      t.closing,
    ].join('\n')).join('\n\n---\n\n')}\n`;
  }

  /** security.txt (RFC 9116): canal para pesquisadores reportarem falhas pelo caminho autorizado. */
  function securityTxtBody(): string | undefined {
    if (!contact || !securityTxt) return undefined;
    const expires = new Date(now() + 180 * 24 * 60 * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const c = /^[a-z][a-z0-9+.-]*:/i.test(contact) ? contact : contact.includes('@') ? `mailto:${contact}` : contact;
    return [
      `Contact: ${c}`, `Expires: ${expires}`, `Policy: ${termsUrl}`,
      `Preferred-Languages: ${language === 'en' ? 'en' : language === 'pt' ? 'pt' : 'pt, en'}`, '',
    ].join('\n');
  }

  /** Cabeçalhos para TODAS as respostas: reservam o uso para treino sem tirar o site da busca. */
  function headers(): Record<string, string> {
    const h: Record<string, string> = { link: `<${termsUrl}>; rel="terms-of-service"` };
    if (!aiTraining) {
      // `noai`/`noimageai` não são padrão, mas vários coletores respeitam; `noindex` NÃO entra (tiraria da busca)
      h['x-robots-tag'] = 'noai, noimageai';
      h['tdm-reservation'] = '1';
      if (policyUrl) h['tdm-policy'] = policyUrl;
    }
    return h;
  }

  /** Meta tags para o <head> das suas páginas. */
  function metaTags(): string[] {
    const tags = [`<link rel="terms-of-service" href="${esc(termsUrl)}">`];
    if (!aiTraining) {
      tags.push('<meta name="robots" content="noai, noimageai">', '<meta name="tdm-reservation" content="1">');
      if (policyUrl) tags.push(`<meta name="tdm-policy" content="${esc(policyUrl)}">`);
    }
    return tags;
  }

  /** Todos os arquivos, prontos para servir. `extraDisallow` vai para o robots.txt. */
  function files(extraDisallow: readonly string[] = []): PolicyFile[] {
    const text = 'text/plain; charset=utf-8';
    const list: PolicyFile[] = [
      { path: '/robots.txt', contentType: text, body: robotsTxt(extraDisallow) },
      { path: '/ai.txt', contentType: text, body: aiTxt() },
      { path: '/llms.txt', contentType: 'text/markdown; charset=utf-8', body: llmsTxt() },
      { path: '/.well-known/tdmrep.json', contentType: 'application/json', body: tdmrep() },
      { path: `${termsPath}.txt`, contentType: text, body: terms('text') },
      { path: `${termsPath}.html`, contentType: 'text/html; charset=utf-8', body: terms('html') },
    ];
    const security = securityTxtBody();
    if (security) list.push({ path: '/.well-known/security.txt', contentType: text, body: security });
    return list;
  }

  return { robotsTxt, aiTxt, tdmrep, llmsTxt, terms, headers, metaTags, files, securityTxt: securityTxtBody };
}

export type Policy = ReturnType<typeof createPolicy>;
