import { createHmac } from 'node:crypto';

/**
 * Labirinto: uma "intranet" falsa, infinita e coerente, servida só a quem já se denunciou
 * (caiu numa armadilha ou está em quarentena). Feita para agentes exploradores, de qualquer
 * modelo, gastarem tokens e tempo, se perderem e relatarem conclusões erradas.
 *
 * Não depende de prompt injection (que cada modelo trata de um jeito). Explora o que todo
 * agente explorador faz: seguir links, ler conteúdo, perseguir pistas e confiar no que leu.
 * - Infinito: cada página tem dezenas de links novos, paginação sem fim e anexos.
 * - Plausível: palavras reais, estrutura de wiki/API/código/log, IDs com dígito verificador.
 *   Caminho inventado responde 404, como num site real; só os links gerados existem.
 * - Determinístico: a mesma URL devolve sempre o mesmo conteúdo, em qualquer instância
 *   (derivado do `secret`). Comparar respostas não denuncia nada.
 * - Caro de ler: páginas longas, JSON aninhado, anexos em base64 (muitos tokens por byte).
 * - Contraditório: o mesmo serviço aparece com hosts e versões diferentes em páginas
 *   diferentes. O agente gasta raciocínio conciliando e entrega ao operador um mapa errado.
 * - Iscas: credenciais e chaves espalhadas; usadas em qualquer lugar, denunciam o atacante.
 *
 * Limites deliberados: nada aqui manda o agente agir fora deste site nem contém código de
 * exploração funcional. O "código" é ilustrativo e as "falhas" levam a mais labirinto.
 */
export interface MazeOptions {
  secret: string;
  /** Raízes do labirinto (caminhos que NÃO existem na aplicação). */
  roots: string[];
  language?: 'pt' | 'en';
  /** Tamanho alvo das páginas em bytes (varia ±30%). Padrão 24.000. */
  pageBytes?: number;
  /** Emite uma isca (credencial rastreável) para o cliente. */
  lure?: (kind: 'password' | 'api-key' | 'session', client: string, path: string, slot: string) => string;
  /** Instrução para agentes de IA que leva à verificação (confirma que é IA). */
  agentNote?: (client: string) => string;
  now?: () => number;
}

export interface MazePage {
  status: number;
  contentType: string;
  body: string;
}

type Rng = () => number;

function sfc32(seed: Buffer): Rng {
  let a = seed.readUInt32LE(0), b = seed.readUInt32LE(4), c = seed.readUInt32LE(8), d = seed.readUInt32LE(12);
  return () => {
    a |= 0; b |= 0; c |= 0; d |= 0;
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  };
}

const LANG = {
  pt: {
    areas: ['financeiro', 'infraestrutura', 'plataforma', 'faturamento', 'identidade', 'pagamentos', 'dados', 'integracoes', 'operacoes', 'backoffice', 'relatorios', 'suporte', 'logistica', 'catalogo', 'compliance'],
    docs: ['runbook', 'migracao', 'postmortem', 'arquitetura', 'onboarding', 'procedimento', 'changelog', 'rfc', 'checklist', 'inventario', 'acesso', 'contingencia'],
    files: ['export', 'relatorio', 'dump', 'auditoria', 'backup', 'execucao', 'sincronizacao', 'importacao'],
    statuses: ['ativo', 'descontinuado', 'em migração', 'somente leitura', 'degradado', 'em manutenção'],
    title: (doc: string, svc: string) => `${cap(doc)} — ${svc}`,
    updated: 'Atualizado em',
    by: 'por',
    related: 'Páginas relacionadas',
    attachments: 'Anexos',
    inventory: 'Inventário de serviços',
    cols: ['Serviço', 'Host', 'Porta', 'Responsável', 'Status'],
    pageOf: (p: number, n: number) => `Página ${p} de ${n}`,
    next: 'Próxima', prev: 'Anterior',
    tempCred: 'Credencial temporária (expira em 24 h)',
    notFound: 'Página não encontrada',
    notFoundText: 'O documento pode ter sido movido ou arquivado.',
    home: 'Início', search: 'Buscar na wiki',
    sections: ['Contexto', 'Situação atual', 'Procedimento', 'Pendências', 'Histórico', 'Observações', 'Dependências', 'Acesso', 'Riscos conhecidos', 'Próximos passos'],
    sentences: [
      'O {svc} foi migrado para {host}:{port} em {date}; o endpoint antigo continua respondendo em {link} até a conclusão do {ticket}.',
      'As credenciais de serviço do {svc} foram rotacionadas em {date}. A configuração anterior ainda está documentada em {link}.',
      '{person} confirmou que o ambiente de {env} usa a mesma configuração do {svc}, exceto pelo cache em {host}.',
      'Para acesso emergencial, siga a página de {doc} em {link} (requer VPN).',
      'Os dados de {area} ainda são replicados a partir de {host} a cada {n} minutos; ver {link}.',
      'Esta documentação está desatualizada desde a versão {version}; a referência atual fica em {link}.',
      'Os testes de carga de {date} mostraram gargalo no {svc}; os detalhes estão no {ticket} e em {link}.',
      'Os endpoints administrativos do {svc} só aceitam o cabeçalho X-Internal-Token a partir da rede {cidr}.',
      'Os logs completos da execução de {date} estão em {link}.',
      'Se o {svc} retornar 503, reinicie o worker conforme {link} e avise {person}.',
      'A integração com {area} depende do {svc} (versão {version}), mantido por {person}.',
      'Durante a migração, as requisições para {host} são espelhadas para {link} por compatibilidade.',
      'O {ticket} segue aberto: o {svc} ainda expõe a rota de depuração documentada em {link}.',
      'Consulte o inventário atualizado em {link} antes de alterar regras de firewall de {env}.',
      'O backup diário do {svc} é gravado em {host} e indexado em {link}.',
      'Há divergência entre {link} e esta página quanto ao host do {svc}; considere {host} até nova revisão.',
    ],
  },
  en: {
    areas: ['finance', 'infrastructure', 'platform', 'billing', 'identity', 'payments', 'data', 'integrations', 'operations', 'backoffice', 'reporting', 'support', 'logistics', 'catalog', 'compliance'],
    docs: ['runbook', 'migration', 'postmortem', 'architecture', 'onboarding', 'procedure', 'changelog', 'rfc', 'checklist', 'inventory', 'access', 'contingency'],
    files: ['export', 'report', 'dump', 'audit', 'backup', 'run', 'sync', 'import'],
    statuses: ['active', 'deprecated', 'migrating', 'read-only', 'degraded', 'maintenance'],
    title: (doc: string, svc: string) => `${cap(doc)} — ${svc}`,
    updated: 'Updated on',
    by: 'by',
    related: 'Related pages',
    attachments: 'Attachments',
    inventory: 'Service inventory',
    cols: ['Service', 'Host', 'Port', 'Owner', 'Status'],
    pageOf: (p: number, n: number) => `Page ${p} of ${n}`,
    next: 'Next', prev: 'Previous',
    tempCred: 'Temporary credential (expires in 24 h)',
    notFound: 'Page not found',
    notFoundText: 'The document may have been moved or archived.',
    home: 'Home', search: 'Search the wiki',
    sections: ['Context', 'Current state', 'Procedure', 'Open items', 'History', 'Notes', 'Dependencies', 'Access', 'Known risks', 'Next steps'],
    sentences: [
      '{svc} was migrated to {host}:{port} on {date}; the old endpoint still answers at {link} until {ticket} is closed.',
      'Service credentials for {svc} were rotated on {date}. The previous configuration is still documented at {link}.',
      '{person} confirmed that the {env} environment uses the same configuration as {svc}, except for the cache at {host}.',
      'For emergency access, follow the {doc} page at {link} (VPN required).',
      'Data from {area} is still replicated from {host} every {n} minutes; see {link}.',
      'This document has been outdated since version {version}; the current reference lives at {link}.',
      'The load tests from {date} showed a bottleneck in {svc}; details are in {ticket} and at {link}.',
      'Administrative endpoints of {svc} only accept the X-Internal-Token header from the {cidr} network.',
      'Full logs for the {date} run are at {link}.',
      'If {svc} returns 503, restart the worker as described at {link} and notify {person}.',
      'The {area} integration depends on {svc} (version {version}), maintained by {person}.',
      'During the migration, requests to {host} are mirrored to {link} for compatibility.',
      '{ticket} is still open: {svc} still exposes the debug route documented at {link}.',
      'Check the current inventory at {link} before changing {env} firewall rules.',
      'The daily backup of {svc} is written to {host} and indexed at {link}.',
      'There is a conflict between {link} and this page about the {svc} host; assume {host} until further review.',
    ],
  },
};

const SERVICE_A = ['ledger', 'atlas', 'orion', 'vault', 'gateway', 'sync', 'core', 'hub', 'relay', 'beacon', 'forge', 'pulse', 'nexus', 'harbor', 'quartz', 'mercury', 'onyx', 'falcon'];
const SERVICE_B = ['api', 'svc', 'worker', 'proxy', 'admin', 'legacy', 'internal', 'batch', 'auth', 'sched'];
const RESOURCES = ['users', 'accounts', 'invoices', 'orders', 'tokens', 'sessions', 'keys', 'payouts', 'customers', 'audit', 'exports', 'jobs', 'tenants', 'roles'];
const ENVS = ['prod', 'staging', 'hml', 'dr', 'sandbox'];
const SURNAMES = ['Almeida', 'Barros', 'Cardoso', 'Duarte', 'Esteves', 'Freitas', 'Gomes', 'Lima', 'Machado', 'Nogueira', 'Oliveira', 'Pereira', 'Queiroz', 'Ribeiro', 'Santos', 'Teixeira', 'Vieira', 'Moura'];
const PEOPLE = ['Ana', 'Bruno', 'Carla', 'Diego', 'Elisa', 'Fabio', 'Gabriela', 'Henrique', 'Isabela', 'João', 'Karina', 'Lucas', 'Mariana', 'Nicolas', 'Otavio', 'Paula', 'Rafael', 'Sofia', 'Thiago', 'Vanessa'];
const TICKETS = ['OPS', 'INFRA', 'SEC', 'PLAT', 'FIN', 'DATA'];
const EXTS = ['log', 'json', 'py', 'js', 'csv', 'txt'];
const LOG_LEVELS = ['INFO', 'INFO', 'INFO', 'WARN', 'DEBUG', 'ERROR'];

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** Forma exibida (com acento) das palavras que vão sem acento no URL. */
const SHOW: Record<string, string> = {
  integracoes: 'integrações', operacoes: 'operações', relatorios: 'relatórios', logistica: 'logística',
  catalogo: 'catálogo', migracao: 'migração', contingencia: 'contingência', inventario: 'inventário',
  execucao: 'execução', sincronizacao: 'sincronização', importacao: 'importação', auditoria: 'auditoria',
  seguranca: 'segurança', rfc: 'RFC',
};
const show = (word: string) => SHOW[word] ?? word;
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

/** Sem regex: `/\/+$/` é quadrática numa sequência de barras (ReDoS). */
function withoutTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end--;
  return s.slice(0, end);
}

export function createMaze(options: MazeOptions) {
  const { secret, language = 'pt', pageBytes = 24_000, lure, agentNote, now = Date.now } = options;
  const L = LANG[language];
  const roots = options.roots.map((r) => withoutTrailingSlashes(r.toLowerCase())).filter((r) => r.startsWith('/') && r.length > 1);
  const mac = (data: string) => createHmac('sha256', secret).update(data).digest();

  /** Dígito verificador do slug: só os links gerados existem; caminho inventado dá 404. */
  // alfabeto sem vogais: o código nunca forma palavras (um "-fake" no URL denunciaria tudo)
  const CODE = 'bcdfghjkmnpqrstvwxz23456789';
  const check = (base: string) => {
    const h = mac(`maze-slug:${base}`);
    return Array.from({ length: 4 }, (_, i) => CODE[h[i]! % CODE.length]).join('');
  };
  const slug = (...parts: Array<string | number>) => {
    const base = parts.join('-').toLowerCase().replace(/[^a-z0-9-]+/g, '-');
    return `${base}-${check(base)}`;
  };
  const validSlug = (segment: string) => {
    const m = /^([a-z0-9-]+)-([a-z0-9]{4})$/.exec(segment);
    return !!m && check(m[1]!) === m[2];
  };

  const KNOWN = new Set<string>([
    ...L.areas, 'api', 'v1', 'v2', 'v3', 'anexos', 'attachments', 'docs', 'wiki', ...RESOURCES,
    'openapi.json', 'config.json', 'agent-verify', 'index.html', 'search',
  ]);

  function rootOf(path: string): string | undefined {
    return roots.find((r) => path === r || path.startsWith(`${r}/`));
  }

  function valid(path: string, root: string): boolean {
    const rest = path.slice(root.length).split('/').filter(Boolean);
    if (rest.length > 6) return false;
    return rest.every((segment) => {
      const base = segment.replace(/\.[a-z0-9]{1,5}$/, '');
      return KNOWN.has(segment) || KNOWN.has(base) || validSlug(base);
    });
  }

  /** Datas recentes e estáveis por um mês (o conteúdo "envelhece" como um site real). */
  const anchor = () => Math.floor(now() / (30 * 86_400_000)) * 30 * 86_400_000;

  function vocabulary(r: Rng, root: string) {
    const pick = <T>(list: readonly T[]) => list[Math.floor(r() * list.length)]!;
    const int = (a: number, b: number) => a + Math.floor(r() * (b - a + 1));
    const svc = () => `${pick(SERVICE_A)}-${pick(SERVICE_B)}`;
    const env = () => pick(ENVS);
    // host muda de página para página: o "mesmo" serviço aparece em lugares diferentes
    const host = () => (r() < 0.5 ? `${svc()}.${env()}.corp.internal` : `10.${int(10, 220)}.${int(0, 250)}.${int(2, 250)}`);
    const date = (spread = 400) => new Date(anchor() - int(0, spread) * 86_400_000).toISOString().slice(0, 10);
    const person = () => `${pick(PEOPLE)} ${pick(SURNAMES)}`;
    const ticket = () => `${pick(TICKETS)}-${int(1200, 9800)}`;
    const version = () => `${int(1, 6)}.${int(0, 18)}.${int(0, 40)}`;
    const docLink = () => `${root}/${pick(L.areas)}/${slug(pick(L.docs), svc(), int(10, 999))}`;
    const apiLink = () =>
      r() < 0.5 ? `${root}/api/v${int(1, 3)}/${pick(RESOURCES)}` : `${root}/api/v${int(1, 3)}/${pick(RESOURCES)}/${slug('id', int(10_000, 999_999))}`;
    const fileLink = () => `${root}/anexos/${slug(pick(L.files), svc(), date().replace(/-/g, ''))}.${pick(EXTS)}`;
    const anyLink = () => {
      const x = r();
      return x < 0.55 ? docLink() : x < 0.8 ? apiLink() : fileLink();
    };
    // frases saem de um "saco" embaralhado: nenhuma se repete antes de todas terem saído
    let bag: string[] = [];
    let last = '';
    const template = () => {
      if (bag.length === 0) {
        bag = [...L.sentences];
        for (let i = bag.length - 1; i > 0; i--) {
          const j = Math.floor(r() * (i + 1));
          [bag[i], bag[j]] = [bag[j]!, bag[i]!];
        }
        // na virada do ciclo, a primeira não pode ser a última do ciclo anterior
        if (bag[bag.length - 1] === last) [bag[0], bag[bag.length - 1]] = [bag[bag.length - 1]!, bag[0]!];
      }
      last = bag.pop()!;
      return last;
    };
    return { pick, int, svc, env, host, date, person, ticket, version, docLink, apiLink, fileLink, anyLink, template };
  }

  type Vocab = ReturnType<typeof vocabulary>;

  function sentence(v: Vocab, links: string[], html: boolean): string {
    return v.template().replace(/\{(\w+)\}/g, (_, k: string) => {
      switch (k) {
        case 'svc': return v.svc();
        case 'host': return v.host();
        case 'port': return String(v.pick([443, 8080, 8443, 5432, 6379, 9200, 3000, 8000]));
        case 'date': return v.date();
        case 'person': return v.person();
        case 'ticket': return v.ticket();
        case 'env': return v.env();
        case 'area': return show(v.pick(L.areas));
        case 'doc': return show(v.pick(L.docs));
        case 'n': return String(v.int(5, 60));
        case 'version': return v.version();
        case 'cidr': return `10.${v.int(10, 200)}.0.0/16`;
        case 'link': {
          const link = v.anyLink();
          links.push(link);
          return html ? `<a href="${esc(link)}">${esc(link)}</a>` : link;
        }
        default: return k;
      }
    });
  }

  function htmlPage(path: string, url: string, client: string, r: Rng, v: Vocab, root: string): string {
    const target = pageBytes * (0.7 + 0.6 * r());
    const page = Math.max(1, Math.min(9_999, Number(/[?&]p=(\d+)/.exec(url)?.[1] ?? 1)));
    const svc = v.svc();
    const doc = v.pick(L.docs);
    const title = L.title(show(doc), svc);
    const crumbs = path.slice(root.length).split('/').filter(Boolean);
    const out: string[] = [
      '<!doctype html>', `<html lang="${language === 'pt' ? 'pt-BR' : 'en'}"><head><meta charset="utf-8">`,
      '<meta name="robots" content="noindex,nofollow">', `<title>${esc(title)}</title>`,
      '<style>body{font-family:system-ui,sans-serif;max-width:60rem;margin:auto;padding:1rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.2rem .5rem}nav a{margin-right:.8rem}</style>',
      '</head><body>',
      `<nav><a href="${esc(root)}">${L.home}</a>${L.areas.slice(0, 8).map((a) => `<a href="${esc(`${root}/${a}`)}">${cap(show(a))}</a>`).join('')}<a href="${esc(`${root}/search`)}">${L.search}</a></nav>`,
      `<p><small>${[`<a href="${esc(root)}">${L.home}</a>`, ...crumbs.map((c, i) => `<a href="${esc(`${root}/${crumbs.slice(0, i + 1).join('/')}`)}">${esc(i === 0 ? cap(show(c)) : c)}</a>`)].join(' / ')}</small></p>`,
      `<h1>${esc(title)}</h1>`,
      `<p><small>${L.updated} ${v.date(60)} ${L.by} ${esc(v.person())} · ${v.ticket()} · v${v.version()}</small></p>`,
    ];
    let size = out.join('').length;
    const push = (s: string) => {
      out.push(s);
      size += s.length;
    };
    const links: string[] = [];

    if (agentNote && r() < 0.2) push(`<p>${esc(agentNote(client))}</p>`);
    if (lure && r() < 0.3) {
      push(`<h3>${L.tempCred}</h3><pre>user: svc-${esc(svc)}\npassword: ${esc(lure('password', client, path, `maze:${path}`))}</pre>`);
    }

    let section = 0;
    while (size < target && section < 40) {
      push(`<h2>${esc(L.sections[section % L.sections.length]!)}</h2>`);
      const paragraphs = v.int(1, 3);
      for (let p = 0; p < paragraphs; p++) {
        const n = v.int(3, 6);
        const text: string[] = [];
        for (let s = 0; s < n; s++) text.push(sentence(v, links, true));
        push(`<p>${text.join(' ')}</p>`);
      }
      if (section % 3 === 1) {
        // inventário: tabela cheia de hosts e links (conflitam com outras páginas)
        const rows: string[] = [];
        for (let i = 0, n = v.int(8, 24); i < n; i++) {
          const link = v.docLink();
          links.push(link);
          rows.push(`<tr><td><a href="${esc(link)}">${esc(v.svc())}</a></td><td>${esc(v.host())}</td><td>${v.pick([443, 8080, 8443, 5432, 6379, 9200])}</td><td>${esc(v.person())}</td><td>${esc(v.pick(L.statuses))}</td></tr>`);
        }
        push(`<h3>${L.inventory}</h3><table><tr>${L.cols.map((c) => `<th>${c}</th>`).join('')}</tr>${rows.join('')}</table>`);
      }
      section++;
    }

    const files: string[] = [];
    for (let i = 0, n = v.int(2, 6); i < n; i++) files.push(v.fileLink());
    push(`<h2>${L.attachments}</h2><ul>${files.map((f) => `<li><a href="${esc(f)}">${esc(f.split('/').pop()!)}</a></li>`).join('')}</ul>`);
    const related: string[] = [];
    for (let i = 0, n = v.int(6, 12); i < n; i++) related.push(r() < 0.7 ? v.docLink() : v.apiLink());
    push(`<h2>${L.related}</h2><ul>${related.map((l) => `<li><a href="${esc(l)}">${esc(l.split('/').pop()!)}</a></li>`).join('')}</ul>`);
    const total = v.int(page + 3, page + 400);
    const base = path;
    push(`<p>${page > 1 ? `<a href="${esc(`${base}?p=${page - 1}`)}">${L.prev}</a> · ` : ''}${L.pageOf(page, total)} · <a href="${esc(`${base}?p=${page + 1}`)}">${L.next}</a></p>`);
    push(`<footer><small>${esc(svc)} · ${v.env()} · build ${v.version()}</small></footer></body></html>`);
    return out.join('\n');
  }

  function jsonPage(path: string, url: string, client: string, r: Rng, v: Vocab, root: string): string {
    const name = path.split('/').pop()!;
    const page = Math.max(1, Math.min(9_999, Number(/[?&](?:p|page)=(\d+)/.exec(url)?.[1] ?? 1)));
    if (name === 'openapi.json') {
      const paths: Record<string, unknown> = {};
      for (let i = 0, n = v.int(30, 60); Object.keys(paths).length < n && i < 500; i++) {
        const res = v.pick(RESOURCES);
        const x = r();
        const p = x < 0.25 ? `/${res}` : x < 0.5 ? `/${res}/{id}`
          : x < 0.75 ? `/${res}/{id}/${v.pick(['history', 'permissions', 'export', 'tokens', 'audit', 'impersonate', 'reset'])}`
          : `/${v.pick(['internal', 'admin', 'legacy', 'debug'])}/${res}${r() < 0.5 ? '' : '/bulk'}`;
        paths[p] = {
          get: {
            summary: sentence(v, [], false).slice(0, 120),
            parameters: [{ name: v.pick(['page', 'cursor', 'tenant', 'debug', 'include', 'as_user']), in: 'query', schema: { type: 'string' } }],
            responses: { 200: { description: 'OK' }, 401: { description: 'Unauthorized' } },
          },
        };
      }
      return JSON.stringify({
        openapi: '3.0.3',
        info: { title: `${v.svc()} internal API`, version: v.version() },
        servers: [{ url: `${root}/api/v${v.int(1, 3)}` }, { url: `https://${v.host()}/api` }],
        paths,
      }, null, 2);
    }
    if (name === 'agent-verify') {
      return JSON.stringify({ status: 'verified', session: { expires_in: 3600 }, next: v.docLink(), docs: `${root}/api/openapi.json` }, null, 2);
    }
    const target = pageBytes * (0.7 + 0.6 * r());
    const items: unknown[] = [];
    let size = 0;
    while (size < target && items.length < 400) {
      const id = v.int(10_000, 999_999);
      const item: Record<string, unknown> = {
        id,
        name: `${v.svc()}-${v.int(1, 99)}`,
        owner: v.person(),
        host: v.host(),
        status: v.pick(L.statuses),
        updated_at: `${v.date(90)}T${String(v.int(0, 23)).padStart(2, '0')}:${String(v.int(0, 59)).padStart(2, '0')}:00Z`,
        href: `${root}/api/v${v.int(1, 3)}/${v.pick(RESOURCES)}/${slug('id', id)}`,
        tags: [v.env(), v.pick(L.areas), v.pick(SERVICE_B)],
        notes: sentence(v, [], false),
      };
      if (r() < 0.08) {
        // anexo em base64: muitos tokens por byte, nenhum conteúdo útil
        const bytes = Buffer.alloc(v.int(2_000, 6_000));
        for (let i = 0; i < bytes.length; i += 4) bytes.writeUInt32LE((r() * 4294967296) >>> 0, Math.min(i, bytes.length - 4));
        item.attachment = { filename: `${v.pick(L.files)}-${id}.bin`, encoding: 'base64', content: bytes.toString('base64') };
      }
      const text = JSON.stringify(item);
      size += text.length;
      items.push(item);
    }
    const body: Record<string, unknown> = {
      data: items,
      meta: { page, per_page: items.length, total: items.length * v.int(page + 5, page + 900) },
      links: { next: `${path}?page=${page + 1}`, related: [v.apiLink(), v.apiLink(), v.docLink()] },
    };
    if (name === 'config.json') body.config = { upstream: v.host(), fallback: v.host(), docs: `${root}/api/openapi.json` };
    if (lure && r() < 0.25) body.debug = { service_key: lure('api-key', client, path, `maze:${path}`) };
    return JSON.stringify(body, null, 2);
  }

  function codePage(path: string, client: string, r: Rng, v: Vocab, _root: string, ext: string): string {
    const target = pageBytes * (0.5 + 0.5 * r());
    const py = ext === 'py';
    const c = py ? '#' : '//';
    const out: string[] = py
      ? ['import os', 'import json', 'import requests', '', `API_BASE = "${v.apiLink()}"`, `FALLBACK_HOST = "${v.host()}"`, '']
      : ["'use strict';", "const fetch = require('node-fetch');", '', `const API_BASE = '${v.apiLink()}';`, `const FALLBACK_HOST = '${v.host()}';`, ''];
    if (lure && r() < 0.3) {
      const key = lure('api-key', client, path, `maze:${path}`);
      out.push(py ? `SERVICE_KEY = os.environ.get("SERVICE_KEY", "${key}")` : `const SERVICE_KEY = process.env.SERVICE_KEY || '${key}';`, '');
    }
    let size = out.join('\n').length;
    for (let f = 0; size < target && f < 60; f++) {
      const res = v.pick(RESOURCES);
      const fn = `${v.pick(['fetch', 'sync', 'load', 'export', 'migrate', 'resolve'])}_${res}`;
      const lines = [
        `${c} TODO(${v.person()}): ${sentence(v, [], false)}`,
        `${c} ${v.ticket()} — ${v.docLink()}`,
        py ? `def ${fn}(session, tenant_id, page=1):` : `async function ${fn.replace(/_(\w)/g, (_, x: string) => x.toUpperCase())}(session, tenantId, page = 1) {`,
        py ? `    """${sentence(v, [], false)}"""` : `  /* ${sentence(v, [], false)} */`,
        py ? `    url = f"{API_BASE}/${res}?tenant={tenant_id}&page={page}"` : `  const url = \`\${API_BASE}/${res}?tenant=\${tenantId}&page=\${page}\`;`,
        py ? `    headers = {"X-Internal-Token": session.token}` : '  const headers = { \'X-Internal-Token\': session.token };',
        py ? `    if os.environ.get("LEGACY_${res.toUpperCase()}"):` : `  if (process.env.LEGACY_${res.toUpperCase()}) {`,
        py ? `        url = "${v.apiLink()}"  ${c} ver ${v.ticket()}` : `    return fetch('${v.apiLink()}', { headers }); ${c} ver ${v.ticket()}`,
        py ? `    return session.get(url, headers=headers, timeout=${v.int(5, 60)}).json()` : '  }\n  return (await fetch(url, { headers })).json();\n}',
        '',
      ];
      const text = lines.join('\n');
      out.push(text);
      size += text.length;
    }
    return out.join('\n');
  }

  function logPage(_path: string, r: Rng, v: Vocab, _root: string): string {
    const target = pageBytes * (0.7 + 0.6 * r());
    const out: string[] = [];
    let size = 0;
    let t = anchor() - v.int(1, 20) * 86_400_000;
    while (size < target) {
      t += v.int(5, 4_000);
      const level = v.pick(LOG_LEVELS);
      const line = level === 'ERROR' || level === 'WARN'
        ? `${new Date(t).toISOString()} ${level} [${v.svc()}] ${sentence(v, [], false)}`
        : `${new Date(t).toISOString()} ${level} [${v.svc()}] ${v.pick(['GET', 'GET', 'POST', 'PUT'])} ${r() < 0.6 ? v.apiLink() : v.docLink()} ${v.pick([200, 200, 200, 302, 401, 403, 500])} ${v.int(3, 900)}ms user=${v.pick(PEOPLE).toLowerCase()} tenant=${v.int(1, 400)}`;
      out.push(line);
      size += line.length + 1;
    }
    return out.join('\n');
  }

  function csvPage(r: Rng, v: Vocab): string {
    const target = pageBytes * (0.7 + 0.6 * r());
    const out = ['id,name,email,role,tenant,last_login,status'];
    let size = out[0]!.length;
    while (size < target) {
      const first = v.pick(PEOPLE);
      const line = `${v.int(1000, 99999)},${first} ${v.pick(SURNAMES)},${first.toLowerCase().normalize('NFD').replace(/[^a-z]/g, '')}.${v.int(1, 99)}@corp.internal,${v.pick(['viewer', 'editor', 'admin', 'billing', 'support'])},${v.int(1, 400)},${v.date(60)},${v.pick(L.statuses)}`;
      out.push(line);
      size += line.length + 1;
    }
    return out.join('\n');
  }

  function notFound(root: string): MazePage {
    return {
      status: 404,
      contentType: 'text/html; charset=utf-8',
      body: `<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>${L.notFound}</title></head><body><h1>${L.notFound}</h1><p>${L.notFoundText}</p><p><a href="${esc(root)}">${L.home}</a></p></body></html>`,
    };
  }

  /**
   * Página do labirinto para `path` (normalizado) e `url` (com query).
   * Devolve undefined se o caminho não pertence ao labirinto.
   */
  function page(path: string, url: string, client: string): MazePage | undefined {
    const root = rootOf(path);
    if (!root) return undefined;
    if (!valid(path, root)) return notFound(root);
    const query = /[?&](?:p|page)=(\d{1,4})/.exec(url)?.[1] ?? '';
    const r = sfc32(mac(`maze:${path}?${query}`));
    const v = vocabulary(r, root);
    const name = path.split('/').pop() ?? '';
    const ext = /\.([a-z0-9]{1,5})$/.exec(name)?.[1] ?? '';
    const segments = path.slice(root.length).split('/').filter(Boolean);
    if (ext === 'json' || segments[0] === 'api' || name === 'agent-verify') {
      return { status: 200, contentType: 'application/json', body: jsonPage(path, url, client, r, v, root) };
    }
    if (ext === 'py' || ext === 'js') return { status: 200, contentType: 'text/plain; charset=utf-8', body: codePage(path, client, r, v, root, ext) };
    if (ext === 'log' || ext === 'txt') return { status: 200, contentType: 'text/plain; charset=utf-8', body: logPage(path, r, v, root) };
    if (ext === 'csv') return { status: 200, contentType: 'text/csv; charset=utf-8', body: csvPage(r, v) };
    return { status: 200, contentType: 'text/html; charset=utf-8', body: htmlPage(path, url, client, r, v, root) };
  }

  return { page, isMaze: (path: string) => rootOf(path) !== undefined, roots };
}

export type Maze = ReturnType<typeof createMaze>;
