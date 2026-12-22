/**
 * Tokens de user-agent que os robôs usam para ler o robots.txt. Separados por finalidade, porque
 * as empresas usam tokens DIFERENTES para busca e para treino de IA: bloquear `Google-Extended`
 * tira o conteúdo do treino do Gemini sem tirar o site da busca do Google (`Googlebot`).
 *
 * A lista não é exaustiva e muda com o tempo; revise de tempos em tempos. Só os robôs que
 * respeitam o robots.txt obedecem: os outros o escudo trata pelo comportamento.
 */

/** Buscadores: indexam para a busca. Ficam liberados por padrão (o site continua achável). */
export const SEARCH_AGENTS: readonly string[] = [
  'Googlebot', 'Bingbot', 'DuckDuckBot', 'Applebot', 'YandexBot', 'Baiduspider', 'Slurp',
];

/** Coletam conteúdo para TREINAR modelos de IA. Bloqueados quando `aiTraining` é false. */
export const AI_TRAINING_AGENTS: readonly string[] = [
  'GPTBot', 'ClaudeBot', 'anthropic-ai', 'Claude-Web', 'Google-Extended', 'Applebot-Extended', 'CCBot',
  'Bytespider', 'Amazonbot', 'Meta-ExternalAgent', 'FacebookBot', 'cohere-ai', 'cohere-training-data-crawler',
  'Diffbot', 'ImagesiftBot', 'Omgilibot', 'Omgili', 'Timpibot', 'PanguBot', 'AI2Bot', 'Ai2Bot-Dolma', 'Kangaroo Bot',
  'Webzio-Extended', 'img2dataset',
];

/**
 * Agem em nome de um usuário ou montam respostas de busca com IA (leem a página na hora).
 * Bloqueados quando `aiAgents` é 'block'.
 */
export const AI_AGENT_AGENTS: readonly string[] = [
  'ChatGPT-User', 'OAI-SearchBot', 'Claude-User', 'Claude-SearchBot', 'PerplexityBot', 'Perplexity-User',
  'YouBot', 'DuckAssistBot', 'MistralAI-User', 'Meta-ExternalFetcher', 'Google-CloudVertexBot',
];

/** Ferramentas genéricas de raspagem. Bloqueadas sempre que `scraping` é false. */
export const SCRAPER_AGENTS: readonly string[] = [
  'Scrapy', 'python-requests', 'Python-urllib', 'aiohttp', 'httpx', 'Go-http-client', 'curl', 'Wget',
  'HeadlessChrome', 'PhantomJS', 'Puppeteer', 'Playwright', 'node-fetch', 'axios', 'okhttp',
];
