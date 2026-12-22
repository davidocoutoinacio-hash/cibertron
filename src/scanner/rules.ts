import { base58Check, decodeBase64, decodeJson, entropy, isPlaceholder, isReference } from './validators.ts';

/**
 * alta: credencial secreta (corte o acesso e troque). media: identificador sensível, chave de teste,
 * hash de senha ou dado cifrado. publica: chave feita para ser pública (só aparece com `--public`).
 */
export type Severity = 'alta' | 'media' | 'publica';

export interface Rule {
  /** Números da lista de formatos (vários quando o mesmo formato serve a mais de um serviço). */
  ids: number[];
  name: string;
  category: string;
  pattern: RegExp;
  severity: Severity;
  /** Grupo de captura com o segredo (padrão: o trecho todo). */
  group?: number;
  /** Precisa aparecer na mesma linha ou na anterior (formatos sem prefixo próprio). */
  context?: RegExp;
  /** Entropia mínima do segredo (bits por caractere). */
  minEntropy?: number;
  /** Confere o valor: false descarta; um objeto corrige nome ou gravidade. */
  validate?: (value: string, match: RegExpExecArray) => boolean | { name?: string; severity?: Severity; ids?: number[] };
  /** Arquivos onde a regra não vale. */
  skipFiles?: RegExp;
  /** Não descarta valores com cara de exemplo (o próprio formato tem repetição, ex.: AAAA...). */
  allowRepeats?: boolean;
  /** Regras genéricas rodam depois: um trecho já explicado por regra específica não se repete. */
  generic?: boolean;
}

// limites: o segredo não pode ser pedaço de uma palavra maior
const B = '(?<![A-Za-z0-9_])';
const E = '(?![A-Za-z0-9])';
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

/** Prefixo literal + corpo (expressão regular). */
const tok = (prefix: string, body: string, flags = '') => new RegExp(`${B}${esc(prefix)}(?:${body})${E}`, `g${flags}`);

type Def = Omit<Rule, 'category'>;
const rules: Rule[] = [];
const add = (category: string, defs: Def[]) => {
  for (const d of defs) rules.push({ ...d, category });
};

// ---------------------------------------------------------------------------------------------
add('Nuvem e hospedagem', [
  { ids: [1], name: 'AWS Access Key ID', severity: 'alta', pattern: tok('AKIA', '[0-9A-Z]{16}') },
  { ids: [2], name: 'AWS chave temporária', severity: 'alta', pattern: tok('ASIA', '[0-9A-Z]{16}') },
  { ids: [3], name: 'AWS Bedrock API Key', severity: 'alta', pattern: tok('ABSK', '[A-Za-z0-9+/=]{60,}') },
  { ids: [4], name: 'Amazon MWS', severity: 'alta', pattern: tok('amzn.mws.', UUID) },
  { ids: [5], name: 'Google API / Firebase', severity: 'alta', pattern: tok('AIza', '[0-9A-Za-z_-]{35}') },
  { ids: [6], name: 'Google OAuth Client Secret', severity: 'alta', pattern: tok('GOCSPX-', '[A-Za-z0-9_-]{28}') },
  { ids: [7], name: 'Google Access Token', severity: 'alta', pattern: tok('ya29.', '[0-9A-Za-z_-]{30,}') },
  { ids: [8], name: 'Google Refresh Token', severity: 'alta', pattern: /(?<![A-Za-z0-9_/])1\/\/0[0-9A-Za-z_-]{40,}(?![A-Za-z0-9])/g },
  { ids: [9], name: 'Google OAuth Client ID', severity: 'publica', pattern: /(?<![A-Za-z0-9])\d{6,}-[0-9a-z]{32}\.apps\.googleusercontent\.com/g },
  { ids: [10], name: 'Google Service Account (JSON)', severity: 'alta', pattern: /"type"\s*:\s*"service_account"[\s\S]{0,2000}?"private_key"\s*:\s*"-----BEGIN/g },
  { ids: [11], name: 'Firebase Cloud Messaging (chave legada)', severity: 'alta', pattern: tok('AAAA', '[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{100,}') },
  { ids: [12, 41], name: 'Azure Storage (connection string)', severity: 'alta', group: 1, pattern: /DefaultEndpointsProtocol=https?;AccountName=[^;\s'"]+;AccountKey=([A-Za-z0-9+/]{80,}={0,2})/g },
  { ids: [13], name: 'Azure Service Bus', severity: 'alta', group: 1, pattern: /Endpoint=sb:\/\/[^;\s'"=]+;SharedAccessKeyName=[^;\s'"=]+;SharedAccessKey=([A-Za-z0-9+/]{40,}={0,2})/g },
  { ids: [14], name: 'Azure Cosmos DB', severity: 'alta', group: 1, pattern: /AccountEndpoint=https:\/\/[^;\s'"=]+;AccountKey=([A-Za-z0-9+/]{80,}={0,2})/g },
  { ids: [15], name: 'Azure SAS Token', severity: 'alta', group: 1, context: /[?&]sv=\d{4}-\d\d-\d\d/, pattern: /[?&]sig=([A-Za-z0-9%+/=]{30,})/g },
  { ids: [16], name: 'Azure AD Client Secret', severity: 'alta', pattern: /(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}8Q~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])/g },
  { ids: [17], name: 'Alibaba Cloud AccessKey', severity: 'alta', pattern: tok('LTAI', '[A-Za-z0-9]{12,20}') },
  { ids: [18], name: 'Tencent Cloud SecretId', severity: 'alta', pattern: tok('AKID', '[A-Za-z0-9]{32}') },
  { ids: [19], name: 'Yandex Cloud API Key', severity: 'alta', pattern: tok('AQVN', '[A-Za-z0-9_-]{35,38}') },
  { ids: [20], name: 'DigitalOcean token pessoal', severity: 'alta', pattern: tok('dop_v1_', '[a-f0-9]{64}') },
  { ids: [21], name: 'DigitalOcean OAuth', severity: 'alta', pattern: tok('doo_v1_', '[a-f0-9]{64}') },
  { ids: [22], name: 'DigitalOcean refresh', severity: 'alta', pattern: tok('dor_v1_', '[a-f0-9]{64}') },
  { ids: [23], name: 'Heroku', severity: 'alta', pattern: tok('HRKU-', '[A-Za-z0-9_-]{40,}') },
  { ids: [24], name: 'Fly.io', severity: 'alta', pattern: /(?<![A-Za-z0-9_])(?:fo1_[A-Za-z0-9_-]{40,}|FlyV1 fm\d_[A-Za-z0-9+/=_,-]{50,})/g },
  { ids: [25], name: 'Render', severity: 'alta', pattern: tok('rnd_', '[A-Za-z0-9]{32}') },
  { ids: [26], name: 'Vercel token pessoal', severity: 'alta', pattern: tok('vcp_', '[A-Za-z0-9]{24,}') },
  { ids: [27], name: 'Vercel integração', severity: 'alta', pattern: tok('vci_', '[A-Za-z0-9]{24,}') },
  { ids: [28], name: 'Vercel app (acesso)', severity: 'alta', pattern: tok('vca_', '[A-Za-z0-9]{24,}') },
  { ids: [29], name: 'Vercel app (refresh)', severity: 'alta', pattern: tok('vcr_', '[A-Za-z0-9]{24,}') },
  { ids: [30], name: 'Vercel API Key', severity: 'alta', pattern: tok('vck_', '[A-Za-z0-9]{24,}') },
  { ids: [31], name: 'Netlify', severity: 'alta', pattern: tok('nfp_', '[A-Za-z0-9]{36,40}') },
  { ids: [32], name: 'Cloudflare Global API Key', severity: 'alta', pattern: tok('cfk_', '[A-Za-z0-9_-]{30,}') },
  { ids: [33], name: 'Cloudflare token de usuário', severity: 'alta', pattern: tok('cfut_', '[A-Za-z0-9_-]{30,}') },
  { ids: [34], name: 'Cloudflare token de conta', severity: 'alta', pattern: tok('cfat_', '[A-Za-z0-9_-]{30,}') },
  { ids: [35], name: 'Cloudflare Wrangler OAuth', severity: 'alta', pattern: tok('cfoat_', '[A-Za-z0-9_-]{30,}') },
  { ids: [36], name: 'Supabase chave secreta', severity: 'alta', pattern: tok('sb_secret_', '[A-Za-z0-9_-]{20,}') },
  { ids: [37], name: 'Supabase chave publicável', severity: 'publica', pattern: tok('sb_publishable_', '[A-Za-z0-9_-]{20,}') },
  { ids: [38], name: 'Supabase token pessoal', severity: 'alta', pattern: tok('sbp_', '[a-f0-9]{40}') },
  { ids: [39], name: 'Neon', severity: 'alta', pattern: tok('napi_', '[a-z0-9]{64}') },
  { ids: [40], name: 'OpenShift', severity: 'alta', pattern: tok('sha256~', '[A-Za-z0-9_-]{43}') },
  { ids: [41], name: 'Azure Storage account key', severity: 'alta', group: 1, generic: true, pattern: /AccountKey=([A-Za-z0-9+/]{86}==)/g },
]);

// ---------------------------------------------------------------------------------------------
add('Pagamentos', [
  { ids: [43], name: 'Asaas produção', severity: 'alta', pattern: /\$aact_prod_[A-Za-z0-9+/=:$._-]{30,}/g },
  { ids: [44], name: 'Asaas sandbox', severity: 'media', pattern: /\$aact_hmlg_[A-Za-z0-9+/=:$._-]{30,}/g },
  { ids: [45], name: 'Stripe secreta produção', severity: 'alta', pattern: tok('sk_live_', '[0-9a-zA-Z]{24,}') },
  { ids: [46], name: 'Stripe secreta teste', severity: 'media', pattern: tok('sk_test_', '[0-9a-zA-Z]{24,}') },
  { ids: [47], name: 'Stripe restrita produção', severity: 'alta', pattern: tok('rk_live_', '[0-9a-zA-Z]{24,}') },
  { ids: [48], name: 'Stripe restrita teste', severity: 'media', pattern: tok('rk_test_', '[0-9a-zA-Z]{24,}') },
  { ids: [49], name: 'Stripe publicável produção', severity: 'publica', pattern: tok('pk_live_', '[0-9a-zA-Z]{24,}') },
  { ids: [50], name: 'Stripe publicável teste', severity: 'publica', pattern: tok('pk_test_', '[0-9a-zA-Z]{24,}') },
  { ids: [51], name: 'Stripe organização', severity: 'alta', pattern: tok('sk_org_', '[0-9a-zA-Z_]{24,}') },
  { ids: [52], name: 'Stripe webhook', severity: 'alta', pattern: tok('whsec_', '[A-Za-z0-9+/=]{32,}') },
  { ids: [53, 71], name: 'Mercado Pago / Mercado Livre access token', severity: 'alta', pattern: tok('APP_USR-', String.raw`\d{4,}-\d{6}-[a-f0-9]{32}-\d{4,}`) },
  { ids: [54], name: 'Mercado Pago teste', severity: 'media', pattern: tok('TEST-', String.raw`\d{4,}-\d{6}-[a-f0-9]{32}-\d{4,}`) },
  { ids: [55], name: 'Pagar.me secreta', severity: 'alta', generic: true, pattern: tok('sk_', '(?:test_)?[A-Za-z0-9]{32}'), minEntropy: 3.5 },
  { ids: [56], name: 'Pagar.me (formato antigo)', severity: 'alta', pattern: tok('ak_', '(?:live|test)_[A-Za-z0-9]{30}') },
  { ids: [57], name: 'Square access token', severity: 'alta', pattern: /(?<![A-Za-z0-9_])(?:sq0atp-[0-9A-Za-z_-]{22}|EAAA[A-Za-z0-9_-]{60})(?![A-Za-z0-9])/g },
  { ids: [58], name: 'Square secret', severity: 'alta', pattern: tok('sq0csp-', '[0-9A-Za-z_-]{43}') },
  { ids: [59], name: 'Braintree', severity: 'alta', pattern: /access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}/g },
  { ids: [60], name: 'Razorpay produção (key id)', severity: 'media', pattern: tok('rzp_live_', '[A-Za-z0-9]{14}') },
  { ids: [61], name: 'Razorpay teste (key id)', severity: 'media', pattern: tok('rzp_test_', '[A-Za-z0-9]{14}') },
  { ids: [62], name: 'Flutterwave secreta', severity: 'alta', pattern: tok('FLWSECK-', '[0-9a-f]{32}-X') },
  { ids: [63], name: 'Flutterwave teste', severity: 'media', pattern: tok('FLWSECK_TEST-', '[0-9a-f]{32}-X') },
  { ids: [64], name: 'Plaid sandbox', severity: 'media', pattern: tok('access-sandbox-', UUID) },
  { ids: [65], name: 'Plaid produção', severity: 'alta', pattern: tok('access-production-', UUID) },
  { ids: [66], name: 'Paddle', severity: 'alta', pattern: /(?<![A-Za-z0-9_])pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_]{20,}/g },
  { ids: [67], name: 'Polar', severity: 'alta', pattern: tok('polar_oat_', '[A-Za-z0-9]{30,}') },
  { ids: [68], name: 'Mollie produção', severity: 'alta', generic: true, pattern: tok('live_', '[A-Za-z0-9]{30}'), minEntropy: 3.5 },
  { ids: [69], name: 'Mollie teste', severity: 'media', generic: true, pattern: tok('test_', '[A-Za-z0-9]{30}'), minEntropy: 3.5 },
  { ids: [70], name: 'Adyen', severity: 'alta', pattern: tok('AQE', '[A-Za-z0-9+/=._-]{100,}') },
]);

// ---------------------------------------------------------------------------------------------
add('Marketplaces e e-commerce', [
  { ids: [72], name: 'Mercado Livre code/refresh', severity: 'alta', pattern: tok('TG-', String.raw`[a-f0-9]{24}-\d{6,}`) },
  { ids: [73], name: 'Amazon LWA client ID', severity: 'media', pattern: tok('amzn1.application-oa2-client.', '[a-f0-9]{32}') },
  { ids: [74], name: 'Amazon LWA client secret', severity: 'alta', pattern: tok('amzn1.oa2-cs.v1.', '[a-f0-9]{64}') },
  { ids: [75], name: 'Amazon access token', severity: 'alta', pattern: /Atza\|[A-Za-z0-9_\-+/=]{50,}/g },
  { ids: [76], name: 'Amazon refresh token', severity: 'alta', pattern: /Atzr\|[A-Za-z0-9_\-+/=]{50,}/g },
  { ids: [77], name: 'Shopify access token', severity: 'alta', pattern: tok('shpat_', '[a-fA-F0-9]{32}') },
  { ids: [78], name: 'Shopify shared secret', severity: 'alta', pattern: tok('shpss_', '[a-fA-F0-9]{32}') },
  { ids: [79], name: 'Shopify custom app', severity: 'alta', pattern: tok('shpca_', '[a-fA-F0-9]{32}') },
  { ids: [80], name: 'Shopify private app', severity: 'alta', pattern: tok('shppa_', '[a-fA-F0-9]{32}') },
  { ids: [81], name: 'WooCommerce consumer key', severity: 'alta', pattern: tok('ck_', '[a-f0-9]{40}') },
  { ids: [82], name: 'WooCommerce consumer secret', severity: 'alta', pattern: tok('cs_', '[a-f0-9]{40}') },
  { ids: [83], name: 'Shippo produção', severity: 'alta', pattern: tok('shippo_live_', '[a-f0-9]{40}') },
  { ids: [84], name: 'Shippo teste', severity: 'media', pattern: tok('shippo_test_', '[a-f0-9]{40}') },
  { ids: [85], name: 'EasyPost produção', severity: 'alta', pattern: tok('EZAK', '[A-Za-z0-9]{54}') },
  { ids: [86], name: 'EasyPost teste', severity: 'media', pattern: tok('EZTK', '[A-Za-z0-9]{54}') },
  { ids: [87], name: 'Duffel', severity: 'alta', pattern: /(?<![A-Za-z0-9_])duffel_(?:live|test)_[A-Za-z0-9_-]{43}(?![A-Za-z0-9])/g },
]);

// ---------------------------------------------------------------------------------------------
add('IA', [
  { ids: [91], name: 'Anthropic', severity: 'alta', pattern: tok('sk-ant-', '[A-Za-z0-9_-]{32,}') },
  { ids: [92], name: 'OpenRouter', severity: 'alta', pattern: tok('sk-or-v1-', '[a-f0-9]{64}') },
  { ids: [89], name: 'OpenAI projeto', severity: 'alta', pattern: tok('sk-proj-', '[A-Za-z0-9_-]{40,}') },
  { ids: [90], name: 'OpenAI conta de serviço', severity: 'alta', pattern: tok('sk-svcacct-', '[A-Za-z0-9_-]{40,}') },
  { ids: [108], name: 'Langfuse secreta', severity: 'alta', pattern: tok('sk-lf-', UUID) },
  { ids: [109], name: 'Langfuse pública', severity: 'publica', pattern: tok('pk-lf-', UUID) },
  { ids: [88], name: 'OpenAI', severity: 'alta', generic: true, pattern: tok('sk-', '[A-Za-z0-9_-]{32,}'), minEntropy: 3.5 },
  { ids: [93], name: 'Hugging Face', severity: 'alta', pattern: tok('hf_', '[A-Za-z0-9]{34,40}') },
  { ids: [94], name: 'Groq', severity: 'alta', pattern: tok('gsk_', '[A-Za-z0-9]{52}') },
  { ids: [95], name: 'Replicate', severity: 'alta', pattern: tok('r8_', '[A-Za-z0-9]{37}') },
  { ids: [96], name: 'xAI', severity: 'alta', pattern: tok('xai-', '[A-Za-z0-9]{50,}') },
  { ids: [97], name: 'Perplexity', severity: 'alta', pattern: tok('pplx-', '[A-Za-z0-9]{48}') },
  { ids: [98], name: 'NVIDIA', severity: 'alta', pattern: tok('nvapi-', '[A-Za-z0-9_-]{64}') },
  { ids: [99], name: 'Fireworks', severity: 'alta', pattern: tok('fw_', '[A-Za-z0-9]{24,}'), minEntropy: 3.5 },
  { ids: [100], name: 'Cerebras', severity: 'alta', pattern: tok('csk-', '[a-z0-9]{48}') },
  { ids: [101], name: 'Tavily', severity: 'alta', pattern: tok('tvly-', '(?:dev-|prod-)?[A-Za-z0-9]{32}') },
  { ids: [102], name: 'Firecrawl', severity: 'alta', pattern: tok('fc-', '[a-f0-9]{32}') },
  { ids: [103], name: 'ElevenLabs', severity: 'alta', pattern: tok('sk_', '[a-f0-9]{48}') },
  { ids: [104], name: 'LlamaCloud', severity: 'alta', pattern: tok('llx-', '[A-Za-z0-9]{48}') },
  { ids: [105], name: 'Pinecone', severity: 'alta', pattern: tok('pcsk_', '[A-Za-z0-9]{4,8}_[A-Za-z0-9]{40,}') },
  { ids: [106], name: 'LangSmith pessoal', severity: 'alta', pattern: tok('lsv2_pt_', '[a-f0-9]{32}_[a-f0-9]{10}') },
  { ids: [107], name: 'LangSmith serviço', severity: 'alta', pattern: tok('lsv2_sk_', '[a-f0-9]{32}_[a-f0-9]{10}') },
]);

// ---------------------------------------------------------------------------------------------
const gitlab = (ids: number, name: string, prefix: string): Def =>
  ({ ids: [ids], name, severity: 'alta', pattern: tok(prefix, '[A-Za-z0-9_-]{20,}') });
add('Código e DevOps', [
  { ids: [110], name: 'GitHub token clássico', severity: 'alta', pattern: tok('ghp_', '[A-Za-z0-9]{36}') },
  { ids: [111], name: 'GitHub OAuth', severity: 'alta', pattern: tok('gho_', '[A-Za-z0-9]{36}') },
  { ids: [112], name: 'GitHub user-to-server', severity: 'alta', pattern: tok('ghu_', '[A-Za-z0-9]{36}') },
  { ids: [113], name: 'GitHub server-to-server', severity: 'alta', pattern: tok('ghs_', '[A-Za-z0-9]{36}') },
  { ids: [114], name: 'GitHub refresh', severity: 'alta', pattern: tok('ghr_', '[A-Za-z0-9]{36,76}') },
  { ids: [115], name: 'GitHub fine-grained', severity: 'alta', pattern: tok('github_pat_', '[A-Za-z0-9_]{82}') },
  gitlab(116, 'GitLab token pessoal', 'glpat-'),
  gitlab(117, 'GitLab trigger', 'glptt-'),
  gitlab(118, 'GitLab runner', 'glrt-'),
  { ids: [119], name: 'GitLab registro de runner (antigo)', severity: 'alta', pattern: tok('GR1348941', '[A-Za-z0-9_-]{20}') },
  gitlab(120, 'GitLab deploy', 'gldt-'),
  gitlab(121, 'GitLab CI job', 'glcbt-'),
  gitlab(122, 'GitLab feed', 'glft-'),
  gitlab(123, 'GitLab OAuth secret', 'gloas-'),
  gitlab(124, 'GitLab agente Kubernetes', 'glagent-'),
  { ids: [125], name: 'Bitbucket app password', severity: 'alta', pattern: tok('ATBB', '[A-Za-z0-9]{32}') },
  { ids: [126], name: 'npm', severity: 'alta', pattern: tok('npm_', '[A-Za-z0-9]{36}') },
  { ids: [127], name: 'PyPI', severity: 'alta', pattern: tok('pypi-', 'AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}') },
  { ids: [128], name: 'Docker Hub', severity: 'alta', pattern: tok('dckr_pat_', '[A-Za-z0-9_-]{27}') },
  { ids: [129], name: 'RubyGems', severity: 'alta', pattern: tok('rubygems_', '[a-f0-9]{48}') },
  { ids: [130], name: 'NuGet', severity: 'alta', pattern: tok('oy2', '[a-z0-9]{43}') },
  { ids: [131], name: 'Clojars', severity: 'alta', pattern: tok('CLOJARS_', '[a-z0-9]{60}') },
  { ids: [132], name: 'Artifactory API Key', severity: 'alta', pattern: tok('AKCp', '[A-Za-z0-9]{69}') },
  { ids: [133], name: 'Artifactory reference token', severity: 'alta', pattern: tok('cmVmdGtu', '[A-Za-z0-9]{56}') },
  { ids: [134], name: 'Postman API Key', severity: 'alta', pattern: tok('PMAK-', '[a-f0-9]{24}-[a-f0-9]{34}') },
  { ids: [135], name: 'Postman access key', severity: 'alta', pattern: tok('PMAT-', '[A-Z0-9]{26}') },
  { ids: [136], name: 'Databricks', severity: 'alta', pattern: tok('dapi', String.raw`[a-f0-9]{32}(?:-\d)?`) },
  { ids: [137], name: 'HashiCorp Vault serviço', severity: 'alta', pattern: tok('hvs.', '[A-Za-z0-9_-]{24,}') },
  { ids: [138], name: 'HashiCorp Vault batch', severity: 'alta', pattern: tok('hvb.', '[A-Za-z0-9_-]{24,}') },
  { ids: [139], name: 'Terraform Cloud', severity: 'alta', pattern: /(?<![A-Za-z0-9])[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}(?![A-Za-z0-9])/g },
  { ids: [140], name: 'Pulumi', severity: 'alta', pattern: tok('pul-', '[a-f0-9]{40}') },
  { ids: [141], name: 'Doppler pessoal', severity: 'alta', pattern: tok('dp.pt.', '[A-Za-z0-9]{40,44}') },
  { ids: [142], name: 'Doppler serviço', severity: 'alta', pattern: tok('dp.st.', '[A-Za-z0-9._-]{40,}') },
  { ids: [143], name: 'Doppler CLI', severity: 'alta', pattern: tok('dp.ct.', '[A-Za-z0-9]{40,44}') },
  { ids: [144], name: '1Password service account', severity: 'alta', pattern: tok('ops_', 'eyJ[A-Za-z0-9+/=_-]{100,}') },
  { ids: [145], name: '1Password secret key', severity: 'alta', pattern: tok('A3-', '[A-Z0-9]{6}-(?:[A-Z0-9]{5,6}-){4,5}[A-Z0-9]{5}') },
  { ids: [146], name: 'PlanetScale token', severity: 'alta', pattern: tok('pscale_tkn_', '[A-Za-z0-9_.-]{32,}') },
  { ids: [147], name: 'PlanetScale senha', severity: 'alta', pattern: tok('pscale_pw_', '[A-Za-z0-9_.-]{32,}') },
  { ids: [148], name: 'SonarQube usuário', severity: 'alta', pattern: tok('squ_', '[a-f0-9]{40}') },
  { ids: [149], name: 'SonarQube análise', severity: 'alta', pattern: tok('sqa_', '[a-f0-9]{40}') },
  { ids: [150], name: 'SonarQube projeto', severity: 'alta', pattern: tok('sqp_', '[a-f0-9]{40}') },
  { ids: [151], name: 'Buildkite', severity: 'alta', pattern: tok('bkua_', '[a-f0-9]{40}') },
  { ids: [152], name: 'CircleCI pessoal', severity: 'alta', pattern: tok('CCIPAT_', '[A-Za-z0-9]{22}_[a-f0-9]{40}') },
  { ids: [153], name: 'Prefect usuário', severity: 'alta', pattern: tok('pnu_', '[A-Za-z0-9]{36}') },
  { ids: [154], name: 'Prefect bot', severity: 'alta', pattern: tok('pnb_', '[A-Za-z0-9]{36}') },
  { ids: [155], name: 'Infracost', severity: 'alta', pattern: tok('ico-', '[A-Za-z0-9]{32}') },
  { ids: [156], name: 'Octopus Deploy', severity: 'alta', pattern: tok('API-', '[A-Z0-9]{26,32}'), minEntropy: 3.5 },
  { ids: [157], name: 'Sourcegraph', severity: 'alta', pattern: tok('sgp_', '[A-Za-z0-9_]{40,}') },
  { ids: [158], name: 'ReadMe', severity: 'alta', pattern: tok('rdme_', '[a-z0-9]{70}') },
]);

// ---------------------------------------------------------------------------------------------
add('Observabilidade', [
  { ids: [159], name: 'Grafana service account', severity: 'alta', pattern: tok('glsa_', '[A-Za-z0-9]{32}_[a-f0-9]{8}') },
  { ids: [160], name: 'Grafana Cloud', severity: 'alta', pattern: tok('glc_', '[A-Za-z0-9+/]{32,}={0,2}') },
  {
    ids: [161], name: 'Grafana API Key (antiga)', severity: 'alta', pattern: tok('eyJrIjoi', '[A-Za-z0-9]{40,400}={0,2}'),
    validate: (v) => typeof decodeJson(v)?.k === 'string',
  },
  { ids: [162], name: 'New Relic usuário', severity: 'alta', pattern: tok('NRAK-', '[A-Z0-9]{27}') },
  { ids: [163], name: 'New Relic insert key', severity: 'alta', pattern: tok('NRII-', '[A-Za-z0-9_-]{32}') },
  { ids: [164], name: 'New Relic browser', severity: 'media', pattern: tok('NRJS-', '[a-f0-9]{19}') },
  { ids: [165], name: 'Sentry organização', severity: 'alta', pattern: tok('sntrys_', 'eyJ[A-Za-z0-9+/=_-]{50,}') },
  { ids: [166], name: 'Sentry usuário', severity: 'alta', pattern: tok('sntryu_', '[a-f0-9]{64}') },
  { ids: [167], name: 'Dynatrace', severity: 'alta', pattern: tok('dt0c01.', String.raw`[A-Z0-9]{24}\.[A-Z0-9]{64}`) },
  { ids: [168], name: 'Honeycomb', severity: 'alta', pattern: tok('hcaik_', '[A-Za-z0-9]{20,}') },
  { ids: [169], name: 'PostHog pessoal', severity: 'alta', pattern: tok('phx_', '[A-Za-z0-9]{43}') },
  { ids: [170], name: 'PostHog projeto', severity: 'publica', pattern: tok('phc_', '[A-Za-z0-9]{43}') },
]);

// ---------------------------------------------------------------------------------------------
add('Mensagens, redes e produtividade', [
  { ids: [171], name: 'Slack bot', severity: 'alta', pattern: tok('xoxb-', String.raw`\d{10,13}-\d{10,13}-[A-Za-z0-9]{24}`) },
  { ids: [172], name: 'Slack usuário', severity: 'alta', pattern: tok('xoxp-', String.raw`\d{10,13}-\d{10,13}-\d{10,13}-[a-f0-9]{32}`) },
  { ids: [173], name: 'Slack app', severity: 'alta', pattern: tok('xapp-', String.raw`\d-[A-Z0-9]{9,12}-\d{10,13}-[a-f0-9]{64}`) },
  { ids: [174], name: 'Slack refresh', severity: 'alta', pattern: /(?<![A-Za-z0-9_])xoxe(?:\.xox[bp])?-\d-[A-Za-z0-9]{100,}/g },
  { ids: [175], name: 'Slack legado', severity: 'alta', pattern: /(?<![A-Za-z0-9_])xox[ars]-\d{8,13}-[A-Za-z0-9-]{10,}/g },
  { ids: [176], name: 'Slack webhook', severity: 'alta', pattern: /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/_-]{20,}/g },
  { ids: [177], name: 'Discord webhook', severity: 'alta', pattern: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{60,}/g },
  { ids: [178], name: 'Discord bot', severity: 'alta', pattern: /(?<![A-Za-z0-9_.-])[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}(?![A-Za-z0-9_.-])/g },
  { ids: [179], name: 'Microsoft Teams webhook', severity: 'alta', pattern: /https:\/\/[a-z0-9-]+\.webhook\.office\.com\/webhookb2\/[^\s'"`<>]{40,}/g },
  { ids: [180], name: 'Zapier webhook', severity: 'alta', pattern: /hooks\.zapier\.com\/hooks\/catch\/\d+\/[A-Za-z0-9]{5,}/g },
  { ids: [181], name: 'Telegram bot', severity: 'alta', pattern: /(?<![A-Za-z0-9_:])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/g },
  { ids: [182], name: 'Twilio Account SID', severity: 'media', pattern: tok('AC', '[a-f0-9]{32}') },
  { ids: [183], name: 'Twilio API Key', severity: 'alta', pattern: tok('SK', '[0-9a-fA-F]{32}') },
  { ids: [184], name: 'SendGrid', severity: 'alta', pattern: tok('SG.', String.raw`[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`) },
  { ids: [185], name: 'Mailgun', severity: 'alta', pattern: tok('key-', '[a-f0-9]{32}') },
  { ids: [186], name: 'Mailchimp', severity: 'alta', pattern: /(?<![A-Za-z0-9])[a-f0-9]{32}-us\d{1,2}(?![A-Za-z0-9])/g },
  { ids: [187], name: 'Mandrill', severity: 'alta', pattern: tok('md-', '[A-Za-z0-9_-]{22}'), minEntropy: 3.5 },
  { ids: [188], name: 'Brevo API', severity: 'alta', pattern: tok('xkeysib-', '[a-f0-9]{64}-[A-Za-z0-9]{16}') },
  { ids: [189], name: 'Brevo SMTP', severity: 'alta', pattern: tok('xsmtpsib-', '[a-f0-9]{64}-[A-Za-z0-9]{16}') },
  { ids: [190], name: 'Resend', severity: 'alta', pattern: tok('re_', '[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}') },
  { ids: [191], name: 'Intercom', severity: 'alta', pattern: tok('dG9rOi', '[A-Za-z0-9+/]{40,}={0,2}') },
  { ids: [192], name: 'Meta / Facebook', severity: 'alta', pattern: tok('EAA', '[A-Za-z0-9]{90,}') },
  { ids: [193], name: 'Instagram', severity: 'alta', pattern: tok('IGQ', '[A-Za-z0-9_-]{100,}') },
  { ids: [194], name: 'X (Twitter) bearer', severity: 'alta', allowRepeats: true, pattern: tok('AAAAAAAAAAAAAAAAAAAAA', '[A-Za-z0-9%]{30,}') },
  { ids: [195], name: 'LinkedIn client secret', severity: 'alta', pattern: tok('WPL_AP1.', String.raw`[A-Za-z0-9]{16}\.[A-Za-z0-9+/=]{16,}`) },
  { ids: [196], name: 'Notion (antigo)', severity: 'alta', pattern: tok('secret_', '[A-Za-z0-9]{43}') },
  { ids: [197], name: 'Notion', severity: 'alta', pattern: tok('ntn_', '[A-Za-z0-9]{40,}') },
  { ids: [198], name: 'Figma token pessoal', severity: 'alta', pattern: tok('figd_', '[A-Za-z0-9_-]{40}') },
  { ids: [199], name: 'Linear API', severity: 'alta', pattern: tok('lin_api_', '[A-Za-z0-9]{40}') },
  { ids: [200], name: 'Linear OAuth', severity: 'alta', pattern: tok('lin_oauth_', '[a-f0-9]{64}') },
  { ids: [201], name: 'Atlassian API token', severity: 'alta', pattern: tok('ATATT3', '[A-Za-z0-9_=-]{100,}') },
  { ids: [202], name: 'Atlassian access token', severity: 'alta', pattern: tok('ATCTT3', '[A-Za-z0-9_=-]{100,}') },
  { ids: [203], name: 'Airtable', severity: 'alta', pattern: tok('pat', String.raw`[A-Za-z0-9]{14}\.[a-f0-9]{64}`) },
  { ids: [204], name: 'ClickUp', severity: 'alta', pattern: tok('pk_', String.raw`\d{4,10}_[A-Z0-9]{32}`) },
  { ids: [205], name: 'Typeform', severity: 'alta', pattern: tok('tfp_', '[A-Za-z0-9_.=-]{40,}') },
  { ids: [206], name: 'Contentful', severity: 'alta', pattern: tok('CFPAT-', '[A-Za-z0-9_-]{43}') },
  { ids: [207], name: 'HubSpot', severity: 'alta', pattern: tok('pat-', `(?:na|eu)1-${UUID}`) },
  { ids: [208], name: 'Dropbox', severity: 'alta', pattern: tok('sl.', '[A-Za-z0-9._-]{130,}') },
  { ids: [209], name: 'Mapbox pública', severity: 'publica', pattern: tok('pk.eyJ', String.raw`[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`) },
  { ids: [210], name: 'Mapbox secreta', severity: 'alta', pattern: tok('sk.eyJ', String.raw`[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`) },
  { ids: [211], name: 'Frame.io', severity: 'alta', pattern: tok('fio-u-', '[A-Za-z0-9_=-]{64}') },
]);

// ---------------------------------------------------------------------------------------------
const URL_IDS: Record<string, [number, string]> = {
  postgres: [212, 'PostgreSQL'], postgresql: [212, 'PostgreSQL'], mysql: [213, 'MySQL'], mariadb: [213, 'MySQL'],
  mongodb: [214, 'MongoDB'], 'mongodb+srv': [214, 'MongoDB'], redis: [215, 'Redis'], rediss: [215, 'Redis'],
  amqp: [218, 'AMQP / RabbitMQ'], amqps: [218, 'AMQP / RabbitMQ'], smtp: [219, 'SMTP'], smtps: [219, 'SMTP'],
  ftp: [220, 'FTP'], ftps: [220, 'FTP'], sftp: [220, 'FTP'], cloudinary: [221, 'Cloudinary'],
};
// valores e domínios de documentação (a senha de exemplo do Redis é "foobared")
const WEAK_PASSWORDS = /password|passwd|senha|secret|segredo|^(?:pass|pwd|user|usuario|username|root|foobared|hunter2|changeit|xyz|abc|test|teste|123|1234)$/i;
const EXAMPLE_HOST = /@(?:[a-z0-9-]+\.)*(?:example|exemplo)\.(?:com|org|net|com\.br)\b|@[^\s/@]*\.(?:example|invalid|test)\b/i;

add('Bancos e conexões', [
  {
    ids: [222], name: 'URL com usuário e senha', severity: 'alta', group: 1, generic: true,
    pattern: /(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@/'"`]{0,64}:([^\s@/'"`]{3,128})@[A-Za-z0-9.-]+/g,
    validate: (v, m) => {
      if (WEAK_PASSWORDS.test(v) || isReference(v) || EXAMPLE_HOST.test(m[0])) return false;
      const kind = URL_IDS[m[0].slice(0, m[0].indexOf('://')).toLowerCase()];
      return kind ? { ids: [kind[0]], name: `${kind[1]} com senha na URL` } : true;
    },
  },
  {
    ids: [216], name: 'SQL Server (connection string)', severity: 'alta', group: 1,
    pattern: /(?:Server|Data Source)=[^;'"\n]{1,256};[^'"\n]{0,512}?(?:Password|Pwd)=([^;'"\n]{3,256})/gi,
    validate: (v) => !WEAK_PASSWORDS.test(v) && !isReference(v),
  },
  {
    ids: [217], name: 'JDBC com senha', severity: 'alta', group: 1,
    pattern: /jdbc:[a-z0-9]{1,32}:[^\s'"`]{0,512}?[;?&](?:password|pwd)=([^;&\s'"`]{3,256})/gi,
    validate: (v) => !WEAK_PASSWORDS.test(v) && !isReference(v),
  },
]);

// ---------------------------------------------------------------------------------------------
const B58 = '[1-9A-HJ-NP-Za-km-z]';
// byte de versão → item da lista (0x80 BTC, 0xef testnet, 0xb0 LTC, 0x9e DOGE)
const WIF = new Map<number, [number, string]>([
  [0x80, [223, 'Bitcoin WIF']], [0xef, [225, 'Bitcoin WIF testnet']], [0xb0, [232, 'Litecoin WIF']], [0x9e, [233, 'Dogecoin WIF']],
]);
const pem = (ids: number, name: string, kind: string, severity: Severity = 'alta'): Def => ({
  ids: [ids], name, severity,
  // cabeçalho seguido de conteúdo (uma menção solta na documentação não conta)
  pattern: new RegExp(`-----BEGIN ${kind}-----(?:\\\\n|\\s)+[A-Za-z0-9+/=]{20,}`, 'g'),
});

add('Cripto e criptografia', [
  {
    ids: [223, 224, 225, 232, 233], name: 'Chave privada WIF', severity: 'alta',
    pattern: new RegExp(`(?<![A-Za-z0-9])[5KL9cT6Q]${B58}{50,51}(?![A-Za-z0-9])`, 'g'),
    validate: (v) => {
      const p = base58Check(v);
      const compressed = p?.length === 34 && p[33] === 1;
      const kind = p && (p.length === 33 || compressed) ? WIF.get(p[0]!) : undefined;
      if (!kind) return false;
      return kind[0] === 223 && compressed ? { ids: [224], name: 'Bitcoin WIF comprimida' } : { ids: [kind[0]], name: kind[1] };
    },
  },
  {
    ids: [226, 227, 228], name: 'Chave estendida privada (BIP32)', severity: 'alta',
    pattern: new RegExp(`(?<![A-Za-z0-9])[xyztuv]prv${B58}{107,108}(?![A-Za-z0-9])`, 'g'),
    validate: (v) => {
      if (base58Check(v)?.length !== 78) return false;
      return v.startsWith('x') ? { ids: [226] } : v.startsWith('t') || v.startsWith('u') || v.startsWith('v')
        ? { ids: [228], name: 'Chave estendida privada testnet' } : { ids: [227], name: 'Chave estendida privada SegWit' };
    },
  },
  {
    ids: [229], name: 'Chave BIP38 criptografada', severity: 'media',
    pattern: new RegExp(`(?<![A-Za-z0-9])6P${B58}{56}(?![A-Za-z0-9])`, 'g'), validate: (v) => base58Check(v)?.length === 39,
  },
  {
    ids: [230], name: 'Seed phrase BIP-39', severity: 'alta', group: 1,
    context: /mnemonic|seed|phrase|frase|semente|wallet|carteira|recovery|bip-?39/i,
    pattern: /["'`]((?:[a-z]{3,8}\s){11,23}[a-z]{3,8})["'`]/g,
    validate: (v) => [12, 15, 18, 21, 24].includes(v.trim().split(/\s+/).length),
  },
  {
    ids: [231], name: 'Ethereum chave privada', severity: 'alta', group: 1, generic: true,
    context: /priv|secret|segredo|wallet|carteira|signer|mnemonic|chave|eth|account[_-]?key/i, minEntropy: 3.3,
    pattern: /(?<![A-Za-z0-9])(?:0x)?([a-fA-F0-9]{64})(?![A-Za-z0-9])/g,
  },
  { ids: [234], name: 'Nostr chave privada', severity: 'alta', pattern: /(?<![A-Za-z0-9])nsec1[02-9ac-hj-np-z]{58}(?![A-Za-z0-9])/g },
  pem(235, 'Chave privada RSA', 'RSA PRIVATE KEY'),
  pem(236, 'Chave privada OpenSSH', 'OPENSSH PRIVATE KEY'),
  pem(237, 'Chave privada EC', 'EC PRIVATE KEY'),
  pem(238, 'Chave privada PKCS#8', 'PRIVATE KEY'),
  pem(239, 'Chave privada PKCS#8 criptografada', 'ENCRYPTED PRIVATE KEY', 'media'),
  pem(240, 'Chave privada PGP', 'PGP PRIVATE KEY BLOCK'),
  { ids: [241], name: 'Chave PuTTY', severity: 'alta', pattern: /PuTTY-User-Key-File-\d{1,2}:[ \t]*[\w-]{1,64}(?:(?!PuTTY-User-Key-File-)[\s\S]){0,2000}?Private-Lines:/g },
  { ids: [242], name: 'age', severity: 'alta', pattern: /AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}/g },
  {
    ids: [243], name: 'Endereço Bitcoin', severity: 'publica', generic: true,
    pattern: new RegExp(`(?<![A-Za-z0-9])(?:bc1[qp][02-9ac-hj-np-z]{38,58}|[13]${B58}{25,34})(?![A-Za-z0-9])`, 'g'),
    validate: (v) => v.startsWith('bc1') || base58Check(v)?.length === 21,
  },
  { ids: [244], name: 'Endereço Ethereum', severity: 'publica', generic: true, pattern: /(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])/g },
]);

// ---------------------------------------------------------------------------------------------
add('Arquivos e genéricos', [
  {
    ids: [245], name: 'JWT', severity: 'media', generic: true,
    pattern: /(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/g,
    validate: (v) => {
      const [h = '', p = ''] = v.split('.');
      if (typeof decodeJson(h)?.alg !== 'string') return false;
      const role = decodeJson(p)?.role;
      if (role === 'service_role') return { ids: [42], name: 'Supabase service_role (JWT)', severity: 'alta' };
      if (role === 'anon') return { ids: [42], name: 'Supabase anon (JWT)', severity: 'publica' };
      return true;
    },
  },
  {
    ids: [246], name: 'Header Bearer com token fixo', severity: 'alta', group: 1, generic: true,
    pattern: /Authorization["'\]]{0,2}\s*[:=,]\s*["'`]?Bearer\s+([A-Za-z0-9._~+/=-]{20,})/gi, minEntropy: 3,
  },
  {
    ids: [247], name: 'Header Basic com usuário e senha', severity: 'alta', group: 1, generic: true,
    pattern: /Authorization["'\]]{0,2}\s*[:=,]\s*["'`]?Basic\s+([A-Za-z0-9+/]{8,}={0,2})/gi,
    validate: (v) => {
      const decoded = decodeBase64(v) ?? '';
      const colon = decoded.indexOf(':');
      return colon > 0 && colon < decoded.length - 1 && /^[\x20-\x7e]+$/.test(decoded);
    },
  },
  { ids: [248], name: 'Okta (SSWS)', severity: 'alta', group: 1, pattern: /SSWS\s+(00[A-Za-z0-9_-]{40})(?![A-Za-z0-9])/g },
  { ids: [249], name: 'Kubeconfig (client-key-data)', severity: 'alta', group: 1, pattern: /client-key-data:\s*([A-Za-z0-9+/=]{40,})/g },
  {
    ids: [250], name: 'Docker config (auths)', severity: 'alta', group: 1,
    pattern: /"auths"\s*:\s*\{[\s\S]{0,500}?"auth"\s*:\s*"([A-Za-z0-9+/]{8,}={0,2})"/g,
    validate: (v) => (decodeBase64(v) ?? '').includes(':'),
  },
  { ids: [251], name: 'Arquivo .netrc', severity: 'alta', group: 1, pattern: /machine\s+\S+\s+(?:login\s+\S+\s+)?password\s+(\S+)/g },
  { ids: [252], name: 'Ansible Vault', severity: 'media', pattern: /\$ANSIBLE_VAULT;\d\.\d;AES256/g },
  { ids: [253], name: 'Hash bcrypt', severity: 'media', pattern: /\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}/g },
  { ids: [254], name: 'Hash Apache (apr1)', severity: 'media', pattern: /\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}/g },
  { ids: [255], name: 'Hash Argon2', severity: 'media', pattern: /\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+/g },
]);

// ---------------------------------------------------------------------------------------------
// Sem prefixo: o nome da variável é o indício. Vale atribuição a um VALOR LITERAL, não a leitura do ambiente.
const LITERAL = String.raw`["']?\s*(?:=|:|=>)\s*(?:["'\x60]([^"'\x60\s]{8,})["'\x60]|([A-Za-z0-9_\-./+=]{16,}))`;
const named = (ids: number, name: string, variable: string): Def => ({
  ids: [ids], name, severity: 'alta',
  pattern: new RegExp(`${B}${variable}${LITERAL}`, 'g'),
  // entre aspas: qualquer literal; sem aspas (YAML, Dockerfile, .ini): só o que parece aleatório
  validate: (v, m) => !isReference(v) && (m[1] !== undefined || (/\d/.test(v) && entropy(v) >= 3)),
});
add('Sem prefixo conhecido', [
  named(256, 'Datadog', 'DD_API_KEY'),
  named(257, 'Algolia', 'ALGOLIA_ADMIN_KEY'),
  named(258, 'Auth0', 'AUTH0_CLIENT_SECRET'),
  named(259, 'Twitch', 'TWITCH_CLIENT_SECRET'),
  named(260, 'Zendesk', 'ZENDESK_API_TOKEN'),
  named(261, 'PagSeguro / PagBank', 'PAGSEGURO_TOKEN'),
  named(262, 'Cielo', '[Mm]erchant_?[Kk]ey'),
  named(263, 'Iugu', 'IUGU_API_TOKEN'),
  named(264, 'Focus NFe', 'FOCUSNFE_TOKEN'),
  named(265, 'Shopee', 'SHOPEE_PARTNER_KEY'),
  named(266, 'Magalu', 'MAGALU_CLIENT_SECRET'),
  {
    // além da lista: senha, segredo ou token escritos direto no código
    ids: [0], name: 'Segredo atribuído direto no código', severity: 'media', group: 2, generic: true,
    // documentação é cheia de senhas de exemplo, e arquivos de lock são gerados por ferramenta
    // (`"cibertron-secrets": "dist/secrets-cli.js"`); as regras com formato próprio continuam valendo
    skipFiles: /\.(?:md|mdx|markdown|rst|adoc|txt)$|(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|composer\.lock|Gemfile\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|go\.sum)$/i,
    pattern: /(?<![A-Za-z0-9_-])((?:[A-Za-z0-9]+[_-])*(?:password|passwd|pwd|senha|secret|segredo|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|credential)s?)["']?\s*(?:=|:|=>)\s*["'`]([^"'`\s]{6,})["'`]/gi,
    validate: (v) => {
      if (isReference(v) || /^[./#@]|^https?:|^[a-z]+(?:[A-Z][a-z]+)*$|^[A-Z_]+$|^[a-z-]+$|^[a-z_]+$/.test(v)) return false;
      // caminho de arquivo (`dist/secrets-cli.js`, `certs/server.key`): aponta para o segredo, não é ele
      if (/^[\w.-]+(?:\/[\w.-]+)*\.(?:m?[jt]sx?|cjs|json|ya?ml|toml|ini|env|sh|py|rb|go|rs|php|java|kt|pem|key|crt|cer|p12|pfx|jks|txt|md|html?|css)$/i.test(v)) return false;
      // senha pode ser fraca (é o problema), mas precisa ter cara de senha: dígito ou símbolo
      return /[\d!@#$%^&*?_+=~-]/.test(v) && entropy(v) >= 2.5;
    },
  },
]);

/** Regras específicas primeiro; as genéricas só valem onde nenhuma específica explicou o trecho. */
export const RULES: readonly Rule[] = [...rules.filter((r) => !r.generic), ...rules.filter((r) => r.generic)];

/** Valor provável de exemplo: nunca é reportado. */
export const looksFake = (value: string) => isPlaceholder(value);
