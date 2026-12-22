/**
 * Varredura de credenciais. Os exemplos são montados em tempo de execução: este arquivo não contém
 * nenhuma credencial literal (nem falsa), para não disparar outros scanners.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RULES, scanText } from '../src/scanner/index.ts';
import { base58CheckEncode } from '../src/scanner/validators.ts';

// gerador determinístico (os testes são reproduzíveis)
let seed = 42;
const rand = () => {
  seed = (seed * 1_103_515_245 + 12_345) & 0x7fffffff;
  return seed / 0x7fffffff;
};
const AN = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const HEX = '0123456789abcdef';
const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const LOW = 'abcdefghijklmnopqrstuvwxyz0123456789';
const URL64 = `${AN}_-`;
const B64 = `${AN}+/`;
const BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const DIG = '0123456789';
const r = (chars: string, n: number) => Array.from({ length: n }, () => chars[Math.floor(rand() * chars.length)]).join('');
const uuid = () => `${r(HEX, 8)}-${r(HEX, 4)}-${r(HEX, 4)}-${r(HEX, 4)}-${r(HEX, 12)}`;
const b64 = (s: string) => Buffer.from(s).toString('base64');
const b64url = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (h: object, p: object) => `${b64url(h)}.${b64url(p)}.${r(URL64, 43)}`;
const bytes = (n: number) => Uint8Array.from({ length: n }, () => Math.floor(rand() * 256));
const wif = (version: number, compressed: boolean) =>
  base58CheckEncode(Uint8Array.from([version, ...bytes(32), ...(compressed ? [1] : [])]));
const xkey = (version: number[]) => base58CheckEncode(Uint8Array.from([...version, ...bytes(41), 0, ...bytes(32)]));
const pw = () => `${r(AN, 10)}#${r(DIG, 3)}`;
const pem = (kind: string) => `-----BEGIN ${kind}-----\n${r(B64, 64)}\n${r(B64, 64)}\n-----END ${kind}-----`;
const grafana = () => {
  for (;;) {
    const v = b64(JSON.stringify({ k: r(AN, 32), n: 'painel', id: 1 })).replace(/=+$/, '');
    if (!/[+/]/.test(v)) return v;
  }
};

/** Um exemplo por item da lista. A linha é neutra (`valor = "..."`) salvo quando o formato pede contexto. */
const SAMPLES: Record<number, () => string> = {
  1: () => `AKIA${r(UP, 16)}`, 2: () => `ASIA${r(UP, 16)}`, 3: () => `ABSK${r(B64, 80)}`, 4: () => `amzn.mws.${uuid()}`,
  5: () => `AIza${r(URL64, 35)}`, 6: () => `GOCSPX-${r(URL64, 28)}`, 7: () => `ya29.${r(URL64, 60)}`, 8: () => `1//0${r(URL64, 60)}`,
  9: () => `${r(DIG, 12)}-${r(LOW, 32)}.apps.googleusercontent.com`,
  10: () => `{"type": "service_account", "project_id": "p", "private_key": "${pem('PRIVATE KEY').replace(/\n/g, '\\n')}"}`,
  11: () => `AAAA${r(URL64, 7)}:APA91b${r(URL64, 134)}`,
  12: () => `DefaultEndpointsProtocol=https;AccountName=conta;AccountKey=${r(B64, 86)}==;EndpointSuffix=core.windows.net`,
  13: () => `Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=${r(B64, 43)}=`,
  14: () => `AccountEndpoint=https://x.documents.azure.com:443/;AccountKey=${r(B64, 86)}==;`,
  15: () => `https://conta.blob.core.windows.net/c?sv=2022-11-02&ss=b&sig=${r(AN, 44)}%3D`,
  16: () => `${r(AN, 3)}8Q~${r(AN, 34)}`, 17: () => `LTAI${r(AN, 20)}`, 18: () => `AKID${r(AN, 32)}`, 19: () => `AQVN${r(URL64, 36)}`,
  20: () => `dop_v1_${r(HEX, 64)}`, 21: () => `doo_v1_${r(HEX, 64)}`, 22: () => `dor_v1_${r(HEX, 64)}`,
  23: () => `HRKU-${r(URL64, 60)}`, 24: () => `fo1_${r(URL64, 43)}`, 25: () => `rnd_${r(AN, 32)}`,
  26: () => `vcp_${r(AN, 40)}`, 27: () => `vci_${r(AN, 40)}`, 28: () => `vca_${r(AN, 40)}`, 29: () => `vcr_${r(AN, 40)}`, 30: () => `vck_${r(AN, 40)}`,
  31: () => `nfp_${r(AN, 40)}`, 32: () => `cfk_${r(AN, 40)}`, 33: () => `cfut_${r(AN, 40)}`, 34: () => `cfat_${r(AN, 40)}`, 35: () => `cfoat_${r(AN, 40)}`,
  36: () => `sb_secret_${r(URL64, 30)}`, 37: () => `sb_publishable_${r(URL64, 30)}`, 38: () => `sbp_${r(HEX, 40)}`,
  39: () => `napi_${r(LOW, 64)}`, 40: () => `sha256~${r(URL64, 43)}`, 41: () => `AccountKey=${r(B64, 86)}==`,
  42: () => jwt({ alg: 'HS256', typ: 'JWT' }, { iss: 'supabase', role: 'service_role' }),
  43: () => `$aact_prod_${r(AN, 60)}`, 44: () => `$aact_hmlg_${r(AN, 60)}`,
  45: () => `sk_live_${r(AN, 99)}`, 46: () => `sk_test_${r(AN, 99)}`, 47: () => `rk_live_${r(AN, 99)}`, 48: () => `rk_test_${r(AN, 99)}`,
  49: () => `pk_live_${r(AN, 99)}`, 50: () => `pk_test_${r(AN, 99)}`, 51: () => `sk_org_${r(AN, 40)}`, 52: () => `whsec_${r(AN, 32)}`,
  53: () => `APP_USR-${r(DIG, 16)}-${r(DIG, 6)}-${r(HEX, 32)}-${r(DIG, 9)}`, 54: () => `TEST-${r(DIG, 16)}-${r(DIG, 6)}-${r(HEX, 32)}-${r(DIG, 9)}`,
  55: () => `sk_${r(AN, 32)}`, 56: () => `ak_live_${r(AN, 30)}`, 57: () => `sq0atp-${r(URL64, 22)}`, 58: () => `sq0csp-${r(URL64, 43)}`,
  59: () => `access_token$production$${r(LOW, 16)}$${r(HEX, 32)}`, 60: () => `rzp_live_${r(AN, 14)}`, 61: () => `rzp_test_${r(AN, 14)}`,
  62: () => `FLWSECK-${r(HEX, 32)}-X`, 63: () => `FLWSECK_TEST-${r(HEX, 32)}-X`,
  64: () => `access-sandbox-${uuid()}`, 65: () => `access-production-${uuid()}`, 66: () => `pdl_live_apikey_${r(AN, 40)}`,
  67: () => `polar_oat_${r(AN, 40)}`, 68: () => `live_${r(AN, 30)}`, 69: () => `test_${r(AN, 30)}`, 70: () => `AQE${r(B64, 150)}`,
  72: () => `TG-${r(HEX, 24)}-${r(DIG, 9)}`, 73: () => `amzn1.application-oa2-client.${r(HEX, 32)}`, 74: () => `amzn1.oa2-cs.v1.${r(HEX, 64)}`,
  75: () => `Atza|${r(B64, 100)}`, 76: () => `Atzr|${r(B64, 100)}`,
  77: () => `shpat_${r(HEX, 32)}`, 78: () => `shpss_${r(HEX, 32)}`, 79: () => `shpca_${r(HEX, 32)}`, 80: () => `shppa_${r(HEX, 32)}`,
  81: () => `ck_${r(HEX, 40)}`, 82: () => `cs_${r(HEX, 40)}`, 83: () => `shippo_live_${r(HEX, 40)}`, 84: () => `shippo_test_${r(HEX, 40)}`,
  85: () => `EZAK${r(AN, 54)}`, 86: () => `EZTK${r(AN, 54)}`, 87: () => `duffel_live_${r(URL64, 43)}`,
  88: () => `sk-${r(AN, 48)}`, 89: () => `sk-proj-${r(URL64, 100)}`, 90: () => `sk-svcacct-${r(URL64, 100)}`, 91: () => `sk-ant-api03-${r(URL64, 93)}AA`,
  92: () => `sk-or-v1-${r(HEX, 64)}`, 93: () => `hf_${r(AN, 34)}`, 94: () => `gsk_${r(AN, 52)}`, 95: () => `r8_${r(AN, 37)}`,
  96: () => `xai-${r(AN, 80)}`, 97: () => `pplx-${r(AN, 48)}`, 98: () => `nvapi-${r(URL64, 64)}`, 99: () => `fw_${r(AN, 24)}`,
  100: () => `csk-${r(LOW, 48)}`, 101: () => `tvly-dev-${r(AN, 32)}`, 102: () => `fc-${r(HEX, 32)}`, 103: () => `sk_${r(HEX, 48)}`,
  104: () => `llx-${r(AN, 48)}`, 105: () => `pcsk_${r(AN, 6)}_${r(AN, 60)}`,
  106: () => `lsv2_pt_${r(HEX, 32)}_${r(HEX, 10)}`, 107: () => `lsv2_sk_${r(HEX, 32)}_${r(HEX, 10)}`,
  108: () => `sk-lf-${uuid()}`, 109: () => `pk-lf-${uuid()}`,
  110: () => `ghp_${r(AN, 36)}`, 111: () => `gho_${r(AN, 36)}`, 112: () => `ghu_${r(AN, 36)}`, 113: () => `ghs_${r(AN, 36)}`, 114: () => `ghr_${r(AN, 36)}`,
  115: () => `github_pat_${r(AN, 22)}_${r(AN, 59)}`, 116: () => `glpat-${r(URL64, 20)}`, 117: () => `glptt-${r(URL64, 40)}`,
  118: () => `glrt-${r(URL64, 20)}`, 119: () => `GR1348941${r(URL64, 20)}`, 120: () => `gldt-${r(URL64, 20)}`, 121: () => `glcbt-${r(URL64, 20)}`,
  122: () => `glft-${r(URL64, 20)}`, 123: () => `gloas-${r(URL64, 64)}`, 124: () => `glagent-${r(URL64, 50)}`,
  125: () => `ATBB${r(AN, 32)}`, 126: () => `npm_${r(AN, 36)}`, 127: () => `pypi-AgEIcHlwaS5vcmc${r(URL64, 70)}`, 128: () => `dckr_pat_${r(URL64, 27)}`,
  129: () => `rubygems_${r(HEX, 48)}`, 130: () => `oy2${r(LOW, 43)}`, 131: () => `CLOJARS_${r(LOW, 60)}`, 132: () => `AKCp${r(AN, 69)}`,
  133: () => `cmVmdGtu${r(AN, 56)}`, 134: () => `PMAK-${r(HEX, 24)}-${r(HEX, 34)}`, 135: () => `PMAT-${r(UP, 26)}`, 136: () => `dapi${r(HEX, 32)}`,
  137: () => `hvs.${r(URL64, 90)}`, 138: () => `hvb.${r(URL64, 90)}`, 139: () => `${r(AN, 14)}.atlasv1.${r(URL64, 67)}`, 140: () => `pul-${r(HEX, 40)}`,
  141: () => `dp.pt.${r(AN, 43)}`, 142: () => `dp.st.${r(AN, 43)}`, 143: () => `dp.ct.${r(AN, 43)}`, 144: () => `ops_eyJ${r(B64, 150)}`,
  145: () => `A3-${r(UP, 6)}-${r(UP, 6)}-${r(UP, 5)}-${r(UP, 5)}-${r(UP, 5)}-${r(UP, 5)}`,
  146: () => `pscale_tkn_${r(AN, 43)}`, 147: () => `pscale_pw_${r(AN, 43)}`,
  148: () => `squ_${r(HEX, 40)}`, 149: () => `sqa_${r(HEX, 40)}`, 150: () => `sqp_${r(HEX, 40)}`, 151: () => `bkua_${r(HEX, 40)}`,
  152: () => `CCIPAT_${r(AN, 22)}_${r(HEX, 40)}`, 153: () => `pnu_${r(AN, 36)}`, 154: () => `pnb_${r(AN, 36)}`, 155: () => `ico-${r(AN, 32)}`,
  156: () => `API-${r(UP, 26)}`, 157: () => `sgp_${r(HEX, 16)}_${r(HEX, 40)}`, 158: () => `rdme_${r(LOW, 70)}`,
  159: () => `glsa_${r(AN, 32)}_${r(HEX, 8)}`, 160: () => `glc_${r(AN, 60)}==`, 161: grafana,
  162: () => `NRAK-${r(UP, 27)}`, 163: () => `NRII-${r(URL64, 32)}`, 164: () => `NRJS-${r(HEX, 19)}`,
  165: () => `sntrys_eyJ${r(B64, 80)}`, 166: () => `sntryu_${r(HEX, 64)}`, 167: () => `dt0c01.${r(UP, 24)}.${r(UP, 64)}`,
  168: () => `hcaik_${r(AN, 40)}`, 169: () => `phx_${r(AN, 43)}`, 170: () => `phc_${r(AN, 43)}`,
  171: () => `xoxb-${r(DIG, 12)}-${r(DIG, 12)}-${r(AN, 24)}`, 172: () => `xoxp-${r(DIG, 12)}-${r(DIG, 12)}-${r(DIG, 12)}-${r(HEX, 32)}`,
  173: () => `xapp-1-${r(UP, 11)}-${r(DIG, 13)}-${r(HEX, 64)}`, 174: () => `xoxe.xoxp-1-${r(AN, 150)}`, 175: () => `xoxa-${r(DIG, 10)}-${r(AN, 30)}`,
  176: () => `https://hooks.slack.com/services/T${r(UP, 8)}/B${r(UP, 8)}/${r(AN, 24)}`,
  177: () => `https://discord.com/api/webhooks/${r(DIG, 18)}/${r(URL64, 68)}`,
  178: () => `M${r(AN, 23)}.${r(URL64, 6)}.${r(URL64, 38)}`,
  179: () => `https://empresa.webhook.office.com/webhookb2/${uuid()}@${uuid()}/IncomingWebhook/${r(HEX, 32)}/${uuid()}`,
  180: () => `https://hooks.zapier.com/hooks/catch/${r(DIG, 7)}/${r(LOW, 6)}/`, 181: () => `${r(DIG, 10)}:AA${r(URL64, 33)}`,
  182: () => `AC${r(HEX, 32)}`, 183: () => `SK${r(HEX, 32)}`, 184: () => `SG.${r(URL64, 22)}.${r(URL64, 43)}`, 185: () => `key-${r(HEX, 32)}`,
  186: () => `${r(HEX, 32)}-us21`, 187: () => `md-${r(URL64, 22)}`, 188: () => `xkeysib-${r(HEX, 64)}-${r(AN, 16)}`, 189: () => `xsmtpsib-${r(HEX, 64)}-${r(AN, 16)}`,
  190: () => `re_${r(AN, 8)}_${r(AN, 24)}`, 191: () => `dG9rOi${r(AN, 60)}`, 192: () => `EAA${r(AN, 180)}`, 193: () => `IGQ${r(URL64, 150)}`,
  194: () => `${'A'.repeat(21)}${r(AN, 90)}`, 195: () => `WPL_AP1.${r(AN, 16)}.${r(B64, 32)}`, 196: () => `secret_${r(AN, 43)}`,
  197: () => `ntn_${r(AN, 46)}`, 198: () => `figd_${r(URL64, 40)}`, 199: () => `lin_api_${r(AN, 40)}`, 200: () => `lin_oauth_${r(HEX, 64)}`,
  201: () => `ATATT3${r(URL64, 180)}`, 202: () => `ATCTT3${r(URL64, 180)}`, 203: () => `pat${r(AN, 14)}.${r(HEX, 64)}`,
  204: () => `pk_${r(DIG, 8)}_${r(UP, 32)}`, 205: () => `tfp_${r(AN, 44)}`, 206: () => `CFPAT-${r(URL64, 43)}`, 207: () => `pat-na1-${uuid()}`,
  208: () => `sl.${r(URL64, 140)}`, 209: () => `pk.eyJ${r(URL64, 40)}.${r(URL64, 22)}`, 210: () => `sk.eyJ${r(URL64, 40)}.${r(URL64, 22)}`,
  211: () => `fio-u-${r(URL64, 64)}`,
  212: () => `postgres://app:${pw()}@db.interno:5432/app`, 213: () => `mysql://root:${pw()}@db:3306/app`,
  214: () => `mongodb+srv://app:${pw()}@cluster0.abc.mongodb.net/app`, 215: () => `redis://:${pw()}@cache:6379`,
  216: () => `Server=tcp:db,1433;Database=app;User Id=sa;Password=${pw()};`,
  217: () => `jdbc:sqlserver://db:1433;databaseName=app;user=sa;password=${pw()}`,
  218: () => `amqps://app:${pw()}@mq:5671`, 219: () => `smtps://app:${pw()}@smtp.host:465`, 220: () => `ftp://app:${pw()}@ftp.host`,
  221: () => `cloudinary://${r(DIG, 15)}:${r(URL64, 27)}@nuvem`, 222: () => `https://admin:${pw()}@painel.interno`,
  223: () => wif(0x80, false), 224: () => wif(0x80, true), 225: () => wif(0xef, true),
  226: () => xkey([0x04, 0x88, 0xad, 0xe4]), 227: () => xkey([0x04, 0xb2, 0x43, 0x0c]), 228: () => xkey([0x04, 0x35, 0x83, 0x94]),
  229: () => base58CheckEncode(Uint8Array.from([0x01, 0x42, 0xc0, ...bytes(36)])),
  232: () => wif(0xb0, true), 233: () => wif(0x9e, true), 234: () => `nsec1${r(BECH, 58)}`,
  235: () => pem('RSA PRIVATE KEY'), 236: () => pem('OPENSSH PRIVATE KEY'), 237: () => pem('EC PRIVATE KEY'), 238: () => pem('PRIVATE KEY'),
  239: () => pem('ENCRYPTED PRIVATE KEY'), 240: () => pem('PGP PRIVATE KEY BLOCK'),
  241: () => 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: chave\nPublic-Lines: 2\nAAAA\nAAAA\nPrivate-Lines: 1\nAAAA', // cibertron-ignore: exemplo de teste
  242: () => `AGE-SECRET-KEY-1${r(BECH.toUpperCase(), 58)}`,
  243: () => base58CheckEncode(Uint8Array.from([0x00, ...bytes(20)])), 244: () => `0x${r(HEX, 40)}`,
  245: () => jwt({ alg: 'HS256', typ: 'JWT' }, { sub: '123', name: 'cliente' }),
  247: () => `Basic ${b64(`admin:${pw()}`)}`, 248: () => `SSWS 00${r(URL64, 40)}`,
  249: () => `client-key-data: ${r(B64, 120)}`, 250: () => `{"auths": {"registry.io": {"auth": "${b64(`user:${pw()}`)}"}}}`,
  251: () => `machine api.host login eu password ${pw()}`, 252: () => '$ANSIBLE_VAULT;1.1;AES256', // cibertron-ignore: exemplo de teste
  253: () => `$2b$12$${r(`${AN}./`, 53)}`, 254: () => `$apr1$${r(AN, 8)}$${r(AN, 22)}`,
  255: () => `$argon2id$v=19$m=65536,t=3,p=4$${r(B64, 22)}$${r(B64, 43)}`,
};

/** Formatos que precisam de contexto na linha (nome da variável, cabeçalho). */
const LINES: Record<number, () => string> = {
  230: () => `const mnemonic = "${Array.from({ length: 12 }, () => r('abcdefghijklmnopqrstuvwxyz', 5)).join(' ')}";`,
  231: () => `const wallet = "0x${r(HEX, 64)}";`,
  246: () => `fetch(url, { headers: { Authorization: "Bearer ${r(AN, 40)}" } });`,
  247: () => `headers['Authorization'] = "${SAMPLES[247]!()}";`,
  248: () => `Authorization: ${SAMPLES[248]!()}`,
  256: () => `DD_API_KEY = "${r(HEX, 32)}"`, 257: () => `ALGOLIA_ADMIN_KEY: '${r(HEX, 32)}'`, 258: () => `AUTH0_CLIENT_SECRET=${r(AN, 40)}7`,
  259: () => `TWITCH_CLIENT_SECRET = "${r(LOW, 30)}"`, 260: () => `ZENDESK_API_TOKEN: "${r(AN, 40)}"`, 261: () => `PAGSEGURO_TOKEN = "${uuid()}"`,
  262: () => `{ "MerchantKey": "${r(AN, 40)}" }`, 263: () => `IUGU_API_TOKEN = '${r(HEX, 32)}'`, 264: () => `FOCUSNFE_TOKEN = "${r(AN, 32)}"`,
  265: () => `SHOPEE_PARTNER_KEY = "${r(HEX, 64)}"`, 266: () => `MAGALU_CLIENT_SECRET = "${r(AN, 40)}"`,
  0: () => 'const senha = "Minha#Senha2024";', // cibertron-ignore: exemplo de teste
};

const PUBLIC = new Set([9, 37, 49, 50, 109, 170, 209, 243, 244]);
const lineFor = (id: number) => (LINES[id] ? LINES[id]() : `valor = "${SAMPLES[id]!()}";`);

test('cada um dos 266 itens da lista é detectado', () => {
  const missing: string[] = [];
  for (let id = 0; id <= 266; id++) {
    if (id === 71) continue; // mesmo formato do 53 (Mercado Pago / Mercado Livre)
    if (!SAMPLES[id] && !LINES[id]) {
      missing.push(`#${id} sem exemplo no teste`);
      continue;
    }
    const line = lineFor(id);
    const found = scanText(line, 'x.ts', { includePublic: PUBLIC.has(id) });
    if (!found.some((f) => f.ids.includes(id))) {
      missing.push(`#${id}: ${found.map((f) => `#${f.ids.join('/')} ${f.name}`).join(', ') || 'nada'}`);
    }
  }
  assert.deepEqual(missing, []);
  // o item 71 vem junto com o 53
  assert.ok(scanText(lineFor(53))[0]!.ids.includes(71));
  // toda regra tem pelo menos um item da lista
  for (const rule of RULES) assert.ok(rule.ids.length > 0, rule.name);
});

test('o segredo nunca aparece inteiro no relatório', () => {
  for (let id = 1; id <= 266; id++) {
    if (!SAMPLES[id]) continue;
    const value = SAMPLES[id]!();
    for (const f of scanText(`valor = "${value}";`, 'x', { includePublic: true })) {
      const shown = f.preview.split('…')[0]!;
      assert.ok(shown.length <= 8 && shown.length < value.length / 2, `#${id}: ${f.preview}`);
      assert.match(f.preview, /…\(\d+\)$/);
    }
  }
});

test('chaves públicas só aparecem com includePublic', () => {
  const line = `valor = "${SAMPLES[49]!()}";`;
  assert.equal(scanText(line).length, 0);
  assert.equal(scanText(line, 'x', { includePublic: true })[0]?.severity, 'publica');
  const anon = jwt({ alg: 'HS256' }, { role: 'anon' });
  assert.equal(scanText(`k = "${anon}"`).length, 0, 'Supabase anon é pública');
});

test('não acusa exemplos, leitura do ambiente nem texto comum', () => {
  const clean = [
    `const key = "sk_live_${'x'.repeat(24)}";`,
    `aws_access_key_id = AKIA${'IOSFODNN7'}EXAMPLE`,
    'const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);',
    'password: process.env.DB_PASSWORD,',
    // biome-ignore lint/suspicious/noTemplateCurlyInString: é o texto de código-fonte que está sendo testado
    'const url = `postgres://app:${process.env.DB_PASS}@db:5432/app`;',
    'DATABASE_URL=postgres://localhost:5432/app',
    'postgres://user:password@localhost/db',
    'const token = "accessToken";',
    '<input type="password" name="password" autocomplete="current-password">',
    'labels = { password: "Senha", token: "Código" }',
    `"integrity": "sha512-${r(B64, 86)}=="`,
    `commit ${r(HEX, 40)}`,
    `id: "${uuid()}"`,
    `checksum = "${r(HEX, 64)}"`,
    // biome-ignore lint/suspicious/noTemplateCurlyInString: é o texto de código-fonte que está sendo testado
    'DD_API_KEY: ${{ secrets.DD_API_KEY }}',
    'const DD_API_KEY = process.env.DD_API_KEY;',
    `-----BEGIN ${'RSA PRIVATE KEY'}----- é o cabeçalho de uma chave RSA`,
    `api_key = "<sua-chave-aqui>"`,
    `segredo = "${'*'.repeat(12)}"`,
    `img = "data:image/png;base64,${r(B64, 2000)}"`,
    // exemplos reais da documentação de pacotes populares (achados varrendo node_modules)
    "const options = new URL('http://abc:xyz@example.com');",
    'new Redis("redis://:authpassword@127.0.0.1:6380/4");',
    'url: "redis://alice:foobared@awesome.redis.server:6380",',
    // nome de comando ou de campo com "secret"/"key" apontando para um arquivo (achado no package-lock de quem instala)
    '"cibertron-secrets": "dist/secrets-cli.js"',
    'private_key: "certs/server.key"',
    'const secretsFile = "config/secrets.prod.yaml";',
  ];
  for (const line of clean) assert.deepEqual(scanText(line).map((f) => f.name), [], line);
});

test('checksum errado ou JWT inválido não contam', () => {
  const key = wif(0x80, true);
  const broken = key.slice(0, -1) + (key.endsWith('a') ? 'b' : 'a');
  assert.equal(scanText(`v = "${broken}"`).length, 0);
  assert.equal(scanText(`v = "${key}"`).length, 1);
  assert.equal(scanText(`v = "eyJ${r(URL64, 20)}.eyJ${r(URL64, 20)}.${r(URL64, 30)}"`).length, 0);
});

test('cibertron-ignore suprime a linha (ou a seguinte)', () => {
  const v = SAMPLES[110]!();
  assert.equal(scanText(`t = "${v}"; // cibertron-ignore`).length, 0);
  assert.equal(scanText(`// cibertron-ignore: token de teste revogado\nt = "${v}";`).length, 0);
  assert.equal(scanText(`t = "${v}";`).length, 1);
});

test('linha e coluna corretas; o mesmo trecho não é contado duas vezes', () => {
  const v = SAMPLES[45]!();
  const [f] = scanText(`// config\n\nconst stripe = "${v}";`, 'cfg.ts');
  assert.equal(f!.line, 3);
  assert.equal(f!.column, 17);
  // atribuição genérica e Pagar.me também casariam: fica só a regra específica
  assert.equal(scanText(`const api_key = "${v}";`).length, 1);
  assert.equal(scanText(`const api_key = "${v}";`)[0]!.name, 'Stripe secreta produção');
});

test('desempenho: 1 MB de código comum em menos de 2 s', () => {
  const chunk = 'export function soma(a: number, b: number) { return a + b; } // comentário qualquer\n';
  const text = chunk.repeat(Math.ceil(1_000_000 / chunk.length)) + `${r(B64, 50_000)}\n${r(HEX, 50_000)}`;
  const t = performance.now();
  assert.equal(scanText(text).length, 0);
  assert.ok(performance.now() - t < 2_000, `${Math.round(performance.now() - t)} ms`);
});

test('documentação: a regra genérica de senha não vale, as de formato próprio sim', () => {
  const line = 'const senha = "Minha#Senha2024";'; // cibertron-ignore: exemplo de teste
  assert.equal(scanText(line, 'src/db.ts').length, 1);
  assert.equal(scanText(line, 'README.md').length, 0);
  assert.equal(scanText(`chave: ${SAMPLES[45]!()}`, 'README.md')[0]?.ids[0], 45);
  // arquivo de lock: idem (gerado por ferramenta), mas um token de formato próprio ainda é pego
  assert.equal(scanText(line, 'package-lock.json').length, 0);
  assert.equal(scanText(line, 'web/yarn.lock').length, 0);
  assert.equal(scanText(`"resolved": "${SAMPLES[45]!()}"`, 'package-lock.json')[0]?.ids[0], 45);
});
