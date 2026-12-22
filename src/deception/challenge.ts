import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/**
 * Prova de trabalho (proof of work) para impor CUSTO ou IDENTIDADE ao atacante cuidadoso.
 *
 * Ativa sob anomalia (ou sempre), só para caminhos que o site ainda não serviu publicamente.
 * O navegador resolve uma conta SHA-256 (~1 s) e recebe um passe ligado à rede do cliente.
 * O atacante que troca de IP a cada requisição tem duas saídas, e as duas o prejudicam:
 * - reaproveita o passe em outro IP: os IPs ficam ligados ao mesmo ator (a rotação deixa de esconder);
 * - não reaproveita: paga a conta de novo a cada IP (custo e tempo multiplicados).
 * E, enquanto não resolve, todo caminho desconhecido responde igual: não dá para saber o que existe.
 *
 * Sem estado no servidor: desafio e passe são assinados com HMAC. Exige JavaScript; a página
 * explica isso a quem estiver sem.
 */

/** Primeira palavra de 32 bits do SHA-256 de uma string ASCII. Roda no navegador (sem dependências). */
export const POW_SOLVER = `function cbtSha256w0(msg){
var K=cbtSha256w0.K,H0=cbtSha256w0.H,i,t;
if(!K){K=[];H0=[];var n=0,p=2;while(n<64){var prime=true;for(var d=2;d*d<=p;d++){if(p%d===0){prime=false;break}}
if(prime){if(n<8)H0[n]=(Math.pow(p,1/2)*4294967296)|0;K[n]=(Math.pow(p,1/3)*4294967296)|0;n++}p++}
cbtSha256w0.K=K;cbtSha256w0.H=H0}
var bytes=[];for(i=0;i<msg.length;i++)bytes.push(msg.charCodeAt(i)&255);
var bitLen=bytes.length*8;bytes.push(128);while(bytes.length%64!==56)bytes.push(0);
for(i=7;i>=0;i--)bytes.push(i>=4?0:(bitLen>>>(i*8))&255);
function rotr(x,k){return(x>>>k)|(x<<(32-k))}
var H=H0.slice(),w=new Array(64);
for(var off=0;off<bytes.length;off+=64){
for(t=0;t<16;t++)w[t]=(bytes[off+4*t]<<24)|(bytes[off+4*t+1]<<16)|(bytes[off+4*t+2]<<8)|bytes[off+4*t+3];
for(t=16;t<64;t++){var x=w[t-15],y=w[t-2];w[t]=(w[t-16]+(rotr(x,7)^rotr(x,18)^(x>>>3))+w[t-7]+(rotr(y,17)^rotr(y,19)^(y>>>10)))|0}
var a=H[0],b=H[1],c=H[2],dd=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
for(t=0;t<64;t++){var t1=(h+(rotr(e,6)^rotr(e,11)^rotr(e,25))+((e&f)^(~e&g))+K[t]+w[t])|0;
var t2=((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))|0;h=g;g=f;f=e;e=(dd+t1)|0;dd=c;c=b;b=a;a=(t1+t2)|0}
H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+dd)|0;H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0}
return H[0]>>>0}`;

export interface ChallengeOptions {
  secret: string;
  /** Bits zero exigidos. 18 ≈ 260 mil hashes (≈1 s num navegador). Padrão 18. */
  difficulty?: number;
  /** Validade do passe. Padrão 1 h. */
  passMs?: number;
  now?: () => number;
}

export interface ChallengeResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const COOKIE = '__cbt';
const BUCKET_MS = 10 * 60_000;

const json = (value: unknown) => JSON.stringify(value).replace(/</g, '\\u003c');

/** Caminho de retorno seguro: só relativo ao próprio site (evita redirecionamento aberto). */
const safeReturn = (r: string | null) => (r && /^\/(?![/\\])/.test(r) && r.length < 2_000 ? r : '/');

export function createChallenge(options: ChallengeOptions) {
  const { secret, difficulty = 18, passMs = 60 * 60_000, now = Date.now } = options;
  const mac = (data: string) => createHmac('sha256', secret).update(data).digest('base64url').slice(0, 22);
  const same = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
  const verifyPath = `/__c-${createHmac('sha256', secret).update('challenge-path').digest('hex').slice(0, 8)}/verify`;

  function challengeFor(net: string, bits: number): string {
    const bucket = Math.floor(now() / BUCKET_MS);
    return `${bucket}.${bits}.${mac(`pow:${net}:${bucket}:${bits}`)}`;
  }

  /** Valida o desafio para esta rede; devolve os bits exigidos. */
  function challengeBits(c: string, net: string): number | undefined {
    const [bucketText = '', bitsText = '', signature = ''] = c.split('.');
    const bucket = Number(bucketText);
    const bits = Number(bitsText);
    const current = Math.floor(now() / BUCKET_MS);
    if (!Number.isInteger(bucket) || !Number.isInteger(bits) || bits < difficulty || bits > 30) return undefined;
    if (bucket !== current && bucket !== current - 1) return undefined;
    return same(mac(`pow:${net}:${bucket}:${bits}`), signature) ? bits : undefined;
  }

  function solved(c: string, nonce: string, bits: number): boolean {
    if (!/^\d{1,12}$/.test(nonce)) return false;
    const digest = createHash('sha256').update(`${c}:${nonce}`).digest();
    return Math.clz32(digest.readUInt32BE(0)) >= bits;
  }

  /** Passe válido no cookie: devolve a rede para a qual foi emitido. */
  function readPass(cookieHeader: string | undefined): { net: string; id: string } | undefined {
    const raw = /(?:^|;\s*)__cbt=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]{22})(?:;|$)/.exec(cookieHeader ?? '')?.[1];
    if (!raw) return undefined;
    const [body = '', signature = ''] = raw.split('.');
    const text = Buffer.from(body, 'base64url').toString('utf8');
    if (!same(mac(`pass:${text}`), signature)) return undefined;
    const [net = '', exp = '', id = ''] = text.split('|');
    return Number(exp) > now() ? { net, id } : undefined;
  }

  function passCookie(net: string, secure: boolean): string {
    const text = `${net}|${now() + passMs}|${randomBytes(6).toString('base64url')}`;
    const value = `${Buffer.from(text).toString('base64url')}.${mac(`pass:${text}`)}`;
    return `${COOKIE}=${value}; Path=/; Max-Age=${Math.floor(passMs / 1000)}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
  }

  /** Resposta que exige a prova. Mesma resposta para caminho que existe e que não existe. */
  function page(net: string, url: string, wantsHtml: boolean, bits = difficulty): ChallengeResponse {
    const c = challengeFor(net, bits);
    const headers = { 'cache-control': 'no-store', 'x-robots-tag': 'noindex' };
    if (!wantsHtml) {
      return {
        status: 403,
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify({
          error: 'challenge_required',
          challenge: c,
          difficulty: bits,
          // biome-ignore lint/suspicious/noTemplateCurlyInString: descrição literal do algoritmo para o cliente
          algorithm: 'encontre nonce (inteiro) tal que sha256(`${challenge}:${nonce}`) comece com `difficulty` bits zero',
          verify: `${verifyPath}?c=${encodeURIComponent(c)}&n={nonce}&r=${encodeURIComponent(safeReturn(url))}`,
        }),
      };
    }
    const nonce = randomBytes(12).toString('base64');
    const script = `${POW_SOLVER}
(function(){var c=${json(c)},b=${bits},v=${json(verifyPath)},r=${json(safeReturn(url))},n=0;
function step(){for(var k=0;k<20000;k++,n++){if(Math.clz32(cbtSha256w0(c+':'+n))>=b){
location.replace(v+'?c='+encodeURIComponent(c)+'&n='+n+'&r='+encodeURIComponent(r));return}}setTimeout(step,0)}step()})();`;
    return {
      status: 403,
      headers: {
        ...headers,
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`,
      },
      body: [
        '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="robots" content="noindex">',
        '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Verificando…</title></head>',
        '<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem">',
        '<p>Verificando seu navegador. Isso leva alguns segundos.</p>',
        '<noscript><p>Para continuar, ative o JavaScript.</p></noscript>',
        `<script nonce="${nonce}">${script}</script>`,
        '</body></html>',
      ].join('\n'),
    };
  }

  /** Confere a prova. Se resolvida, devolve o redirecionamento com o passe. */
  function verify(net: string, url: string, secure: boolean): ChallengeResponse | undefined {
    const query = new URLSearchParams(url.slice(url.indexOf('?') + 1));
    const c = query.get('c') ?? '';
    const bits = challengeBits(c, net);
    if (bits === undefined || !solved(c, query.get('n') ?? '', bits)) return undefined;
    return {
      status: 302,
      headers: { location: safeReturn(query.get('r')), 'set-cookie': passCookie(net, secure), 'cache-control': 'no-store' },
      body: '',
    };
  }

  return { verifyPath, page, verify, readPass, challengeFor, solved };
}

export type Challenge = ReturnType<typeof createChallenge>;
