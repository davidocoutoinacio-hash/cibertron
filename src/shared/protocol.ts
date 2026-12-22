import { num, str } from './guards.ts';

/**
 * Estado compartilhado entre instâncias (vários processos, servidores ou containers).
 *
 * O escudo NÃO consulta o Redis a cada requisição: isso acrescentaria latência e faria do Redis
 * um ponto de falha. Cada instância decide sozinha, em memória, e as instâncias trocam FATOS:
 * pontos de suspeita, quarentenas, ligações entre IPs, iscas emitidas, alertas. As mensagens saem
 * em lote a cada `flushMs` (padrão 200 ms) por pub/sub, e os fatos duradouros (quarentenas,
 * ligações, iscas) também ficam gravados num hash, para instâncias novas ou reiniciadas.
 *
 * Tudo que vai para o Redis é CIFRADO e autenticado (AES-256-GCM, chave derivada do `secret`):
 * quem lê o Redis não vê IPs, contas nem iscas, e quem escreve nele sem o segredo não consegue
 * colocar ninguém em quarentena nem liberar um atacante. Os nomes dos campos gravados são
 * pseudônimos (HMAC). Mensagens repetidas (replay) e antigas são descartadas; registros que não
 * decifram são apagados.
 *
 * Se o Redis cair, o escudo continua funcionando em memória e avisa com `shared.error`.
 */
export interface SharedStore {
  /** Publica para todas as instâncias (inclusive a própria, que ignora as suas). */
  publish(message: string): Promise<unknown>;
  /** Assina as mensagens das outras instâncias. */
  subscribe(onMessage: (message: string) => void): Promise<unknown>;
  /** Grava um fato duradouro. */
  save(field: string, value: string): Promise<unknown>;
  /** Lê todos os fatos duradouros. */
  load(): Promise<Array<[string, string]>>;
  /** Apaga fatos (expirados ou revogados). */
  remove(fields: string[]): Promise<unknown>;
  close?(): Promise<unknown>;
  /** Problemas de segurança da conexão (ex.: sem senha, sem TLS). Vazio = ok. */
  security?(): string[];
}

/** Operação replicada. Campos curtos: vão pela rede em lote. */
export type SharedOp =
  | { k: 'sig'; c: string; p: number }
  | { k: 'grp'; g: string; p: number }
  | { k: 'gc'; g: string; c: string }
  | { k: 'gp'; h: number; c: string }
  | { k: 'miss'; h: number; c: string }
  | { k: 'vol'; id: string; o: number; i: number }
  | { k: 'ide'; id: string; u: string }
  | { k: 'q'; c: string; r: string; ce: boolean; s: 'all' | 'cross-site'; st: boolean; u: number }
  | { k: 'qa'; id: string; r: string; u: number }
  | { k: 'rel'; c: string; u: number }
  | { k: 'rela'; id: string; u: number }
  | { k: 'link'; a: string; b: string; u: number }
  | { k: 'lock'; u: number }
  | { k: 'chal'; u: number }
  | { k: 'ai'; c: string; u: number }
  | { k: 'tok'; id: string; kind: string; c: string; path: string; at: number; u: number }
  | { k: 'tu'; id: string; c: string; u: number }
  | { k: 'pt'; t: string; pub: boolean; u: number }
  | { k: 'pp'; p: string; u: number };


/** Confere a forma da operação (mensagem assinada, mas confiar não custa validar). */
export function validOp(op: unknown): op is SharedOp {
  if (!op || typeof op !== 'object') return false;
  const o = op as Record<string, unknown>;
  switch (o.k) {
    case 'sig': return str(o.c) && num(o.p);
    case 'grp': return str(o.g, 512) && num(o.p);
    case 'gc': return str(o.g, 512) && str(o.c);
    case 'gp': case 'miss': return num(o.h) && str(o.c);
    case 'vol': return str(o.id) && num(o.o) && num(o.i);
    case 'ide': return str(o.id) && str(o.u, 2_048);
    case 'q': return str(o.c) && typeof o.r === 'string' && typeof o.ce === 'boolean'
      && (o.s === 'all' || o.s === 'cross-site') && typeof o.st === 'boolean' && num(o.u);
    case 'qa': return str(o.id) && typeof o.r === 'string' && num(o.u);
    case 'rel': return str(o.c) && num(o.u);
    case 'rela': return str(o.id) && num(o.u);
    case 'link': return str(o.a) && str(o.b) && num(o.u);
    case 'lock': case 'chal': return num(o.u);
    case 'ai': return str(o.c) && num(o.u);
    case 'tok': return str(o.id, 128) && str(o.kind, 16) && str(o.c) && typeof o.path === 'string' && num(o.at) && num(o.u);
    case 'tu': return str(o.id, 128) && str(o.c) && num(o.u);
    case 'pt': return str(o.t, 512) && typeof o.pub === 'boolean' && num(o.u);
    case 'pp': return str(o.p, 512) && num(o.u);
    default: return false;
  }
}
