import { emit, type EventSink } from '../core/events.ts';

// biome-ignore lint/suspicious/noExplicitAny: padrão permissivo; cada ferramenta tipa os próprios argumentos
export interface ToolSpec<A = any, R = unknown> {
  /** Valide e devolva os argumentos; lance erro para rejeitar. Obrigatório. */
  parse(args: unknown): A;
  run(args: A): R | Promise<R>;
  /**
   * Altera estado (escreve, apaga, paga, executa). Padrão: true.
   * Declare `false` só para leitura pura: na dúvida, a ferramenta é tratada como perigosa.
   */
  changesState?: boolean;
  /**
   * Consegue enviar dados para fora (e-mail, HTTP, mensagem, busca em serviço externo).
   * Padrão: true. Uma busca que envia a consulta a terceiros ENVIA dados.
   */
  sendsData?: boolean;
  /** A saída pode conter texto de terceiros. Padrão: true. */
  returnsUntrusted?: boolean;
  /** Sempre exige aprovação humana. */
  alwaysApprove?: boolean;
}

export interface ApprovalRequest {
  tool: string;
  args: unknown;
  reason: string;
}

export interface FirewallOptions {
  tools: Record<string, ToolSpec>;
  /** Sem esta função, tudo que exigiria aprovação é negado. */
  approve?: (request: ApprovalRequest) => boolean | Promise<boolean>;
  maxCalls?: number;
  onEvent?: EventSink;
}

export class ToolDenied extends Error {
  override name = 'ToolDenied';
}

/**
 * Coloca os limites FORA do modelo: mesmo que um prompt injection o convença,
 * a chamada precisa passar por aqui. Crie uma sessão por conversa ou tarefa e
 * reutilize-a enquanto o contexto do modelo for o mesmo.
 */
export function createToolSession(options: FirewallOptions) {
  const { tools, approve, maxCalls = 25, onEvent } = options;
  let calls = 0;
  let tainted = false;

  const deny = (tool: string, reason: string): never => {
    emit(onEvent, 'tool.denied', { tool: tool.slice(0, 64), reason });
    throw new ToolDenied(reason);
  };

  return {
    /** Chame quando conteúdo externo entrar no contexto por fora das ferramentas. */
    markUntrusted() {
      tainted = true;
    },
    get tainted() {
      return tainted;
    },
    async call(name: string, rawArgs: unknown): Promise<unknown> {
      if (++calls > maxCalls) deny(name, 'limite de chamadas da sessão');
      const spec = Object.hasOwn(tools, name) ? tools[name]! : deny(name, 'ferramenta não registrada');

      let args: unknown;
      try {
        // cópia: quem chamou não consegue trocar os argumentos depois da aprovação
        args = structuredClone(spec.parse(rawArgs));
      } catch {
        deny(name, 'argumentos inválidos');
      }

      const reason = spec.alwaysApprove
        ? 'ferramenta sensível'
        : tainted && (spec.changesState !== false || spec.sendsData !== false)
          ? 'ação com efeito após conteúdo não confiável'
          : undefined;

      if (reason) {
        const ok = await approve?.({ tool: name, args: structuredClone(args), reason });
        if (ok !== true) deny(name, `não aprovada: ${reason}`);
      }

      // marca antes de executar: até uma mensagem de erro pode trazer texto de terceiros
      if (spec.returnsUntrusted !== false) tainted = true;
      emit(onEvent, 'tool.allowed', { tool: name });
      return spec.run(args);
    },
  };
}
