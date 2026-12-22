/** Evento de segurança. Nunca carrega o conteúdo inspecionado, para não vazar dados em log. */
export interface SecurityEvent {
  type: string;
  detail: Record<string, string | number | boolean>;
  at: number;
}

export type EventSink = (event: SecurityEvent) => void;

export function emit(sink: EventSink | undefined, type: string, detail: SecurityEvent['detail']): void {
  try {
    sink?.({ type, detail, at: Date.now() });
  } catch {
    // uma falha no log não pode alterar a decisão de segurança
  }
}
