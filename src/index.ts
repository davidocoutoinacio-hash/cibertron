// Escudo HTTP: detecção, rastreamento e neutralização de agentes atacantes
export * from './core/engine.ts';
export * from './core/events.ts';
export * from './adapters/http.ts';
export * from './adapters/fetch.ts';

// Detectores (usáveis sozinhos)
export * from './detectors/scan.ts';
export * from './detectors/fingerprint.ts';
export * from './detectors/anomaly.ts';
export * from './detectors/exploit.ts';
export * from './detectors/volume.ts';
export * from './detectors/bots.ts';

// Enganação: iscas, labirinto, prova de trabalho
export * from './deception/honeytokens.ts';
export * from './deception/maze.ts';
export * from './deception/challenge.ts';

// Termos para robôs e agentes de IA (robots.txt, ai.txt, llms.txt, tdmrep.json, security.txt)
export * from './policy/index.ts';

// Alertas para SIEM: JSON por linha, webhook e syslog (também em `cibertron/alerts`)
export * from './alerts/index.ts';

// Estado compartilhado entre instâncias (também em `cibertron/redis`)
export * from './shared/index.ts';

// Proteção da IA embutida (também em `cibertron/ai`)
export * from './ai/index.ts';
