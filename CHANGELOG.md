# Changelog

## 0.3.0 — 2026-12-22

### Mudou
- Código reorganizado em camadas: `core/`, `adapters/`, `detectors/`, `deception/`, `shared/`, `ai/`. O motor (antes 1.172 linhas num arquivo) agora só orquestra; atores e quarentenas, postura, pontuação, mapa do site, respostas, iscas, sincronização e relatório viraram módulos próprios. `shared` foi dividido em protocolo, envelope cifrado, replicador, adaptador Redis e hub em memória.
- A API pública não mudou: tudo que `cibertron` exportava continua exportado.

### Segurança
- ReDoS: 22 expressões regulares podiam ser forçadas a custo quadrático. As graves: o User-Agent (`Version/` seguido de 16 KB de dígitos gastava ~0,9 s por requisição) e a saída de modelo na IA embutida (`\r` e `\u2028` reiniciavam a busca). Também a análise de logs e várias regras do scanner (um arquivo montado travava o CI). Corrigidas para custo linear ou limitado; `scanText` não recorta mais a linha a cada candidato e para em 1.000 achados por arquivo.
- `npm run check:redos` (também no CI): confere todas as expressões regulares com o recheck e mede o pior caso no tamanho que o atacante controla em cada camada.
- `cibertron-secrets` podia executar programas definidos no `.git/config` do repositório analisado (`core.fsmonitor`, e verificador de assinatura com `log.showSignature`) ao varrer uma pasta recebida pronta. Agora toda chamada ao git anula essas configurações, e `--fetch-prs` se recusa a rodar se o repositório configura algo que executa no `git fetch` (liberável com `--trust-repo-config`). O nome do remote não pode mais virar opção do git.

### Corrigido
- `cibertron-secrets` acusava o `package-lock.json` de todo projeto que instala o cibertron (`"cibertron-secrets": "dist/secrets-cli.js"`). A regra genérica agora ignora valores que são caminho de arquivo e arquivos de lock; as regras de formato próprio continuam valendo neles.

### Novo
- Licença Apache-2.0.
- Alertas para SIEM (`cibertron/alerts`): `createAlerts` com três destinos, `jsonLinesSink`, `webhookSink` (lotes, novas tentativas, assinatura HMAC conferida por `verifyWebhookSignature`, formato Slack) e `syslogSink` (RFC 5424 por UDP, TCP com contagem de bytes e TLS), em JSON ou CEF. Cada evento ganha uma severidade (`EVENT_SEVERITY`) e os IPs podem sair truncados ou como HMAC (`ip: 'truncate' | 'hash'`). `onEvent` só enfileira, com fila limitada, e um destino com defeito não afeta os outros nem o escudo.
- Buscadores verificados (`verifiedBots`, ligado por padrão): Googlebot, Bingbot, Applebot, YandexBot e Baiduspider confirmados por DNS reverso passam sem limite de taxa, prova de trabalho, pontuação nem mundo falso. Quem finge ser buscador ganha pontos (`bot.spoofed`). `verifyBot` e `createBotVerifier` exportados.
- Opção `policy` e `createPolicy`: termos para robôs e agentes de IA que proíbem exploração, raspagem, automação indevida e treino de modelos. O escudo serve `robots.txt` (bloqueio por finalidade, armadilhas incluídas), `ai.txt`, `llms.txt`, `/.well-known/tdmrep.json`, `/.well-known/security.txt` e `/ai-terms.{txt,html}`, e acrescenta `TDM-Reservation`, `X-Robots-Tag` e `Link` às respostas. Buscadores continuam liberados.
- Decisão `action: 'serve'` para os arquivos dos termos.
- `cibertron-secrets` (e `cibertron/scanner`): procura 266 formatos de credencial fora do `.env` no código atual e, com `--history`, em todo o histórico do git (todas as branches, tags, remotos, reflog e mensagens de commit; `--fetch-prs` inclui PRs do GitHub e MRs do GitLab). Confere `.env` fora do `.gitignore`, commitado no passado ou sem `.dockerignore`.
- Entradas `cibertron/redis` (estado compartilhado), `cibertron/alerts` e `cibertron/ai` (proteção da IA embutida, sem o escudo HTTP).
- `createMaze` exportado.
- Lint (Biome), verificação de arquitetura (camadas e ciclos), cobertura e CI.

## 0.2.0
- Labirinto, estado compartilhado com Redis protegido, atacante cuidadoso, volume anômalo, atacante adaptativo.
