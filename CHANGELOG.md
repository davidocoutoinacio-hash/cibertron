# Changelog

## Não publicado

### Mudou
- Código reorganizado em camadas: `core/`, `adapters/`, `detectors/`, `deception/`, `shared/`, `ai/`. O motor (antes 1.172 linhas num arquivo) agora só orquestra; atores e quarentenas, postura, pontuação, mapa do site, respostas, iscas, sincronização e relatório viraram módulos próprios. `shared` foi dividido em protocolo, envelope cifrado, replicador, adaptador Redis e hub em memória.
- A API pública não mudou: tudo que `cibertron` exportava continua exportado.

### Novo
- Entradas `cibertron/redis` (estado compartilhado) e `cibertron/ai` (proteção da IA embutida, sem o escudo HTTP).
- `createMaze` exportado.
- Lint (Biome), verificação de arquitetura (camadas e ciclos), cobertura e CI.

## 0.2.0
- Labirinto, estado compartilhado com Redis protegido, atacante cuidadoso, volume anômalo, atacante adaptativo.
