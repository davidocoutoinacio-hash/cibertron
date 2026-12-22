# Segurança

O cibertron é uma biblioteca de defesa. Uma falha nela pode deixar desprotegido quem a usa, por isso trate qualquer vulnerabilidade com discrição.

## Como reportar

**Não abra uma issue pública.** Use o reporte privado do GitHub: aba **Security** deste repositório → **Report a vulnerability**.

Inclua:
- a versão ou o commit afetado;
- o que acontece e o impacto (por exemplo: contornar a quarentena, travar o servidor com uma entrada, vazar um segredo no log);
- como reproduzir, com o mínimo necessário.

Você recebe uma resposta assim que possível. A correção sai antes da divulgação, e quem reportou recebe o crédito, se quiser.

## O que está no escopo

- Contornar a detecção, a quarentena, as iscas ou a verificação de buscadores de um jeito que a documentação não admite como limite conhecido.
- Entrada que trava ou derruba a aplicação protegida, por exemplo expressão regular lenta (ReDoS) ou consumo de memória sem limite.
- Vazamento de segredo, de isca ou de dado pessoal em evento, log ou resposta.
- Falhas no estado compartilhado (Redis): forjar, repetir ou ler mensagens de outra instância.
- `cibertron-secrets` mostrando um segredo inteiro, ou executando algo do repositório analisado.

## Fora do escopo

- O que está em **Limites conhecidos**, no README.
- Atacante que se comporta exatamente como um usuário comum, abaixo do ritmo normal do site.
- Ataques que dependem de acesso ao servidor, à configuração ou ao `secret`.
