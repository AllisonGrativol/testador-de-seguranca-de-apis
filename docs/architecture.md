# Arquitetura — Testador de Segurança de APIs

## Visão geral

Kit educacional para testar autenticação, limites de requisição e
autorização em APIs de laboratório. MVP funcional em um único arquivo
`src/main.py`, somente biblioteca padrão do Python 3.10+ (testado em
2026-12-17).

## Componentes

- **Entrada e validação**: `argparse` em português; `validar_url_base()`
  aceita só o domínio (assume `https://`), exige http/https e rejeita
  credenciais embutidas; `validar_endpoint()` exige caminho começando
  com `/`.
- **Trava ética**: sem `--simular`, nenhuma requisição sai antes de
  `--autorizado` ou da confirmação interativa digitando `AUTORIZADO`. Sem
  terminal e sem a flag, a ferramenta recusa com código de saída 2.
- **Coleta mínima e inofensiva**: exatamente três requisições — `GET /`,
  `GET <endpoint-protegido>` sem credencial e `OPTIONS /`.
  `requisitar_real()` tem trava dura de método (só GET/OPTIONS; qualquer
  outro levanta erro antes de tocar na rede), usa `urllib` com timeout e
  descarta o corpo. `requisitar_simulado()` devolve respostas fictícias
  locais com acertos e problemas de propósito. A função de requisição é
  injetada em `executar_checagens()`, o que permite testar com mocks e
  com servidor local efêmero.
- **Núcleo de regras**: 6 checagens com pesos somando 100 (autenticação
  exigida 25, CORS 20, cabeçalhos de segurança 20, vazamento de versão
  15, rate limit anunciado 10, métodos declarados no OPTIONS 10), cada
  uma com status (ok/atenção/falha/info), detalhe e recomendação em
  português.
- **Saída**: `formatar()` gera texto legível ou JSON estruturado
  (incluindo a lista das requisições feitas e seus status); `--saida`
  grava em arquivo.

## Fluxo

```text
URL base + endpoint protegido -> validação -> autorização?
  -> GET / + GET protegido sem credencial + OPTIONS / (ou simulação)
  -> 6 checagens -> nota/conceito + recomendações -> texto/JSON (+ arquivo)
```

## Limites

Sinais de configuração apenas: sem credenciais, sem payloads, sem teste
de autorização entre usuários ou de força real do rate limit. Ver
"Limites honestos" no README.

## Princípios

- Menor fluxo completo, testável sem rede externa.
- Falhar de forma segura: na dúvida sobre autorização, não requisitar;
  método fora de GET/OPTIONS é impossível por construção.
- Nenhuma credencial enviada ou coletada; nada é enviado a terceiros.
