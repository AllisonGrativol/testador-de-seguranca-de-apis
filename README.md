# Testador de Segurança de APIs

![Testador de Segurança de APIs](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Testador de Segurança de APIs" width="120"></p>

Kit educacional para testar autenticação, limites de requisição e autorização em APIs de laboratório.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 16 testes automatizados passando, modo de simulação offline e trava de autorização antes de qualquer requisição real.

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva** de cibersegurança, feita para você conferir a configuração de segurança das **suas próprias** APIs ou de um **laboratório local**. Use **somente** em APIs suas ou com **autorização expressa e documentada** do responsável. Testar APIs de terceiros sem permissão pode violar termos de uso e a legislação aplicável — e não é o objetivo deste projeto.

A ferramenta reforça isso no código e no desenho: requisições reais só acontecem com a flag `--autorizado` (ou confirmação interativa digitando `AUTORIZADO`); são apenas **três requisições inofensivas** — `GET` na base, `GET` **sem credencial** no endpoint protegido que você declara e `OPTIONS` na base. Nada de força bruta, payloads de exploração, bypass ou coleta de credenciais: nenhuma credencial é enviada e métodos além de GET/OPTIONS são recusados pelo próprio código. Para estudar sem tocar na rede, use `--simular`.

## O que ela faz

- **Autenticação exigida**: o endpoint protegido declarado (`--endpoint-protegido`, padrão `/perfil`) barra quem não apresenta credencial, retornando 401/403? Se retornar 200, é falha grave no relatório.
- **CORS**: detecta `Access-Control-Allow-Origin: *` (atenção) e o caso grave `*` junto com `Allow-Credentials: true` (falha).
- **Cabeçalhos de segurança**: HSTS, `X-Content-Type-Options: nosniff`, Referrer-Policy e Permissions-Policy/`Cache-Control: no-store`.
- **Vazamento de versão**: `Server` com número de versão e `X-Powered-By` expostos.
- **Rate limit**: presença de cabeçalhos `RateLimit-*`/`X-RateLimit-*`/`Retry-After` anunciando limite de requisições.
- **Métodos declarados**: lê o anúncio do `OPTIONS` (`Allow`/`Access-Control-Allow-Methods`) e avisa se métodos de escrita/exclusão são declarados — sem executar nenhum deles.
- Gera **nota de 0 a 100 com conceito (A–F)** e **recomendações** em português. Saída em **texto** ou **JSON** (`--formato`), salvável com `--saida`.
- Modo **`--simular` / `--offline`**: nenhuma requisição; usa respostas fictícias locais com acertos e problemas de propósito.

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/testador-de-seguranca-de-apis.git
cd testador-de-seguranca-de-apis
python3 src/main.py --help
```

## Uso

### 1. Simulação offline (sem rede, para estudar)

```bash
python3 src/main.py --simular
```

Saída real:

```text
[SIMULAÇÃO — respostas fictícias locais, nenhuma requisição foi feita]
API testada: https://api.exemplo.com.br
Endpoint protegido declarado: /perfil
Requisições feitas (só GET/OPTIONS, sem credencial):
  GET / -> 200
  GET /perfil -> 401
  OPTIONS / -> 204
Nota de segurança: 52/100 (conceito D)

Checagens:
  ✅ Autenticação exigida (25/25): GET /perfil sem credencial retornou 401 (barrado, como esperado).
  ⚠️  CORS (8/20): Access-Control-Allow-Origin: * — qualquer site pode ler as respostas desta API no navegador.
  ⚠️  Cabeçalhos de segurança (5/20): Presentes: X-Content-Type-Options: nosniff. Faltando: Strict-Transport-Security (HSTS), Referrer-Policy, Permissions-Policy ou Cache-Control: no-store.
  ❌ Vazamento de versão (0/15): A resposta anuncia tecnologia/versão: Server: ServidorFicticio/1.2.3; X-Powered-By: FrameworkFicticio 4.5.
  ✅ Rate limit (cabeçalhos) (10/10): Cabeçalhos de limite presentes: x-ratelimit-limit.
  ⚠️  Métodos declarados (OPTIONS) (4/10): OPTIONS declara DELETE, GET, OPTIONS, POST — inclui DELETE (apenas lido do anúncio; nada foi executado).

Recomendações:
  1. Se a API não é pública, restrinja o CORS às suas próprias origens (front-end oficial).
  2. Adicione os cabeçalhos que faltam nas respostas da API (HSTS só com HTTPS garantido; Cache-Control: no-store em respostas com dados sensíveis).
  3. Remova X-Powered-By e deixe o Server genérico (sem número de versão) para não facilitar a escolha de ataques conhecidos.
  4. Garanta que métodos de escrita/exclusão exigem autenticação e autorização fortes, e não os anuncie onde não forem necessários.
```

### 2. Testar a sua API (requisições reais, com autorização)

```bash
python3 src/main.py https://api.meusite.com.br --autorizado --endpoint-protegido /perfil
# laboratório local também funciona:
python3 src/main.py http://localhost:8000 --autorizado --endpoint-protegido /usuarios/me
```

Sem `--autorizado` (e fora de um terminal interativo), a ferramenta recusa:

```text
Recusado: requisições reais exigem a flag --autorizado.
USO ÉTICO: esta ferramenta é educacional e defensiva. Use SOMENTE em APIs suas, de laboratório local ou com autorização expressa e documentada do responsável. Não teste APIs de terceiros sem permissão.
Se você tem autorização, rode de novo com --autorizado. Para apenas estudar/demonstrar sem rede, use --simular.
```

### 3. Saída em JSON e salvando em arquivo

```bash
python3 src/main.py https://api.meusite.com.br --autorizado --formato json --saida relatorio.json
python3 src/main.py --simular --formato json
```

## Testes

16 testes com `unittest` (biblioteca padrão), **sem rede externa** — mocks, modo simulado e um servidor local efêmero em `127.0.0.1` exercitando o caminho real autorizado de ponta a ponta, incluindo a recusa sem autorização e a trava que só permite GET/OPTIONS:

```bash
python3 -m unittest discover -s tests -v
# Ran 16 tests ... OK
```

## Limites honestos

- São **sinais defensivos de configuração**, não um teste de invasão: não valida token, não testa autorização entre usuários (IDOR), injeção, lógica de negócio nem força do rate limit de verdade (só lê os cabeçalhos anunciados — ausência de cabeçalho não prova ausência de limite).
- Só observa **um** endpoint protegido, o que você declarar; se declarar o caminho errado, a checagem de autenticação perde o sentido (o relatório avisa quando o status não é 200/401/403).
- A nota é um **guia educacional** com pesos do projeto, não certificação: CORS `*` pode ser correto numa API pública, por exemplo.
- Não envia credenciais de propósito — então não diz nada sobre o comportamento autenticado da API.
- A trava `--autorizado` é uma confirmação de responsabilidade, não uma verificação legal: quem usa responde pelo uso.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI completa (biblioteca padrão)
├── tests/test_main.py   # 16 testes, sem rede externa
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional
- [x] Implementar o núcleo com testes
- [x] Adicionar exemplo reproduzível de uso (modo `--simular`)
- [x] Revisar segurança, privacidade e limites (trava de autorização)
- [ ] Declarar vários endpoints protegidos de uma vez
- [ ] Comparar dois relatórios para ver evolução da nota

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Testador de Segurança de APIs.

Repositório: https://github.com/AllisonGrativol/testador-de-seguranca-de-apis
O que ela é: Kit educacional para testar autenticação, limites de requisição e autorização em APIs de laboratório.
Topics do projeto: python, cybersecurity, api-security, pentest, lab, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
