#!/usr/bin/env python3
"""Testador de Segurança de APIs — ferramenta educacional e defensiva.

Faz apenas três requisições inofensivas (GET na base, GET sem credencial em
um endpoint protegido que VOCÊ declara, e OPTIONS na base) contra uma API
sua/de laboratório e checa sinais defensivos: o endpoint protegido exige
autenticação (401/403)? O CORS está permissivo demais? Há cabeçalhos de
segurança? A resposta vaza versão de servidor? Há cabeçalhos de rate limit?
O OPTIONS declara métodos perigosos? Gera nota de 0 a 100 com recomendações.

USO ÉTICO OBRIGATÓRIO: use somente em APIs suas, de laboratório local ou com
autorização expressa e documentada. Qualquer requisição real exige a flag
``--autorizado`` (ou confirmação interativa digitando AUTORIZADO). O modo
``--simular`` não usa rede: usa respostas fictícias locais. Nada de força
bruta, payloads de exploração, bypass ou coleta de credenciais — nenhuma
credencial é enviada, e só métodos GET/OPTIONS são usados.

Somente biblioteca padrão do Python 3.10+. Nenhuma dependência externa.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

AVISO_ETICO = (
    "USO ÉTICO: esta ferramenta é educacional e defensiva. Use SOMENTE em "
    "APIs suas, de laboratório local ou com autorização expressa e "
    "documentada do responsável. Não teste APIs de terceiros sem permissão."
)

URL_SIMULACAO_PADRAO = "https://api.exemplo.com.br"
ENDPOINT_PROTEGIDO_PADRAO = "/perfil"
LIMITE_CORPO_BYTES = 64 * 1024  # o corpo quase não importa; não baixar tudo
METODOS_PERMITIDOS = ("GET", "OPTIONS")  # trava dura: nada além disso


def validar_url_base(url: str) -> str:
    """Normaliza e valida a URL base da API. ValueError se inválida.

    Aceita só o domínio (assume https://). Rejeita esquemas diferentes de
    http/https e credenciais embutidas na URL.
    """
    texto = url.strip()
    if not texto or any(c.isspace() for c in texto):
        raise ValueError(
            f"URL inválida: {url!r}. Exemplo válido: https://api.meusite.com.br")
    if "://" not in texto:
        texto = "https://" + texto
    partes = urllib.parse.urlparse(texto)
    if partes.scheme not in ("http", "https"):
        raise ValueError(
            f"esquema não suportado: {partes.scheme!r}. Use http:// ou https://.")
    if partes.username or partes.password:
        raise ValueError(
            "URL com usuário/senha embutidos não é aceita; esta ferramenta "
            "não envia credenciais.")
    if not partes.hostname or ("." not in partes.hostname
                               and partes.hostname != "localhost"):
        raise ValueError(
            f"URL inválida: {url!r}. Exemplo válido: https://api.meusite.com.br")
    return texto.rstrip("/")


def validar_endpoint(endpoint: str) -> str:
    """Valida o caminho do endpoint protegido (ex.: /perfil)."""
    texto = endpoint.strip()
    if not texto.startswith("/") or "://" in texto or any(c.isspace() for c in texto):
        raise ValueError(
            f"endpoint inválido: {endpoint!r}. Informe só o caminho, "
            "começando com '/', ex.: /perfil")
    return texto


def _cabecalhos_para_dict(pares) -> dict[str, list[str]]:
    resultado: dict[str, list[str]] = {}
    for nome, valor in pares:
        resultado.setdefault(nome.lower(), []).append(valor.strip())
    return resultado


def requisitar_real(metodo: str, url: str, timeout: float = 10.0) -> dict:
    """Faz uma requisição GET ou OPTIONS (só isso) e devolve status/cabeçalhos.

    Status de erro HTTP (401, 403, 404...) é resultado válido aqui — é
    justamente o que queremos observar. Erro de rede vira RuntimeError.
    """
    if metodo not in METODOS_PERMITIDOS:  # trava dura, mesmo se chamado errado
        raise ValueError(f"método não permitido nesta ferramenta: {metodo!r} "
                         "(só GET e OPTIONS).")
    requisicao = urllib.request.Request(
        url,
        method=metodo,
        headers={
            "User-Agent": "testador-de-seguranca-de-apis (educacional)",
            "Accept": "application/json",
            # Propositalmente SEM Authorization: queremos ver se a API
            # barra quem não apresenta credencial.
        },
    )
    try:
        with urllib.request.urlopen(requisicao, timeout=timeout) as resposta:
            resposta.read(LIMITE_CORPO_BYTES)  # drena e descarta o corpo
            return {
                "status": resposta.status,
                "cabecalhos": _cabecalhos_para_dict(resposta.headers.items()),
            }
    except urllib.error.HTTPError as erro:
        return {
            "status": erro.code,
            "cabecalhos": _cabecalhos_para_dict(erro.headers.items())
            if erro.headers else {},
        }
    except (urllib.error.URLError, TimeoutError, OSError) as erro:
        raise RuntimeError(
            f"não foi possível acessar {url}: {erro}. Verifique a URL, sua "
            "conexão e se a API está no ar."
        ) from erro


def requisitar_simulado(metodo: str, url: str, timeout: float = 10.0) -> dict:
    """Respostas fictícias locais (sem rede), com acertos e problemas.

    A API fictícia exige autenticação no endpoint protegido (bom) e anuncia
    rate limit (bom), mas tem CORS '*', vaza versão no Server/X-Powered-By,
    faltam cabeçalhos de segurança e o OPTIONS declara DELETE.
    """
    if metodo not in METODOS_PERMITIDOS:
        raise ValueError(f"método não permitido nesta ferramenta: {metodo!r} "
                         "(só GET e OPTIONS).")
    caminho = urllib.parse.urlparse(url).path or "/"
    base_cabecalhos = {
        "content-type": ["application/json"],
        "server": ["ServidorFicticio/1.2.3"],
        "x-powered-by": ["FrameworkFicticio 4.5"],
        "access-control-allow-origin": ["*"],
        "x-content-type-options": ["nosniff"],
        "x-ratelimit-limit": ["100"],
        "x-ratelimit-remaining": ["99"],
        # Ausentes de propósito: HSTS, Referrer-Policy, Permissions-Policy.
    }
    if metodo == "OPTIONS":
        cabecalhos = dict(base_cabecalhos)
        cabecalhos["allow"] = ["GET, POST, DELETE, OPTIONS"]
        cabecalhos["access-control-allow-methods"] = ["GET, POST, DELETE, OPTIONS"]
        return {"status": 204, "cabecalhos": cabecalhos}
    if caminho not in ("/", ""):
        # Endpoint protegido fictício: barra quem não tem credencial.
        cabecalhos = dict(base_cabecalhos)
        cabecalhos["www-authenticate"] = ['Bearer realm="api-ficticia"']
        return {"status": 401, "cabecalhos": cabecalhos}
    return {"status": 200, "cabecalhos": base_cabecalhos}


def _primeiro(cabecalhos: dict, nome: str) -> str | None:
    valores = cabecalhos.get(nome)
    return valores[0] if valores else None


def _checagem(nome, status, detalhe, recomendacao, pontos, maximo):
    return {
        "nome": nome,
        "status": status,  # ok | atencao | falha | info
        "detalhe": detalhe,
        "recomendacao": recomendacao,
        "pontos": pontos,
        "maximo": maximo,
    }


def executar_checagens(url_base: str, endpoint_protegido: str,
                       requisitar=requisitar_real, timeout: float = 10.0,
                       simulado: bool = False) -> dict:
    """Roda as 3 requisições inofensivas e aplica as regras defensivas."""
    resp_base = requisitar("GET", url_base + "/", timeout)
    resp_protegido = requisitar("GET", url_base + endpoint_protegido, timeout)
    resp_options = requisitar("OPTIONS", url_base + "/", timeout)

    cab = resp_base["cabecalhos"]
    checagens = []

    # 1) Autenticação no endpoint protegido (25)
    status_protegido = resp_protegido["status"]
    if status_protegido in (401, 403):
        checagens.append(_checagem(
            "Autenticação exigida", "ok",
            f"GET {endpoint_protegido} sem credencial retornou "
            f"{status_protegido} (barrado, como esperado).", None, 25, 25))
    elif status_protegido == 200:
        checagens.append(_checagem(
            "Autenticação exigida", "falha",
            f"GET {endpoint_protegido} sem credencial retornou 200 — o "
            "endpoint que deveria ser protegido respondeu sem autenticação.",
            "Exija autenticação (401/403 sem credencial) em todo endpoint "
            "com dados ou ações do usuário, e confira se o endpoint "
            "declarado é mesmo o protegido.", 0, 25))
    else:
        checagens.append(_checagem(
            "Autenticação exigida", "atencao",
            f"GET {endpoint_protegido} sem credencial retornou "
            f"{status_protegido}; não dá para confirmar a proteção.",
            "Confira se o caminho está certo; o esperado sem credencial é "
            "401 ou 403.", 10, 25))

    # 2) CORS (20)
    acao = _primeiro(cab, "access-control-allow-origin")
    credenciais = (_primeiro(cab, "access-control-allow-credentials") or "").lower() == "true"
    if acao == "*" and credenciais:
        checagens.append(_checagem(
            "CORS", "falha",
            "Access-Control-Allow-Origin: * junto com Allow-Credentials: true.",
            "Nunca combine origem '*' com credenciais; liste as origens "
            "confiáveis uma a uma.", 0, 20))
    elif acao == "*":
        checagens.append(_checagem(
            "CORS", "atencao",
            "Access-Control-Allow-Origin: * — qualquer site pode ler as "
            "respostas desta API no navegador.",
            "Se a API não é pública, restrinja o CORS às suas próprias "
            "origens (front-end oficial).", 8, 20))
    elif acao:
        checagens.append(_checagem(
            "CORS", "ok", f"Origem permitida restrita: {acao}.", None, 20, 20))
    else:
        checagens.append(_checagem(
            "CORS", "ok",
            "Sem cabeçalho CORS permissivo (o navegador bloqueia leitura "
            "de outras origens por padrão).", None, 20, 20))

    # 3) Cabeçalhos de segurança (20): 4 itens de 5 pontos
    itens = [
        ("Strict-Transport-Security (HSTS)",
         _primeiro(cab, "strict-transport-security") is not None),
        ("X-Content-Type-Options: nosniff",
         (_primeiro(cab, "x-content-type-options") or "").lower() == "nosniff"),
        ("Referrer-Policy",
         _primeiro(cab, "referrer-policy") is not None),
        ("Permissions-Policy ou Cache-Control: no-store",
         _primeiro(cab, "permissions-policy") is not None
         or "no-store" in (_primeiro(cab, "cache-control") or "").lower()),
    ]
    presentes = [nome for nome, ok in itens if ok]
    faltando = [nome for nome, ok in itens if not ok]
    pontos_cab = 5 * len(presentes)
    if not faltando:
        checagens.append(_checagem(
            "Cabeçalhos de segurança", "ok",
            "Todos presentes: " + ", ".join(presentes) + ".", None, 20, 20))
    else:
        checagens.append(_checagem(
            "Cabeçalhos de segurança",
            "atencao" if presentes else "falha",
            "Presentes: " + (", ".join(presentes) or "nenhum")
            + ". Faltando: " + ", ".join(faltando) + ".",
            "Adicione os cabeçalhos que faltam nas respostas da API "
            "(HSTS só com HTTPS garantido; Cache-Control: no-store em "
            "respostas com dados sensíveis).", pontos_cab, 20))

    # 4) Vazamento de versão (15)
    vazamentos = []
    server = _primeiro(cab, "server")
    if server and re.search(r"\d", server):
        vazamentos.append(f"Server: {server}")
    powered = _primeiro(cab, "x-powered-by")
    if powered:
        vazamentos.append(f"X-Powered-By: {powered}")
    if vazamentos:
        checagens.append(_checagem(
            "Vazamento de versão", "falha",
            "A resposta anuncia tecnologia/versão: " + "; ".join(vazamentos) + ".",
            "Remova X-Powered-By e deixe o Server genérico (sem número de "
            "versão) para não facilitar a escolha de ataques conhecidos.",
            0, 15))
    else:
        checagens.append(_checagem(
            "Vazamento de versão", "ok",
            "Server genérico e sem X-Powered-By.", None, 15, 15))

    # 5) Rate limit anunciado (10)
    nomes_rate = ("ratelimit-limit", "x-ratelimit-limit", "retry-after",
                  "x-rate-limit-limit")
    achados_rate = [n for n in nomes_rate if _primeiro(cab, n) is not None
                    or _primeiro(resp_protegido["cabecalhos"], n) is not None]
    if achados_rate:
        checagens.append(_checagem(
            "Rate limit (cabeçalhos)", "ok",
            "Cabeçalhos de limite presentes: " + ", ".join(achados_rate) + ".",
            None, 10, 10))
    else:
        checagens.append(_checagem(
            "Rate limit (cabeçalhos)", "atencao",
            "Nenhum cabeçalho de rate limit (RateLimit-*/X-RateLimit-*) na "
            "resposta — não prova que não exista limite, só que ele não é "
            "anunciado.",
            "Aplique limite de requisições por IP/usuário e anuncie com "
            "RateLimit-Limit/Remaining (e 429 + Retry-After ao estourar).",
            3, 10))

    # 6) Métodos declarados no OPTIONS (10) — só leitura do anúncio,
    #    nenhum método perigoso é executado.
    declarados = set()
    for nome in ("allow", "access-control-allow-methods"):
        valor = _primeiro(resp_options["cabecalhos"], nome)
        if valor:
            declarados.update(m.strip().upper() for m in valor.split(","))
    perigosos = sorted(declarados & {"DELETE", "PUT", "PATCH"})
    if perigosos:
        checagens.append(_checagem(
            "Métodos declarados (OPTIONS)", "atencao",
            "OPTIONS declara " + ", ".join(sorted(declarados))
            + " — inclui " + ", ".join(perigosos)
            + " (apenas lido do anúncio; nada foi executado).",
            "Garanta que métodos de escrita/exclusão exigem autenticação e "
            "autorização fortes, e não os anuncie onde não forem necessários.",
            4, 10))
    elif declarados:
        checagens.append(_checagem(
            "Métodos declarados (OPTIONS)", "ok",
            "OPTIONS declara apenas: " + ", ".join(sorted(declarados)) + ".",
            None, 10, 10))
    else:
        checagens.append(_checagem(
            "Métodos declarados (OPTIONS)", "info",
            f"OPTIONS retornou {resp_options['status']} sem declarar métodos "
            "(Allow/Access-Control-Allow-Methods ausentes).",
            None, 7, 10))

    nota = sum(c["pontos"] for c in checagens)
    conceito = ("A" if nota >= 90 else "B" if nota >= 75 else
                "C" if nota >= 60 else "D" if nota >= 40 else "F")
    return {
        "url_base": url_base,
        "endpoint_protegido": endpoint_protegido,
        "simulado": simulado,
        "requisicoes": [
            {"metodo": "GET", "caminho": "/", "status": resp_base["status"]},
            {"metodo": "GET", "caminho": endpoint_protegido,
             "status": status_protegido},
            {"metodo": "OPTIONS", "caminho": "/",
             "status": resp_options["status"]},
        ],
        "nota": nota,
        "conceito": conceito,
        "checagens": checagens,
        "recomendacoes": [c["recomendacao"] for c in checagens
                          if c["recomendacao"]],
    }


_SIMBOLOS = {"ok": "✅", "atencao": "⚠️ ", "falha": "❌", "info": "ℹ️ "}


def formatar(resultado: dict, formato: str) -> str:
    """Formata o relatório em texto legível ou JSON."""
    if formato == "json":
        return json.dumps(resultado, ensure_ascii=False, indent=2)
    linhas = []
    if resultado["simulado"]:
        linhas.append("[SIMULAÇÃO — respostas fictícias locais, nenhuma requisição foi feita]")
    linhas.append(f"API testada: {resultado['url_base']}")
    linhas.append(f"Endpoint protegido declarado: {resultado['endpoint_protegido']}")
    linhas.append("Requisições feitas (só GET/OPTIONS, sem credencial):")
    for r in resultado["requisicoes"]:
        linhas.append(f"  {r['metodo']} {r['caminho']} -> {r['status']}")
    linhas.append(f"Nota de segurança: {resultado['nota']}/100 (conceito {resultado['conceito']})")
    linhas.append("")
    linhas.append("Checagens:")
    for c in resultado["checagens"]:
        linhas.append(
            f"  {_SIMBOLOS[c['status']]} {c['nome']} ({c['pontos']}/{c['maximo']}): {c['detalhe']}"
        )
    if resultado["recomendacoes"]:
        linhas.append("")
        linhas.append("Recomendações:")
        for i, recomendacao in enumerate(resultado["recomendacoes"], 1):
            linhas.append(f"  {i}. {recomendacao}")
    else:
        linhas.append("")
        linhas.append("Nenhuma recomendação: todos os itens checados estão ok.")
    return "\n".join(linhas)


def confirmar_autorizacao() -> bool:
    """Confirmação interativa quando --autorizado não foi passada."""
    print(AVISO_ETICO, file=sys.stderr)
    try:
        resposta = input(
            "Você confirma que esta API é sua/de laboratório ou que tem "
            "autorização expressa para testá-la? Digite AUTORIZADO: "
        )
    except EOFError:
        return False
    return resposta.strip().upper() == "AUTORIZADO"


def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="testador-de-seguranca-de-apis",
        description=(
            "Checagens defensivas em API própria/de laboratório: "
            "autenticação exigida, CORS, cabeçalhos de segurança, "
            "vazamento de versão, rate limit e métodos declarados. Só "
            "requisições GET/OPTIONS, sem credencial e sem payloads."
        ),
        epilog=AVISO_ETICO + " Para estudar sem rede, use --simular.",
    )
    parser.add_argument(
        "url", nargs="?",
        help="URL base da API (ex.: https://api.meusite.com.br). "
             "Opcional no modo --simular.",
    )
    parser.add_argument(
        "--endpoint-protegido", default=ENDPOINT_PROTEGIDO_PADRAO,
        metavar="CAMINHO",
        help="caminho de um endpoint que DEVE exigir autenticação "
             f"(padrão: {ENDPOINT_PROTEGIDO_PADRAO})",
    )
    parser.add_argument(
        "--autorizado", action="store_true",
        help="confirma que a API é sua/de laboratório ou que você tem "
             "autorização expressa (obrigatório para requisições reais)",
    )
    parser.add_argument(
        "--simular", "--offline", dest="simular", action="store_true",
        help="modo offline: não usa rede, usa respostas fictícias locais "
             "para demonstração/estudo",
    )
    parser.add_argument(
        "--formato", choices=["texto", "json"], default="texto",
        help="formato da saída (padrão: texto)",
    )
    parser.add_argument(
        "--saida", metavar="ARQUIVO",
        help="salva o relatório neste arquivo, além de imprimir",
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0, metavar="SEGUNDOS",
        help="timeout de cada requisição real (padrão: 10)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = criar_parser().parse_args(argv)

    if args.url is None and not args.simular:
        print("Erro: informe a URL base da API ou use --simular para estudar "
              "sem rede.\nExemplo: python3 src/main.py "
              "https://api.meusite.com.br --autorizado",
              file=sys.stderr)
        return 2

    try:
        url_base = validar_url_base(args.url or URL_SIMULACAO_PADRAO)
        endpoint = validar_endpoint(args.endpoint_protegido)
    except ValueError as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 2

    if args.simular:
        requisitar = requisitar_simulado
    else:
        # Trava ética: sem autorização explícita, nenhuma requisição sai.
        if not args.autorizado:
            if sys.stdin.isatty():
                if not confirmar_autorizacao():
                    print("Operação cancelada: autorização não confirmada.",
                          file=sys.stderr)
                    return 2
            else:
                print(
                    "Recusado: requisições reais exigem a flag --autorizado.\n"
                    + AVISO_ETICO
                    + "\nSe você tem autorização, rode de novo com --autorizado. "
                      "Para apenas estudar/demonstrar sem rede, use --simular.",
                    file=sys.stderr,
                )
                return 2
        requisitar = requisitar_real

    try:
        resultado = executar_checagens(
            url_base, endpoint, requisitar=requisitar,
            timeout=args.timeout, simulado=args.simular)
    except RuntimeError as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 1

    texto = formatar(resultado, args.formato)
    print(texto)
    if args.saida:
        try:
            Path(args.saida).write_text(texto + "\n", encoding="utf-8")
        except OSError as erro:
            print(f"Erro: não foi possível salvar em {args.saida}: {erro}",
                  file=sys.stderr)
            return 1
        print(f"Relatório salvo em {args.saida}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
