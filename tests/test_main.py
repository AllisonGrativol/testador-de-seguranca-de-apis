"""Testes do Testador de Segurança de APIs.

Sem rede externa: mocks, modo simulado e um servidor local efêmero em
127.0.0.1 para exercitar a requisição real de ponta a ponta.
"""

import contextlib
import http.server
import importlib.util
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("apis_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)


def checagem(resultado, trecho_nome):
    return next(c for c in resultado["checagens"] if trecho_nome in c["nome"])


def requisitar_bom(metodo, url, timeout=10.0):
    """API fictícia bem configurada (função injetada, sem rede)."""
    cabecalhos = {
        "strict-transport-security": ["max-age=31536000"],
        "x-content-type-options": ["nosniff"],
        "referrer-policy": ["no-referrer"],
        "cache-control": ["no-store"],
        "access-control-allow-origin": ["https://meusite.com.br"],
        "server": ["servidor"],
        "ratelimit-limit": ["100"],
    }
    if metodo == "OPTIONS":
        cabecalhos["allow"] = ["GET, OPTIONS"]
        return {"status": 204, "cabecalhos": cabecalhos}
    if url.endswith("/perfil"):
        return {"status": 403, "cabecalhos": cabecalhos}
    return {"status": 200, "cabecalhos": cabecalhos}


class TestValidacao(unittest.TestCase):
    def test_url_base_valida(self):
        self.assertEqual(main_mod.validar_url_base("api.meusite.com.br/"),
                         "https://api.meusite.com.br")
        self.assertEqual(main_mod.validar_url_base("http://localhost:8000"),
                         "http://localhost:8000")

    def test_url_base_invalida(self):
        for ruim in ["", "ftp://api.meusite.com.br",
                     "https://usuario:senha@api.meusite.com.br", "sem ponto"]:
            with self.assertRaises(ValueError, msg=ruim):
                main_mod.validar_url_base(ruim)

    def test_endpoint_valido_e_invalido(self):
        self.assertEqual(main_mod.validar_endpoint("/perfil"), "/perfil")
        for ruim in ["perfil", "https://api.meusite.com.br/perfil", "/com espaço"]:
            with self.assertRaises(ValueError, msg=ruim):
                main_mod.validar_endpoint(ruim)


class TestChecagens(unittest.TestCase):
    def test_api_bem_configurada_tira_nota_maxima(self):
        resultado = main_mod.executar_checagens(
            "https://api.meusite.com.br", "/perfil", requisitar=requisitar_bom)
        self.assertEqual(resultado["nota"], 100)
        self.assertEqual(resultado["conceito"], "A")
        self.assertEqual(resultado["recomendacoes"], [])

    def test_simulacao_tem_problemas_conhecidos(self):
        resultado = main_mod.executar_checagens(
            "https://api.exemplo.com.br", "/perfil",
            requisitar=main_mod.requisitar_simulado, simulado=True)
        self.assertTrue(resultado["simulado"])
        self.assertEqual(checagem(resultado, "Autenticação")["status"], "ok")
        self.assertEqual(checagem(resultado, "CORS")["status"], "atencao")
        self.assertEqual(checagem(resultado, "Cabeçalhos")["pontos"], 5)
        self.assertEqual(checagem(resultado, "Vazamento")["status"], "falha")
        self.assertEqual(checagem(resultado, "Rate limit")["status"], "ok")
        self.assertEqual(checagem(resultado, "Métodos")["status"], "atencao")
        # 25 auth + 8 CORS + 5 cabeçalhos + 0 versão + 10 rate + 4 métodos
        self.assertEqual(resultado["nota"], 52)
        self.assertEqual(
            [r["status"] for r in resultado["requisicoes"]], [200, 401, 204])

    def test_endpoint_protegido_aberto_e_falha(self):
        def requisitar(metodo, url, timeout=10.0):
            resposta = requisitar_bom(metodo, url, timeout)
            if url.endswith("/perfil"):
                resposta["status"] = 200  # respondeu sem credencial!
            return resposta

        resultado = main_mod.executar_checagens(
            "https://api.meusite.com.br", "/perfil", requisitar=requisitar)
        self.assertEqual(checagem(resultado, "Autenticação")["status"], "falha")
        self.assertEqual(checagem(resultado, "Autenticação")["pontos"], 0)

    def test_so_usa_get_e_options(self):
        metodos = []

        def requisitar(metodo, url, timeout=10.0):
            metodos.append(metodo)
            return requisitar_bom(metodo, url, timeout)

        main_mod.executar_checagens(
            "https://api.meusite.com.br", "/perfil", requisitar=requisitar)
        self.assertEqual(metodos, ["GET", "GET", "OPTIONS"])
        # E a trava dura recusa qualquer outro método.
        with self.assertRaises(ValueError):
            main_mod.requisitar_real("DELETE", "https://api.meusite.com.br/")
        with self.assertRaises(ValueError):
            main_mod.requisitar_simulado("POST", "https://api.exemplo.com.br/")


class TestFormatos(unittest.TestCase):
    def resultado_simulado(self):
        return main_mod.executar_checagens(
            "https://api.exemplo.com.br", "/perfil",
            requisitar=main_mod.requisitar_simulado, simulado=True)

    def test_json_estruturado(self):
        dados = json.loads(main_mod.formatar(self.resultado_simulado(), "json"))
        self.assertEqual(dados["nota"], 52)
        self.assertEqual(len(dados["checagens"]), 6)
        self.assertEqual(len(dados["requisicoes"]), 3)

    def test_texto_tem_nota_e_requisicoes(self):
        texto = main_mod.formatar(self.resultado_simulado(), "texto")
        self.assertIn("SIMULAÇÃO", texto)
        self.assertIn("GET /perfil -> 401", texto)
        self.assertIn("Nota de segurança: 52/100", texto)
        self.assertIn("Recomendações:", texto)


class TestCliEticaESimulacao(unittest.TestCase):
    def rodar(self, argv):
        saida, erros = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), \
                contextlib.redirect_stderr(erros):
            codigo = main_mod.main(argv)
        return codigo, saida.getvalue(), erros.getvalue()

    def test_recusa_sem_autorizado_e_sem_terminal(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=False), \
                mock.patch.object(urllib.request, "urlopen") as rede:
            codigo, _, erros = self.rodar(["https://api.meusite.com.br"])
        self.assertEqual(codigo, 2)
        self.assertIn("--autorizado", erros)
        rede.assert_not_called()

    def test_simular_nao_usa_rede(self):
        with mock.patch.object(urllib.request, "urlopen") as rede:
            codigo, saida, _ = self.rodar(["--simular", "--formato", "json"])
        self.assertEqual(codigo, 0)
        rede.assert_not_called()
        dados = json.loads(saida)
        self.assertEqual(dados["nota"], 52)
        self.assertIn("api.exemplo.com.br", dados["url_base"])

    def test_erro_de_rede_vira_mensagem_clara(self):
        with mock.patch.object(
                urllib.request, "urlopen",
                side_effect=urllib.error.URLError("sem conexão")):
            codigo, _, erros = self.rodar(
                ["https://api.meusite.com.br", "--autorizado"])
        self.assertEqual(codigo, 1)
        self.assertIn("não foi possível acessar", erros)

    def test_entradas_invalidas_retornam_erro(self):
        codigo, _, erros = self.rodar(["--simular", "--endpoint-protegido", "perfil"])
        self.assertEqual(codigo, 2)
        self.assertIn("endpoint inválido", erros)
        codigo, _, erros = self.rodar([])
        self.assertEqual(codigo, 2)
        self.assertIn("--simular", erros)

    def test_saida_salva_relatorio_em_arquivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "relatorio.json"
            codigo, _, _ = self.rodar(
                ["--simular", "--formato", "json", "--saida", str(destino)])
            self.assertEqual(codigo, 0)
            self.assertEqual(
                json.loads(destino.read_text(encoding="utf-8"))["nota"], 52)

    def test_help_contem_aviso_etico(self):
        ajuda = main_mod.criar_parser().format_help()
        self.assertIn("USO ÉTICO", ajuda)
        self.assertIn("--autorizado", ajuda)
        self.assertIn("--endpoint-protegido", ajuda)


class _ManipuladorApiLocal(http.server.BaseHTTPRequestHandler):
    """API mínima de laboratório para o teste com servidor local."""

    def log_message(self, *args):  # silencia o log do servidor de teste
        pass

    def _responder(self, status, extras=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        for nome, valor in (extras or {}).items():
            self.send_header(nome, valor)
        corpo = b"{}"
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        if self.command != "OPTIONS":
            self.wfile.write(corpo)

    def do_GET(self):
        if self.path == "/perfil":
            self._responder(401, {"WWW-Authenticate": "Bearer"})
        else:
            self._responder(200)

    def do_OPTIONS(self):
        self._responder(204, {"Allow": "GET, OPTIONS"})


class TestServidorLocal(unittest.TestCase):
    def test_autorizado_contra_api_local(self):
        servidor = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), _ManipuladorApiLocal)
        porta = servidor.server_address[1]
        fio = threading.Thread(target=servidor.serve_forever, daemon=True)
        fio.start()
        try:
            saida, erros = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(saida), \
                    contextlib.redirect_stderr(erros):
                codigo = main_mod.main([
                    f"http://127.0.0.1:{porta}", "--autorizado",
                    "--formato", "json"])
        finally:
            servidor.shutdown()
            servidor.server_close()
        self.assertEqual(codigo, 0, erros.getvalue())
        dados = json.loads(saida.getvalue())
        self.assertFalse(dados["simulado"])
        self.assertEqual(
            [r["status"] for r in dados["requisicoes"]], [200, 401, 204])
        self.assertEqual(checagem(dados, "Autenticação")["status"], "ok")


if __name__ == "__main__":
    unittest.main()
