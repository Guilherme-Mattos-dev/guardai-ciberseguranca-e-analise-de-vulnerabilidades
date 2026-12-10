"""Verificacao de login com consulta parametrizada e hash scrypt.

API compativel com a versao original:
    fazer_login(usuario, senha) -> "Acesso Permitido" / "Acesso Negado"

Parametros opcionais:
    caminho_bd: caminho do SQLite (padrao: variavel DB_PATH ou
    "banco_de_dados.db").
    identidade: valor estavel do cliente (ex.: IP) para o limite de
    tentativas. Sem ele, o limite e por conta.
    controlador: implementacao compartilhada com a interface
    tentar()/registrar_sucesso()/liberar() (ex.: Redis, tabela no banco).

Correcoes:
- Consulta parametrizada (?): o usuario nunca e concatenado no SQL.
- A coluna "senha" deve conter hash scrypt. Texto puro ou hash invalido
  e recusado (falha fechada), sem fallback para comparacao direta.
- Parsing rigoroso: so o custo padrao (N/R/P fixos), salt de 16 a 32
  bytes e digest de 32 bytes. Hash invalido nao causa excecao.
- Tempo: usuario inexistente e hash invalido gastam o custo do hash
  padrao (dummy), reduzindo oraculo de enumeracao.
- Limite atomico: a tentativa e reservada sob o mesmo lock que confere
  o bloqueio, entao requisicoes concorrentes nao passam todas antes da
  falha ser gravada. Sucesso zera o contador; erro de banco libera a
  reserva (nao e falha de senha).

Limitacoes de implantacao:
- O limite em memoria e por processo. Com mais de um worker ou instancia,
  use um armazenamento compartilhado (Redis, tabela no banco) implementando
  a mesma interface com TTL. Sem isso, o limite efetivo e multiplicado.
- Este modulo autentica, mas nao cria sessao/token. A aplicacao precisa de
  cookie HttpOnly/Secure/SameSite, rotacao e invalidacao.
- Nao ha MFA nem limite global por IP; esses controles ficam na aplicacao.

Esquema assumido:
    usuarios(usuario TEXT PRIMARY KEY, senha TEXT)
onde "senha" guarda o hash scrypt. A versao antiga guardava texto puro
nessa coluna: migre os dados antes de implantar. Enquanto houver texto
puro, o login falha fechado (sem quebra de seguranca, mas sem acesso).
"""

import hashlib
import hmac
import os
import sqlite3
import threading
import time

# Custo padrao do scrypt, fixo de proposito: todos os hashes validos
# gastam o mesmo tempo, evitando oraculo de enumeracao. Para mudar o
# custo, altere estas constantes e rehash todas as senhas.
N_PADRAO = 2 ** 14
R_PADRAO = 8
P_PADRAO = 1
DKLEN = 32
SALT_BYTES = 16
MAXMEM = 64 * 1024 * 1024

SALT_MIN, SALT_MAX = 16, 32

TAMANHO_MAXIMO_USUARIO = 150
TAMANHO_MAXIMO_SENHA = 1024
TAMANHO_MAXIMO_HASH = 200

ACESSO_PERMITIDO = "Acesso Permitido"
ACESSO_NEGADO = "Acesso Negado"

CAMINHO_PADRAO = os.environ.get("DB_PATH", "banco_de_dados.db")


def gerar_hash_senha(senha):
    """Gera um hash scrypt com salt aleatorio de 16 bytes."""
    if not isinstance(senha, str) or not senha:
        raise ValueError("A senha deve ser um texto nao vazio.")
    if len(senha) > TAMANHO_MAXIMO_SENHA:
        raise ValueError("A senha excede o tamanho maximo aceitavel.")

    salt = os.urandom(SALT_BYTES)
    digest = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=N_PADRAO,
        r=R_PADRAO,
        p=P_PADRAO,
        dklen=DKLEN,
        maxmem=MAXMEM,
    )
    return f"scrypt${N_PADRAO}${R_PADRAO}${P_PADRAO}${salt.hex()}${digest.hex()}"


def _parsear_hash(armazenado):
    """Devolve (salt, digest) ou None se o formato for invalido."""
    if not isinstance(armazenado, str):
        return None
    if len(armazenado) > TAMANHO_MAXIMO_HASH:
        return None
    try:
        algoritmo, n_txt, r_txt, p_txt, salt_hex, digest_hex = armazenado.split("$")
    except ValueError:
        return None
    if algoritmo != "scrypt":
        return None
    try:
        n, r, p = int(n_txt), int(r_txt), int(p_txt)
        salt = bytes.fromhex(salt_hex)
        digest = bytes.fromhex(digest_hex)
    except ValueError:
        return None
    # So o custo gerado por este modulo: um unico custo mantém o tempo
    # de verificacao constante e evita oraculo de tempo.
    if (n, r, p) != (N_PADRAO, R_PADRAO, P_PADRAO):
        return None
    if not (SALT_MIN <= len(salt) <= SALT_MAX):
        return None
    if len(digest) != DKLEN:
        return None
    return salt, digest


def _verificar_padrao(senha):
    """Gasta o custo do hash padrao com dados descartavel."""
    hashlib.scrypt(
        senha.encode("utf-8"),
        salt=os.urandom(SALT_BYTES),
        n=N_PADRAO,
        r=R_PADRAO,
        p=P_PADRAO,
        dklen=DKLEN,
        maxmem=MAXMEM,
    )


def _verificar_com_custo(senha, hash_armazenado):
    """Verifica e equaliza o custo quando o hash armazenado e invalido."""
    parseado = _parsear_hash(hash_armazenado)
    if parseado is None:
        # Texto puro/hash malformado: falha fechada, com o custo de um
        # hash valido para nao virar oraculo de tempo.
        _verificar_padrao(senha)
        return False
    salt, esperado = parseado
    digest = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=N_PADRAO,
        r=R_PADRAO,
        p=P_PADRAO,
        dklen=DKLEN,
        maxmem=MAXMEM,
    )
    return hmac.compare_digest(digest, esperado)


def verificar_hash_senha(senha, hash_armazenado):
    """Compara a senha com o hash scrypt (comparacao em tempo constante)."""
    try:
        if not isinstance(senha, str) or not senha:
            return False
        return _verificar_com_custo(senha, hash_armazenado)
    except (AttributeError, TypeError, ValueError, UnicodeError, OverflowError):
        return False


_HASH_DUMMY = gerar_hash_senha(os.urandom(32).hex())


class _RegistroDeFalhas:
    __slots__ = ("tentativas", "bloqueado_ate")

    def __init__(self):
        self.tentativas = {}
        self.bloqueado_ate = 0.0


class ControleDeTentativas:
    """Limite por (usuario, identidade), atomico e em memoria.

    tentar() confere o bloqueio, confere o maximo e registra a tentativa
    sob o mesmo lock. Isso evita a corrida check-then-act em que varias
    requisicoes simultaneas passam pelo limite antes da falha ser gravada.
    """

    def __init__(
        self,
        maximo=5,
        janela_segundos=900,
        bloqueio_segundos=900,
        intervalo_limpeza=60,
    ):
        if maximo < 1 or janela_segundos < 1 or bloqueio_segundos < 1:
            raise ValueError("Parametros de limite invalidos.")
        if intervalo_limpeza < 1:
            raise ValueError("O intervalo de limpeza deve ser positivo.")
        self.maximo = maximo
        self.janela_segundos = janela_segundos
        self.bloqueio_segundos = bloqueio_segundos
        self.intervalo_limpeza = intervalo_limpeza
        self._lock = threading.Lock()
        self._registros = {}
        self._sequencial = 0
        self._ultima_limpeza = 0.0

    @staticmethod
    def _chave(usuario, identidade):
        identidade = "-" if identidade is None else str(identidade)
        return (usuario.casefold(), identidade.casefold())

    def _limpar_expirados(self, agora):
        for chave, registro in list(self._registros.items()):
            if registro.bloqueado_ate > agora:
                continue
            if not any(
                agora - timestamp <= self.janela_segundos
                for timestamp in registro.tentativas.values()
            ):
                del self._registros[chave]

    def tentar(self, usuario, identidade):
        """Reserva uma tentativa de forma atomica.

        Devolve um token para concluir/liberar, ou None se a chave esta
        bloqueada ou o maximo foi atingido.
        """
        agora = time.monotonic()
        chave = self._chave(usuario, identidade)

        with self._lock:
            if agora - self._ultima_limpeza >= self.intervalo_limpeza:
                self._limpar_expirados(agora)
                self._ultima_limpeza = agora

            registro = self._registros.get(chave)
            if registro is None:
                registro = _RegistroDeFalhas()
                self._registros[chave] = registro
            elif registro.bloqueado_ate > agora:
                return None
            elif registro.bloqueado_ate > 0:
                registro.bloqueado_ate = 0.0
                registro.tentativas.clear()

            if registro.tentativas:
                registro.tentativas = {
                    token: timestamp
                    for token, timestamp in registro.tentativas.items()
                    if agora - timestamp <= self.janela_segundos
                }

            if len(registro.tentativas) >= self.maximo:
                registro.bloqueado_ate = agora + self.bloqueio_segundos
                return None

            self._sequencial += 1
            registro.tentativas[self._sequencial] = agora
            return self._sequencial

    def liberar(self, usuario, identidade, token):
        """Desfaz uma reserva (usado quando nao houve falha de senha)."""
        with self._lock:
            registro = self._registros.get(self._chave(usuario, identidade))
            if registro is not None:
                registro.tentativas.pop(token, None)

    def registrar_sucesso(self, usuario, identidade):
        """Zera o contador apos autenticacao bem-sucedida."""
        with self._lock:
            self._registros.pop(self._chave(usuario, identidade), None)


_CONTROLADOR_PADRAO = ControleDeTentativas()


def fazer_login(
    usuario,
    senha,
    caminho_bd=None,
    identidade=None,
    controlador=None,
):
    """Autentica com consulta parametrizada e hash scrypt.

    Retorna "Acesso Permitido" apenas quando o usuario existe e a senha
    confere com o hash armazenado. Qualquer outro caso (usuario inexistente,
    senha errada, hash invalido/texto puro, erro de banco, limite atingido)
    retorna "Acesso Negado" (falha fechada).
    """
    if controlador is None:
        controlador = _CONTROLADOR_PADRAO

    if not isinstance(usuario, str) or not isinstance(senha, str):
        return ACESSO_NEGADO
    if not usuario or not senha:
        return ACESSO_NEGADO
    if len(usuario) > TAMANHO_MAXIMO_USUARIO or len(senha) > TAMANHO_MAXIMO_SENHA:
        return ACESSO_NEGADO
    if caminho_bd is None:
        caminho_bd = CAMINHO_PADRAO
    if not isinstance(caminho_bd, (str, os.PathLike)):
        return ACESSO_NEGADO
    caminho = os.fspath(caminho_bd)
    if not caminho:
        return ACESSO_NEGADO

    # Reserva o slot de forma atomica antes do trabalho caro. Enquanto esta
    # requisicao nao conclui, a tentativa ja conta para o limite.
    token = controlador.tentar(usuario, identidade)
    if token is None:
        return ACESSO_NEGADO

    hash_armazenado = None
    erro_bd = False
    conexao = None
    try:
        conexao = sqlite3.connect(caminho, timeout=5)
        cursor = conexao.cursor()
        # Parametro (?): o usuario vai como dado, nunca como parte do SQL.
        cursor.execute(
            "SELECT senha FROM usuarios WHERE usuario = ? LIMIT 1",
            (usuario,),
        )
        linha = cursor.fetchone()
        cursor.close()
        if linha is not None:
            hash_armazenado = linha[0]
    except sqlite3.Error:
        erro_bd = True
    finally:
        if conexao is not None:
            conexao.close()

    if erro_bd:
        # Falha de infraestrutura nao e falha de senha: libera a reserva.
        controlador.liberar(usuario, identidade, token)
        return ACESSO_NEGADO

    if hash_armazenado is None:
        # Usuario inexistente: mesmo custo e a tentativa ja esta contada.
        _verificar_com_custo(senha, _HASH_DUMMY)
        return ACESSO_NEGADO

    if _verificar_com_custo(senha, hash_armazenado):
        controlador.registrar_sucesso(usuario, identidade)
        return ACESSO_PERMITIDO

    # Senha incorreta (ou hash invalido): a reserva ja foi contabilizada.
    return ACESSO_NEGADO