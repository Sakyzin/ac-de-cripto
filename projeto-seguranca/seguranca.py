"""
seguranca.py
------------
Este módulo concentra TODA a lógica de criptografia do sistema.
Separar isso do app.py deixa claro, na apresentação, onde estão
os conceitos de Cibersegurança pedidos no projeto:

  1) Função hash (SHA-256) para senhas -> hash_senha() / verificar_senha()
  2) Criptografia simétrica (AES-GCM)   -> criptografar_mensagem() / descriptografar_mensagem()

Por que AES-GCM (e não AES "comum")?
  O modo GCM criptografa E autentica ao mesmo tempo: além de esconder o
  conteúdo, ele gera uma "tag" que prova que a mensagem não foi alterada
  no caminho. Isso cobre, de graça, o desafio extra "Adicionar verificação
  de integridade" pedido no documento.
"""

import hashlib
import os
from Crypto.Cipher import AES

# =========================================================
# 1) FUNÇÃO HASH - para senhas
# =========================================================

def gerar_salt() -> str:
    """
    Gera um 'salt' aleatório (16 bytes -> 32 caracteres em hexadecimal).

    Por que usar salt?
    Se dois usuários tivessem a mesma senha, o hash puro (sha256("123456"))
    seria IDÊNTICO para os dois, o que facilita ataques com tabelas prontas
    de hashes (rainbow tables). Misturando um salt único por usuário antes
    de aplicar o hash, cada senha gera um resultado diferente, mesmo que o
    texto original seja igual.
    """
    return os.urandom(16).hex()


def hash_senha(senha: str, salt: str) -> str:
    """
    Aplica SHA-256 sobre (salt + senha) e devolve o hash em hexadecimal.

    IMPORTANTE: isso é uma via de mão única. Não existe "dehash_senha()"
    porque hash não é criptografia -- não dá para reverter. É por isso
    que a senha nunca é armazenada em texto puro: mesmo se alguém roubar
    o banco de dados, só vê uma sequência de caracteres sem sentido.
    """
    texto = (salt + senha).encode("utf-8")
    return hashlib.sha256(texto).hexdigest()


def verificar_senha(senha_digitada: str, salt: str, hash_armazenado: str) -> bool:
    """
    Confere login: recalcula o hash da senha digitada usando o MESMO salt
    salvo no cadastro e compara com o hash que já está no banco.

    Se o resultado bater, a senha está correta -- sem nunca precisar
    "descobrir" a senha original.
    """
    return hash_senha(senha_digitada, salt) == hash_armazenado


# =========================================================
# 2) CRIPTOGRAFIA SIMÉTRICA - para as mensagens (AES-GCM)
# =========================================================

def carregar_chave_aes() -> bytes:
    """
    Carrega (ou cria, na primeira execução) a chave secreta AES de 256 bits
    usada para cifrar/decifrar TODAS as mensagens do sistema.

    A chave fica salva em um arquivo local (chave.key) fora do banco de
    dados -- assim, mesmo que alguém copie o banco (database.db), não
    consegue ler as mensagens sem também ter esse arquivo. Isso simula,
    de forma simplificada, a separação entre "dado cifrado" e "chave de
    acesso" que sistemas reais usam.
    """
    caminho = os.path.join(os.path.dirname(__file__), "chave.key")
    if os.path.exists(caminho):
        with open(caminho, "rb") as f:
            return f.read()

    chave = os.urandom(32)  # 32 bytes = AES-256
    with open(caminho, "wb") as f:
        f.write(chave)
    return chave


def criptografar_mensagem(mensagem: str) -> dict:
    """
    Cifra uma mensagem em texto com AES-GCM.

    Devolve um dicionário com três partes, todas necessárias para
    decifrar depois:
      - nonce: número usado uma única vez (evita repetir o mesmo padrão
               de cifra caso a mesma mensagem seja enviada de novo)
      - tag:   'selo' de autenticidade -- se o texto cifrado for alterado
               por 1 bit que seja, a verificação da tag falha
      - texto_cifrado: a mensagem, de fato, embaralhada
    Tudo em hexadecimal, para ser fácil de guardar no banco e exibir na tela.
    """
    chave = carregar_chave_aes()
    cipher = AES.new(chave, AES.MODE_GCM)
    texto_cifrado, tag = cipher.encrypt_and_digest(mensagem.encode("utf-8"))

    return {
        "nonce": cipher.nonce.hex(),
        "tag": tag.hex(),
        "texto_cifrado": texto_cifrado.hex(),
    }


def descriptografar_mensagem(nonce_hex: str, tag_hex: str, texto_cifrado_hex: str) -> str:
    """
    Faz o caminho inverso: usa a mesma chave + o nonce + a tag guardados
    para reconstruir a mensagem original e, ao mesmo tempo, verificar que
    ela não foi corrompida ou alterada (graças ao AES-GCM).
    """
    chave = carregar_chave_aes()
    nonce = bytes.fromhex(nonce_hex)
    tag = bytes.fromhex(tag_hex)
    texto_cifrado = bytes.fromhex(texto_cifrado_hex)

    cipher = AES.new(chave, AES.MODE_GCM, nonce=nonce)
    mensagem = cipher.decrypt_and_verify(texto_cifrado, tag)
    return mensagem.decode("utf-8")
