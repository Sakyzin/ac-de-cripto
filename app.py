"""
app.py
------
Aplicação Flask principal. Aqui ficam só as ROTAS (o "fluxo" do site).
Toda a lógica de criptografia foi separada em seguranca.py de propósito:
isso deixa o código organizado e facilita explicar, na apresentação,
"aqui é onde a segurança acontece" sem misturar com HTML/formulário.
"""

import sqlite3
import os
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash

import seguranca

app = Flask(__name__)
app.secret_key = os.urandom(24)  # necessário para usar 'session' (login)

CAMINHO_BANCO = os.path.join(os.path.dirname(__file__), "database.db")


# =========================================================
# BANCO DE DADOS (SQLite)
# =========================================================

def conectar_banco():
    conexao = sqlite3.connect(CAMINHO_BANCO)
    conexao.row_factory = sqlite3.Row  # permite acessar colunas pelo nome
    return conexao


def iniciar_banco():
    """Cria as tabelas na primeira vez que o app roda."""
    conexao = conectar_banco()
    conexao.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome_usuario TEXT UNIQUE NOT NULL,
            salt TEXT NOT NULL,
            senha_hash TEXT NOT NULL
        )
    """)
    conexao.execute("""
        CREATE TABLE IF NOT EXISTS mensagens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            nonce TEXT NOT NULL,
            tag TEXT NOT NULL,
            texto_cifrado TEXT NOT NULL,
            criada_em TEXT NOT NULL,
            FOREIGN KEY (usuario_id) REFERENCES usuarios (id)
        )
    """)
    conexao.commit()
    conexao.close()


# =========================================================
# ROTA: página inicial -> manda direto pro login
# =========================================================

@app.route("/")
def inicio():
    return redirect(url_for("login"))


# =========================================================
# ROTA: Cadastro de usuário
# =========================================================

@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():
    if request.method == "POST":
        nome_usuario = request.form["nome_usuario"].strip()
        senha = request.form["senha"]

        if not nome_usuario or not senha:
            flash("Preencha usuário e senha.", "erro")
            return redirect(url_for("cadastro"))

        # 1) gera um salt único para este usuário
        salt = seguranca.gerar_salt()
        # 2) transforma a senha em hash -- a senha original é descartada
        senha_hash = seguranca.hash_senha(senha, salt)

        conexao = conectar_banco()
        try:
            conexao.execute(
                "INSERT INTO usuarios (nome_usuario, salt, senha_hash) VALUES (?, ?, ?)",
                (nome_usuario, salt, senha_hash),
            )
            conexao.commit()
        except sqlite3.IntegrityError:
            flash("Esse nome de usuário já existe.", "erro")
            return redirect(url_for("cadastro"))
        finally:
            conexao.close()

        flash("Cadastro feito! Agora faça login.", "sucesso")
        return redirect(url_for("login"))

    return render_template("cadastro.html")


# =========================================================
# ROTA: Login
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        nome_usuario = request.form["nome_usuario"].strip()
        senha = request.form["senha"]

        conexao = conectar_banco()
        usuario = conexao.execute(
            "SELECT * FROM usuarios WHERE nome_usuario = ?", (nome_usuario,)
        ).fetchone()
        conexao.close()

        # Verifica se o usuário existe E se a senha bate com o hash salvo
        if usuario and seguranca.verificar_senha(senha, usuario["salt"], usuario["senha_hash"]):
            session["usuario_id"] = usuario["id"]
            session["nome_usuario"] = usuario["nome_usuario"]
            return redirect(url_for("painel"))

        flash("Usuário ou senha incorretos.", "erro")
        return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# ROTA: Painel (envio/leitura de mensagem + demonstração de segurança)
# =========================================================

@app.route("/painel", methods=["GET", "POST"])
def painel():
    # Protege a rota: só entra quem está logado
    if "usuario_id" not in session:
        flash("Faça login primeiro.", "erro")
        return redirect(url_for("login"))

    if request.method == "POST":
        mensagem = request.form["mensagem"].strip()
        if mensagem:
            # Criptografa a mensagem antes de guardar
            dados_cifrados = seguranca.criptografar_mensagem(mensagem)

            conexao = conectar_banco()
            conexao.execute(
                """INSERT INTO mensagens (usuario_id, nonce, tag, texto_cifrado, criada_em)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    session["usuario_id"],
                    dados_cifrados["nonce"],
                    dados_cifrados["tag"],
                    dados_cifrados["texto_cifrado"],
                    datetime.now().strftime("%d/%m/%Y %H:%M"),
                ),
            )
            conexao.commit()
            conexao.close()

    # Busca o usuário logado (pra exibir o hash da senha na demonstração)
    conexao = conectar_banco()
    usuario = conexao.execute(
        "SELECT * FROM usuarios WHERE id = ?", (session["usuario_id"],)
    ).fetchone()

    mensagens_cru = conexao.execute(
        "SELECT * FROM mensagens WHERE usuario_id = ? ORDER BY id DESC",
        (session["usuario_id"],),
    ).fetchall()
    conexao.close()

    # Para cada mensagem, descriptografa para exibir o "antes e depois"
    mensagens = []
    for m in mensagens_cru:
        texto_original = seguranca.descriptografar_mensagem(
            m["nonce"], m["tag"], m["texto_cifrado"]
        )
        mensagens.append({
            "original": texto_original,
            "cifrado": m["texto_cifrado"],
            "tag": m["tag"],
            "criada_em": m["criada_em"],
        })

    return render_template(
        "painel.html",
        nome_usuario=usuario["nome_usuario"],
        salt=usuario["salt"],
        senha_hash=usuario["senha_hash"],
        mensagens=mensagens,
    )


# =========================================================
# EXECUÇÃO
# =========================================================

iniciar_banco()  # garante que as tabelas existem assim que o app sobe (inclusive no Render)

if __name__ == "__main__":
    app.run(debug=True)
