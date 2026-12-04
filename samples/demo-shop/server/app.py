import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
DEBUG = True
SECRET_KEY = "super-secret-flask-key-123"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


@app.route("/product")
def product():
    db = sqlite3.connect("shop.db")
    pid = request.args.get("id")
    row = db.execute(f"SELECT * FROM products WHERE id = {pid}").fetchone()
    return {"product": row}


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<h1>Résultats pour {q}</h1>"


@app.route("/export")
def export():
    name = request.args.get("file")
    os.system("tar czf /tmp/export.tgz " + name)
    return open("/tmp/" + name).read()


@app.route("/orders")
def orders():
    db = sqlite3.connect("shop.db")
    result = []
    for user_id in request.args.getlist("user"):
        result.append(db.execute("SELECT * FROM orders WHERE user_id = ?", (user_id,)).fetchall())
    return {"orders": result}


def report():
    subprocess.call("generate-report --all", shell=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
