"""A web calculator that keeps its history in SQLite.

Standard library only. Reads PORT, and DATABASE_PATH for the SQLite file
(Stratus builds it from schema.sql).
"""
import ast
import html
import operator
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

DATABASE = os.environ.get("DATABASE_PATH", "calculator.db")
PORT = int(os.environ.get("PORT", "8000"))
HOST = os.environ.get("HOST", "0.0.0.0")

OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
             ast.Div: operator.truediv, ast.Mod: operator.mod, ast.Pow: operator.pow,
             ast.USub: operator.neg, ast.UAdd: operator.pos}

STYLE = """body{font-family:system-ui,sans-serif;background:#0b1020;color:#e9ecf5;max-width:520px;margin:40px auto;padding:0 16px}
h1{color:#9b8cff}input{width:70%;padding:10px;font-size:18px;border-radius:8px;border:1px solid #394267;background:#101526;color:#e9ecf5}
button{background:#7667ef;color:#fff;border:0;border-radius:8px;padding:11px 16px;font-size:16px}
.result{font-size:28px;color:#7ee2a8;margin:16px 0}.err{color:#ff8a9b}li{padding:4px 0;border-bottom:1px solid #222a48}"""


def calculate(expression: str) -> float:
    """Evaluate + - * / % ** and brackets safely (no eval)."""
    def walk(node):
        if isinstance(node, ast.Expression): return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)): return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:
            if isinstance(node.op, ast.Pow) and abs(walk(node.right)) > 100: raise ValueError("power too large")
            return OPERATORS[type(node.op)](walk(node.left), walk(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in OPERATORS: return OPERATORS[type(node.op)](walk(node.operand))
        raise ValueError("only numbers and + - * / % ** ( ) are allowed")
    return walk(ast.parse(expression, mode="eval"))


def connect():
    connection = sqlite3.connect(DATABASE)
    connection.execute("CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, expression TEXT, result TEXT)")
    return connection


def page(result: str = "", error: str = "") -> bytes:
    with connect() as connection:
        rows = connection.execute("SELECT expression, result FROM history ORDER BY id DESC LIMIT 10").fetchall()
    history = "".join(f"<li>{html.escape(e)} = <b>{html.escape(r)}</b></li>" for e, r in rows) or "<li>Nothing yet</li>"
    shown = f"<p class=result>{html.escape(result)}</p>" if result else ""
    if error: shown = f"<p class=err>{html.escape(error)}</p>"
    return f"""<!doctype html><html><head><title>Calculator</title><style>{STYLE}</style></head><body>
<h1>Calculator</h1><form method=post><input name=expression placeholder="(2 + 3) * 4" autofocus required>
<button>=</button></form>{shown}<h3>History (saved in SQLite)</h3><ul>{history}</ul></body></html>""".encode()


class Handler(BaseHTTPRequestHandler):
    def send_page(self, content: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        self.send_page(page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(min(length, 2000)).decode("utf-8", "replace"))
        expression = form.get("expression", [""])[0].strip()[:100]
        try:
            value = calculate(expression)
            result = str(int(value)) if float(value).is_integer() else f"{value:.6g}"
        except ZeroDivisionError:
            self.send_page(page(error="You can't divide by zero")); return
        except (ValueError, SyntaxError, TypeError) as exc:
            self.send_page(page(error=f"Can't work out '{expression}': {exc}")); return
        with connect() as connection:
            connection.execute("INSERT INTO history (expression, result) VALUES (?, ?)", (expression, result))
        self.send_page(page(result=f"{expression} = {result}"))

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"Calculator on http://{HOST}:{PORT}", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
