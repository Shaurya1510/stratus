// A to-do list in plain Node.js. No dependencies; the list is saved to a JSON file.
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const DATA = path.join(process.env.STRATUS_DATA_DIR || __dirname, "todos.json");

function load() {
  try { return JSON.parse(fs.readFileSync(DATA, "utf8")); } catch { return []; }
}
function save(todos) { fs.writeFileSync(DATA, JSON.stringify(todos, null, 2)); }
const escape = (text) => String(text).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

function page(todos) {
  const items = todos.map((todo, i) => `<li class="${todo.done ? "done" : ""}">
    <form method="post" action="/toggle"><input type="hidden" name="i" value="${i}"><button class="tick">${todo.done ? "✔" : "○"}</button></form>
    <span>${escape(todo.text)}</span>
    <form method="post" action="/delete"><input type="hidden" name="i" value="${i}"><button class="del">✕</button></form></li>`).join("");
  const left = todos.filter((todo) => !todo.done).length;
  return `<!doctype html><html><head><meta charset="utf-8"><title>To-do</title><style>
body{font-family:system-ui,sans-serif;background:#0b1020;color:#e9ecf5;max-width:560px;margin:40px auto;padding:0 16px}
h1{color:#9b8cff}input[name=text]{width:70%;padding:10px;border-radius:8px;border:1px solid #394267;background:#101526;color:#e9ecf5}
button{background:#7667ef;color:#fff;border:0;border-radius:8px;padding:10px 14px;cursor:pointer}
ul{list-style:none;padding:0}li{display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid #222a48}
li span{flex:1}li.done span{text-decoration:line-through;color:#7d86a8}.tick,.del{background:#222a48;padding:6px 10px}
</style></head><body><h1>To-do</h1><form method="post" action="/add"><input name="text" placeholder="What needs doing?" autofocus required>
<button>Add</button></form><ul>${items || "<li>Nothing to do 🎉</li>"}</ul><p>${left} left · ${todos.length} total</p></body></html>`;
}

function readForm(request, done) {
  let body = "";
  request.on("data", (chunk) => { body += chunk; if (body.length > 5000) request.destroy(); });
  request.on("end", () => done(new URLSearchParams(body)));
}

http.createServer((request, response) => {
  if (request.method === "POST") {
    readForm(request, (form) => {
      const todos = load();
      const i = Number(form.get("i"));
      if (request.url === "/add" && form.get("text")) todos.push({ text: form.get("text").slice(0, 120), done: false });
      if (request.url === "/toggle" && todos[i]) todos[i].done = !todos[i].done;
      if (request.url === "/delete" && todos[i]) todos.splice(i, 1);
      save(todos);
      response.writeHead(303, { Location: "/" }).end();
    });
    return;
  }
  if (request.url === "/api/todos") {
    response.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(load()));
    return;
  }
  response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(page(load()));
}).listen(PORT, HOST, () => console.log(`To-do on http://${HOST}:${PORT}`));
