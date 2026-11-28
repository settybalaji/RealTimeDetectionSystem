"""Small Flask dashboard that shows alerts in real time."""
from flask import Flask, jsonify

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Real-Time IDS</title>
<style>
body{font-family:-apple-system,Segoe UI,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
header{padding:16px 24px;background:#1e293b;font-size:20px;font-weight:600}
.cards{display:flex;gap:12px;padding:16px 24px;flex-wrap:wrap}
.card{background:#1e293b;border-radius:8px;padding:12px 18px;min-width:130px}
.card b{display:block;font-size:26px}
table{width:calc(100% - 48px);margin:0 24px 24px;border-collapse:collapse;background:#1e293b;border-radius:8px}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid #334155;font-size:14px}
.CRITICAL{color:#f0abfc}.HIGH{color:#f87171}.MEDIUM{color:#fbbf24}
</style></head><body>
<header>Real-Time Intrusion Detection System</header>
<div class="cards" id="cards"></div>
<table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Source</th><th>Detail</th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
async function refresh(){
  const d = await (await fetch('/api/data')).json();
  let c = '<div class="card">Packets<b>'+d.packets+'</b></div>';
  c += '<div class="card">Total alerts<b>'+d.alerts.length+'</b></div>';
  for (const [k,v] of Object.entries(d.counts)) c += '<div class="card">'+k+'<b>'+v+'</b></div>';
  document.getElementById('cards').innerHTML = c;
  document.getElementById('rows').innerHTML = d.alerts.map(a =>
    '<tr><td>'+new Date(a.ts*1000).toLocaleTimeString()+'</td><td class="'+a.severity+'">'+a.severity+
    '</td><td>'+a.type+'</td><td>'+a.src+'</td><td>'+a.detail+'</td></tr>').join('');
}
refresh(); setInterval(refresh, 1500);
</script></body></html>"""


def create_app(store):
    app = Flask(__name__)

    @app.route("/")
    def index():
        return PAGE

    @app.route("/api/data")
    def data():
        return jsonify(store.snapshot())

    return app
