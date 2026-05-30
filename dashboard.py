from flask import Flask, render_template_string, jsonify, request
import sqlite3

app, DB = Flask(__name__), 'siem_database.db'

HTML = """<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>SIEM Dashboard Pro</title><script src="https://cdn.jsdelivr.net/npm/chart.js"></script><style>body{font-family:'Segoe UI',Tahoma,Geneva,Verdana,sans-serif;background-color:#f0f2f5;margin:0;padding:20px;color:#333}.header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}h1{color:#1a237e;margin:0;display:flex;align-items:center}.status-indicator{display:flex;align-items:center;gap:8px;font-size:.9rem;color:#666;background:#fff;padding:8px 15px;border-radius:20px;box-shadow:0 2px 4px rgba(0,0,0,.05)}.dot{width:10px;height:10px;background-color:#4caf50;border-radius:50%;display:inline-block;animation:blink 2s infinite}@keyframes blink{0%,100%{opacity:.4}50%{opacity:1}}.stats-container{display:flex;gap:20px;margin-bottom:20px}.stat-card{flex:1;background:#fff;padding:20px;border-radius:8px;box-shadow:0 4px 6px rgba(0,0,0,.05);text-align:center;border-left:5px solid #1a237e}.stat-card h3{margin:0;font-size:1rem;color:#666;text-transform:uppercase;letter-spacing:1px}.stat-card .value{font-size:2.5rem;font-weight:700;margin-top:10px;color:#333}.stat-critical{border-left-color:#c62828}.stat-high{border-left-color:#ef6c00}.stat-medium{border-left-color:#eab308}.charts-grid{display:grid;grid-template-columns:1fr 2fr;gap:20px;margin-bottom:20px}.chart-container{background:#fff;padding:20px;border-radius:8px;box-shadow:0 4px 6px rgba(0,0,0,.05);display:flex;flex-direction:column;align-items:center;justify-content:center}.table-section{background:#fff;padding:20px;border-radius:8px;box-shadow:0 4px 6px rgba(0,0,0,.05)}.toolbar{display:flex;gap:15px;margin-bottom:15px}.toolbar input,.toolbar select{padding:10px 15px;border:1px solid #ccc;border-radius:5px;font-size:1rem;outline:0;flex:1}.toolbar input:focus,.toolbar select:focus{border-color:#1a237e}.table-wrapper{overflow-x:auto;max-height:400px;overflow-y:auto}table{width:100%;border-collapse:collapse;background:#fff;border-radius:8px}th,td{padding:12px 15px;text-align:left;border-bottom:1px solid #ddd;font-size:.95em}th{background-color:#e8eaf6;color:#1a237e;font-weight:700;text-transform:uppercase;font-size:.85em;position:sticky;top:0;z-index:10}tr:hover{background-color:#f5f5f5}.new-row{animation:highlight 1.5s ease-out}@keyframes highlight{0%{background-color:#e8eaf6}100%{background-color:transparent}}.Critical{background:#ffebee;color:#c62828;padding:5px 10px;border-radius:12px;font-weight:700;font-size:.85em}.High{background:#fff3e0;color:#ef6c00;padding:5px 10px;border-radius:12px;font-weight:700;font-size:.85em}.Medium{background:#fef9c3;color:#ca8a04;padding:5px 10px;border-radius:12px;font-weight:700;font-size:.85em}</style></head><body>
<div class="header"><h1><svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="#1a237e" style="margin-right:12px"><path d="M12 2C9.243 2 7 4.243 7 7v3H6c-1.103 0-2 .897-2 2v8c0 1.103.897 2 2 2h12c1.103 0 2-.897 2-2v-8c0-1.103-.897-2-2-2h-1V7c0-2.757-2.243-5-5-5zm6 10v8H6v-8h12zm-9-3V7c0-1.654 1.346-3 3-3s3 1.346 3 3v3H9z"/></svg>SIEM Analytics Pro</h1><div class="status-indicator"><span class="dot"></span>Live-мониторинг</div></div>
<div class="stats-container"><div class="stat-card"><h3>Инцидентов</h3><div class="value" id="count-total">0</div></div><div class="stat-card stat-critical"><h3>Critical</h3><div class="value" id="count-critical" style="color:#c62828">0</div></div><div class="stat-card stat-high"><h3>High</h3><div class="value" id="count-high" style="color:#ef6c00">0</div></div><div class="stat-card stat-medium"><h3>Medium</h3><div class="value" id="count-medium" style="color:#eab308">0</div></div></div>
<div class="charts-grid"><div class="chart-container"><h3 style="margin-top:0;margin-bottom:20px">Статистика</h3><div style="position:relative;height:250px;width:100%"><canvas id="severityChart"></canvas></div></div><div class="chart-container"><h3 style="margin-top:0;margin-bottom:20px">Активность</h3><div style="position:relative;height:250px;width:100%"><canvas id="activityChart"></canvas></div></div></div>
<div class="table-section"><div class="toolbar"><input type="text" id="searchInput" placeholder="Поиск..."><select id="severityFilter" style="flex:0;min-width:200px"><option value="All">Все уровни</option><option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option></select></div><div class="table-wrapper"><table><thead><tr><th>ID</th><th>Время</th><th>Уровень</th><th>IP-адрес</th><th>Описание</th></tr></thead><tbody id="alerts-table-body"></tbody></table></div></div>
<script>
const sevChart = new Chart(document.getElementById('severityChart').getContext('2d'), {type:'doughnut',data:{labels:['Critical','High','Medium'],datasets:[{data:[0,0,0],backgroundColor:['#c62828','#ef6c00','#eab308'],borderWidth:2,borderColor:'#fff'}]},options:{responsive:true,maintainAspectRatio:false,cutout:'65%'}});
const actChart = new Chart(document.getElementById('activityChart').getContext('2d'), {type:'line',data:{labels:[],datasets:[{data:[],borderColor:'#1a237e',backgroundColor:'rgba(26,35,126,0.1)',fill:true,tension:0.3,pointBackgroundColor:'#ef6c00'}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{y:{beginAtZero:true},x:{grid:{display:false}}}}});
let lastId = 0;
async function update() {
    const res = await fetch(`/api/data?search=${encodeURIComponent(document.getElementById('searchInput').value)}&severity=${encodeURIComponent(document.getElementById('severityFilter').value)}`);
    const d = await res.json();
    document.getElementById('count-total').innerText = d.total;
    ['critical','high','medium'].forEach(s => document.getElementById(`count-${s}`).innerText = d.stats[s.charAt(0).toUpperCase()+s.slice(1)] || 0);
    sevChart.data.datasets[0].data = [d.stats.Critical||0, d.stats.High||0, d.stats.Medium||0]; sevChart.update();
    actChart.data.labels = d.timeline.labels; actChart.data.datasets[0].data = d.timeline.data; actChart.update();
    document.getElementById('alerts-table-body').innerHTML = d.alerts.length ? d.alerts.map(a => `<tr ${lastId>0&&a.id>lastId?'class="new-row"':''}><td>${a.id}</td><td>${a.timestamp}</td><td><span class="${a.severity}">${a.severity}</span></td><td><strong>${a.attacker_ip}</strong></td><td>${a.description}</td></tr>`).join('') : '<tr><td colspan="5" style="text-align:center;padding:30px">Нет данных</td></tr>';
    if(d.alerts.length && !document.getElementById('searchInput').value && document.getElementById('severityFilter').value==='All') lastId = d.alerts[0].id;
}
['searchInput','severityFilter'].forEach(id => document.getElementById(id).addEventListener(id==='searchInput'?'input':'change', update));
update(); setInterval(update, 3000);
</script></body></html>"""

@app.route('/')
def index(): return render_template_string(HTML)

@app.route('/api/data')
def get_data():
    with sqlite3.connect(DB, timeout=10) as conn:
        c = conn.cursor()
        c.execute("PRAGMA journal_mode=WAL;")
        s, f = request.args.get('search',''), request.args.get('severity','All')
        q, p = "SELECT a.id, a.timestamp, a.attacker_ip, a.description, r.severity FROM alerts a JOIN rules r ON a.rule_id=r.id WHERE 1=1", []
        if f != 'All': q += ' AND r.severity=?'; p.append(f)
        if s: q += ' AND (a.attacker_ip LIKE ? OR a.description LIKE ?)'; p.extend([f'%{s}%']*2)
        alerts = [{"id":r[0],"timestamp":r[1],"attacker_ip":r[2],"description":r[3],"severity":r[4]} for r in c.execute(f"{q} ORDER BY a.id DESC LIMIT 50", p).fetchall()]
        stats = dict(c.execute("SELECT r.severity, COUNT(a.id) FROM alerts a JOIN rules r ON a.rule_id=r.id GROUP BY r.severity").fetchall())
        tl = c.execute("SELECT strftime('%H:%M', timestamp) as m, COUNT(id) FROM alerts GROUP BY m ORDER BY m ASC").fetchall()
    return jsonify({"alerts": alerts, "stats": stats, "total": sum(stats.values()), "timeline": {"labels": [x[0] for x in tl], "data": [x[1] for x in tl]}})

if __name__ == '__main__': app.run(port=5000)