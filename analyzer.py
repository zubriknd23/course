import sqlite3, time
from datetime import datetime

DB = 'siem_database.db'
RULES = [
    ('auth_failed',4,45,'High','Брутфорс SSH'), ('confidential_file_read',1,60,'Critical','Чтение конф. файлов'), ('db_query_denied',3,60,'High','СУБД: Запрещенные запросы'),
    ('rdp_auth_failed',4,45,'High','Брутфорс RDP'), ('web_sqli_payload',1,30,'Critical','SQLi'), ('web_xss_string',1,30,'High','XSS'),
    ('port_scan_syn',3,30,'Medium','SYN скан'), ('suspicious_user_agent',1,30,'Medium','Странный User-Agent'), ('malware_c2_beacon',3,60,'Critical','C2-сервер'),
    ('ransomware_file_modify',3,30,'Critical','Ransomware'), ('privilege_escalation',1,30,'High','Sudo повышение'), ('data_exfiltration',1,60,'Critical','FTP утечка')
]

def main():
    with sqlite3.connect(DB, timeout=10) as conn:
        c = conn.cursor()
        c.executescript("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT UNIQUE, threshold INTEGER, timeframe INTEGER, severity TEXT, description TEXT); CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, rule_id INTEGER, attacker_ip TEXT, description TEXT); CREATE INDEX IF NOT EXISTS idx_alerts_search ON alerts(rule_id, attacker_ip, timestamp);")
        c.executemany("INSERT OR IGNORE INTO rules (event_type, threshold, timeframe, severity, description) VALUES (?,?,?,?,?)", RULES)
        print("[*] Анализатор запущен...")
        while True:
            for r_id, ev, th, tf, desc in c.execute("SELECT id, event_type, threshold, timeframe, description FROM rules").fetchall():
                tm = f"-{tf} seconds"
                for ip, cnt in c.execute("SELECT src_ip, COUNT(*) as cnt FROM raw_logs WHERE event_type=? AND datetime(timestamp)>=datetime('now',?,'localtime') GROUP BY src_ip HAVING cnt>=?", (ev, tm, th)).fetchall():
                    if not c.execute("SELECT 1 FROM alerts WHERE rule_id=? AND attacker_ip=? AND datetime(timestamp)>=datetime('now',?,'localtime')", (r_id, ip, tm)).fetchone():
                        a_desc = f"{desc} ({cnt} за {tf} сек)"
                        c.execute("INSERT INTO alerts (timestamp, rule_id, attacker_ip, description) VALUES (?,?,?,?)", (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), r_id, ip, a_desc))
                        print(f"[!] {a_desc} | IP: {ip}")
            conn.commit()
            time.sleep(1.5)

if __name__ == '__main__': main()