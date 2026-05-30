import sqlite3, random, time
from datetime import datetime

DB, BURSTS = 'siem_database.db', {'auth_failed', 'rdp_auth_failed', 'port_scan_syn', 'db_query_denied', 'malware_c2_beacon', 'ransomware_file_modify'}
HOSTS = ['server-db-01', 'file-server-hr', 'web-gateway', 'auth-pod-primary', 'api-router-edge', 'backup-nas-02']
IPS = ['185.220.101.5', '45.134.144.12', '91.241.19.200', '103.204.14.55', '141.98.10.11', '193.56.28.99', '84.201.133.4', '42.112.20.150', '198.51.100.72', '203.0.113.5', '172.67.182.11', '104.21.43.8', '13.244.50.12', '18.156.44.201', '195.201.201.201']
EVENTS = [
    (('auth_success','sshd','user_ivan'),0), (('auth_success','sshd','user_anna'),0), (('db_query_success','postgresql','app_user'),0), (('file_read_normal','fs_monitor','user_sergey'),0), (('http_get_200','nginx','guest'),0), (('backup_started','backup_service','cron'),0), (('api_req_valid','api','dev_key'),0),
    (('auth_failed','sshd','admin'),1), (('auth_failed','sshd','root'),1), (('db_query_denied','postgresql','guest'),1), (('confidential_file_read','fs_monitor','user_john'),1), (('rdp_auth_failed','xrdp','administrator'),1), (('web_sqli_payload','nginx','anonymous'),1), (('web_xss_string','nginx','anonymous'),1),
    (('port_scan_syn','firewall','unknown'),1), (('suspicious_user_agent','nginx','zgrab'),1), (('malware_c2_beacon','dns_resolver','infected'),1), (('ransomware_file_modify','fs_monitor','user_crypto'),1), (('privilege_escalation','sudo','user_guest'),1), (('data_exfiltration','ftp_server','backup_user'),1)
]

def main():
    with sqlite3.connect(DB, timeout=10) as conn:
        conn.executescript("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS raw_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, source_host TEXT, service TEXT, event_type TEXT, user_name TEXT, src_ip TEXT, payload TEXT); CREATE INDEX IF NOT EXISTS idx_raw_logs_search ON raw_logs(event_type, timestamp, src_ip);")
        print("[*] Сборщик запущен...")
        while True:
            ev, is_atk = random.choice(EVENTS)
            ip = random.choice(IPS) if is_atk else (random.choice(['192.168.1.150','10.0.0.5']) if random.random()<0.3 else f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}")
            log = (random.choice(HOSTS), ev[1], ev[0], ev[2], ip, f'{{"info":"Simulated","status":{random.choice([200,403,404,500])}}}')
            batch = [(datetime.now().strftime('%Y-%m-%d %H:%M:%S'), *log) for _ in range(random.randint(4,6) if log[2] in BURSTS else 1)]
            conn.executemany('INSERT INTO raw_logs (timestamp, source_host, service, event_type, user_name, src_ip, payload) VALUES (?,?,?,?,?,?,?)', batch)
            conn.commit()
            time.sleep(0.4)

if __name__ == '__main__': main()