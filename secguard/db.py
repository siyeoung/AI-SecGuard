"""MySQL persistence; SQLite is only used by the migration CLI."""
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from .config import get_db_config
from .rules import evaluate,RULES
from .fixtures import sample

SCHEMA = [
"""CREATE TABLE IF NOT EXISTS settings (
    setting_key VARCHAR(100) PRIMARY KEY,
    setting_value TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin""",
"""CREATE TABLE IF NOT EXISTS assets (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(60) NOT NULL, address VARCHAR(100) NOT NULL,
    kind ENUM('demo','linux') NOT NULL, created_at VARCHAR(40) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin""",
"""CREATE TABLE IF NOT EXISTS scans (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    asset_id BIGINT UNSIGNED NOT NULL,
    source VARCHAR(40) NOT NULL, created_at VARCHAR(40) NOT NULL,
    score INT NULL, coverage INT NOT NULL,
    INDEX idx_scans_asset (asset_id,id),
    CONSTRAINT scans_asset_fk FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin""",
"""CREATE TABLE IF NOT EXISTS findings (
    scan_id BIGINT UNSIGNED NOT NULL, rule_id VARCHAR(32) NOT NULL,
    status ENUM('pass','fail','unknown') NOT NULL,
    severity ENUM('High','Medium','Low') NOT NULL,
    payload LONGTEXT NOT NULL, state ENUM('open','in_progress','resolved') NULL,
    PRIMARY KEY(scan_id,rule_id),
    CONSTRAINT findings_scan_fk FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin""",
"""CREATE TABLE IF NOT EXISTS analyses (
    scan_id BIGINT UNSIGNED PRIMARY KEY,
    provider VARCHAR(40) NOT NULL, model VARCHAR(100) NOT NULL, response LONGTEXT NOT NULL, created_at VARCHAR(40) NOT NULL,
    CONSTRAINT analyses_scan_fk FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"""
]
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class Result:
    def __init__(self,rows,rowcount,lastrowid):
        self.rows=rows; self.rowcount=rowcount; self.lastrowid=lastrowid
    def fetchone(self):return self.rows[0] if self.rows else None
    def fetchall(self):return self.rows
    def __iter__(self):return iter(self.rows)

class Connection:
    def __init__(self,raw):self.raw=raw
    def execute(self,sql,params=()):
        cur=self.raw.cursor(dictionary=True)
        try:
            cur.execute(sql.replace("?","%s"),params)
            rows=cur.fetchall() if cur.with_rows else []
            return Result(rows,cur.rowcount,cur.lastrowid)
        finally:cur.close()
    def executemany(self,sql,params):
        if not params:return
        cur=self.raw.cursor()
        try:cur.executemany(sql.replace("?","%s"),params)
        finally:cur.close()

@contextmanager
def connect():
    import mysql.connector
    # FOUND_ROWS makes an unchanged update report matched rows, not only changed rows.
    from mysql.connector.constants import ClientFlag
    raw=mysql.connector.connect(**get_db_config(),client_flags=[ClientFlag.FOUND_ROWS])
    try:
        yield Connection(raw)
        raw.commit()
    except BaseException:
        raw.rollback()
        raise
    finally:raw.close()

def initialize_schema():
    with connect() as conn:
        for sql in SCHEMA:conn.execute(sql)

def scan_insert(db,asset_id,source,evidence):
    report=evaluate(evidence)
    sid=db.execute("INSERT INTO scans(asset_id,source,created_at,score,coverage) VALUES(?,?,?,?,?)",
                   (asset_id,source,now(),report["score"],report["coverage"])).lastrowid
    db.executemany("INSERT INTO findings(scan_id,rule_id,status,severity,payload,state) VALUES(?,?,?,?,?,?)",
                   [(sid,f["id"],f["status"],f["severity"],json.dumps(f,ensure_ascii=False),"open" if f["status"]=="fail" else None) for f in report["findings"]])
    return sid
def init():
    initialize_schema()
    with connect() as conn:
        if not conn.execute("SELECT 1 FROM settings WHERE setting_key='seeded'").fetchone():
            for name,address,scen in [("WEB-01","LAB / Web server","vulnerable"),("DB-01","LAB / Database server","hardened")]:
                aid=conn.execute("INSERT INTO assets(name,address,kind,created_at) VALUES(?,?,?,?)",(name,address,"demo",now())).lastrowid
                scan_insert(conn,aid,"demo:"+scen,sample(scen))
            conn.execute("INSERT INTO settings(setting_key,setting_value) VALUES('seeded','1')")

def get_assets(db):
    return db.execute("""
    SELECT a.*, s.id AS scan_id, s.score, s.coverage, s.created_at AS scanned_at, s.source,
    (SELECT COUNT(*) FROM findings f WHERE f.scan_id=s.id AND f.status='fail') AS failures
    FROM assets a LEFT JOIN scans s ON s.id=(SELECT MAX(id) FROM scans WHERE asset_id=a.id) ORDER BY a.id
    """).fetchall()
def get_scans(db):
    return db.execute("""
    SELECT s.*, a.name AS asset_name,a.kind,
    (SELECT COUNT(*) FROM findings f WHERE f.scan_id=s.id AND f.status='fail') AS failures
    FROM scans s JOIN assets a ON a.id=s.asset_id ORDER BY s.id DESC
    """).fetchall()
def get_detail(db,sid):
    row=db.execute("SELECT s.*, a.name AS asset_name,a.kind FROM scans s JOIN assets a ON a.id=s.asset_id WHERE s.id=?",(sid,)).fetchone()
    if not row:return None
    report=dict(row)
    items=[dict(json.loads(r["payload"]),state=r["state"]) for r in db.execute("SELECT payload,state FROM findings WHERE scan_id=?",(sid,))]
    order={r.id:i for i,r in enumerate(RULES)}
    report["findings"]=sorted(items,key=lambda f:order.get(f["id"],999))
    report["analysis"]=db.execute("SELECT provider,model,response,created_at FROM analyses WHERE scan_id=?",(sid,)).fetchone()
    return report

def save_analysis(db,sid,analysis):
    # Lock the parent row during the short save transaction, not during inference.
    if not db.execute("SELECT id FROM scans WHERE id=? FOR UPDATE",(sid,)).fetchone():
        return None
    provider,model,response=analysis["provider"],analysis["model"],analysis["response"]
    stamp=now()
    if db.execute("SELECT scan_id FROM analyses WHERE scan_id=?",(sid,)).fetchone():
        db.execute("UPDATE analyses SET provider=?,model=?,response=?,created_at=? WHERE scan_id=?",(provider,model,response,stamp,sid))
    else:
        db.execute("INSERT INTO analyses(scan_id,provider,model,response,created_at) VALUES(?,?,?,?,?)",(sid,provider,model,response,stamp))
    return {"provider":provider,"model":model,"response":response,"created_at":stamp}
