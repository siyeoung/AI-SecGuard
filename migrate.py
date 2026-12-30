"""One-time v0.1 SQLite → v0.2 MySQL migration. Never writes the source."""
import argparse
import sqlite3
from pathlib import Path
from secguard import db

# Fixed table and column names; no SQL identifiers from input.
TABLES=[
    ("settings",("key","value"),("setting_key","setting_value")),
    ("assets",("id","name","address","kind","created_at"),("id","name","address","kind","created_at")),
    ("scans",("id","asset_id","source","created_at","score","coverage"),("id","asset_id","source","created_at","score","coverage")),
    ("findings",("scan_id","rule_id","status","severity","payload","state"),("scan_id","rule_id","status","severity","payload","state")),
]
def load_source(path):
    path=Path(path).expanduser().resolve(strict=True)
    if not path.is_file():raise ValueError("원본 SQLite 파일을 확인하세요.")
    con=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)
    try:
        con.execute("BEGIN")
        if con.execute("PRAGMA quick_check").fetchall()!=[("ok",)]:
            raise ValueError("SQLite 무결성 검증 실패")
        if con.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("SQLite 외래키 검증 실패")
        rows={}
        for table,src,dst in TABLES:
            columns=",".join('"'+c+'"' for c in src)
            rows[table]=con.execute(f"SELECT {columns} FROM {table}").fetchall()
        if ("seeded","1") not in rows["settings"]:
            raise ValueError("v0.1 초기화 표식이 없습니다. 원본 DB를 확인하세요.")
        return rows
    finally:con.close()

def import_rows(conn,rows):
    for tab in [x[0] for x in TABLES]+["analyses"]:
        if conn.execute(f"SELECT COUNT(*) AS n FROM {tab}").fetchone()["n"]:
            raise ValueError("MySQL 대상이 비어 있지 않습니다. 덮어쓰지 않고 중단합니다.")
    for table,src,dst in TABLES:
        colstr=",".join(dst)
        placeholders=",".join("?" for _ in dst)
        conn.executemany(f"INSERT INTO {table}({colstr}) VALUES({placeholders})",rows[table])
    # Compare every original value, not only counts. Sort by full tuple repr to handle NULL.
    for table,src,dst in TABLES:
        target=conn.execute(f"SELECT {','.join(dst)} FROM {table}").fetchall()
        converted=[tuple(row[c] for c in dst) for row in target]
        if sorted(converted,key=repr)!=sorted(rows[table],key=repr):
            raise RuntimeError(f"{table}: 이전 값 검증 실패. 전체 트랜잭션을 취소합니다.")
    return {table:len(rows[table]) for table,_,_ in TABLES}
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source",required=True,help="v0.1 data/secguard.db file")
    args=ap.parse_args()
    try:
        rows=load_source(args.source)
        db.initialize_schema()
        with db.connect() as conn:
            counts=import_rows(conn,rows)
        print("마이그레이션 완료 및 모든 값 검증 성공:",counts)
        print("기존 SQLite 원본은 수정하지 않았습니다.")
    except (OSError,sqlite3.Error,ValueError,RuntimeError) as exc:
        ap.exit(1,f"마이그레이션 중단: {exc}\n")
if __name__=="__main__":main()
