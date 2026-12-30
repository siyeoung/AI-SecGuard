"""Read-only connection verification. Does not initialize or modify the database."""
from secguard import db
if __name__=="__main__":
    with db.connect() as conn:
        result=conn.execute("SELECT VERSION() AS version, DATABASE() AS db_name, CURRENT_USER() AS account").fetchone()
        print("MySQL 연결 성공:",result)
        tables={r["table_name"] for r in conn.execute("SELECT TABLE_NAME AS table_name FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()")}
        for name in ("settings","assets","scans","findings","analyses"):
            if name in tables:print(name,conn.execute(f"SELECT COUNT(*) AS n FROM {name}").fetchone()["n"])
        if not tables:print("테이블 초기화 전입니다. 기존 v0.1 DB가 있다면 먼저 migrate.py를 실행하세요.")
