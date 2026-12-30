"""Read our generated secrets file; no execution, no dotenv dependency."""
import os
from pathlib import Path
BASE=Path(__file__).resolve().parents[1]
def get_db_config():
    values={}
    path=BASE/".env"
    if path.is_file():
        for raw in path.read_text(encoding="utf-8").splitlines():
            key,sep,value=raw.partition("=")
            if sep and key.strip() in {"SECGUARD_DB_PASSWORD"}:
                values[key.strip()]=value.strip()
    passwd=os.environ.get("SECGUARD_DB_PASSWORD",values.get("SECGUARD_DB_PASSWORD",""))
    if not passwd:
        raise RuntimeError("먼저 python3 configure.py를 실행하세요.")
    return dict(host="127.0.0.1",port=3307,database="secguard",user="secguard_app",
                password=passwd,charset="utf8mb4",connection_timeout=8,autocommit=False)
