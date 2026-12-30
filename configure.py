"""Create local-only secrets once. Never print them, never overwrite them."""
import os
import secrets
from pathlib import Path
BASE=Path(__file__).resolve().parent
path=BASE/".env"
try:
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
except FileExistsError:
    print(".env가 이미 존재합니다. 기존 설정을 보존합니다.")
else:
    with os.fdopen(fd,"w",encoding="utf-8") as f:
        f.write("SECGUARD_DB_PASSWORD="+secrets.token_urlsafe(30)+"\n")
        f.write("MYSQL_ROOT_PASSWORD="+secrets.token_urlsafe(35)+"\n")
    print(".env 생성 완료. 비밀번호는 화면에 출력하지 않습니다.")
