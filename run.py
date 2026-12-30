import os
import uvicorn

if __name__ == "__main__":
    # 기본 로컬 AI 모델 설정
    os.environ.setdefault("SECGUARD_OLLAMA_MODEL", "qwen2.5:3b")

    uvicorn.run(
        "secguard.app:app",
        host="127.0.0.1",
        port=8000,
        proxy_headers=False
    )