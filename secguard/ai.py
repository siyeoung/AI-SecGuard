"""Ollama local-only analysis with minimized rule-derived evidence."""
import json
import re
import os
import http.client
import threading
from .rules import RULES

MODEL_PATTERN=r"[A-Za-z0-9_.:-]{1,100}"
INFERENCE_LOCK=threading.Lock()

class AnalysisBusy(RuntimeError):pass

def configured_model():
    model=os.environ.get("SECGUARD_OLLAMA_MODEL","").strip()
    return model if re.fullmatch(MODEL_PATTERN,model) and "cloud" not in model.lower() else None

def prompt_for(report):
    rules={r.id:r for r in RULES}
    facts=[]
    for item in report["findings"]:
        rule=rules.get(item.get("id"))
        if not rule or item.get("status")!="fail":continue
        observed=str(item.get("observed",""))
        # Allow only expected evidence formats, even if imported historical DB was edited.
        if rule.field.endswith("_mode"):
            valid=bool(re.fullmatch(r"mode=[0-7]{4}, uid=[0-9]{1,10}, 일반파일=(True|False)",observed))
        elif rule.field in {"ssh_root_login","ssh_password_auth","ssh_empty_passwords"}:
            valid=observed in {"yes","no","prohibit-password","without-password","forced-commands-only"}
        else:
            valid=bool(re.fullmatch(r"-?[0-9]{1,10}",observed))
        facts.append({"id":rule.id,"title":rule.title,"severity":rule.severity,
                      "observed":observed if valid else "증거 검토 필요",
                      "criterion":rule.criterion,"risk":rule.risk,"remedy":rule.remedy})
    if not facts:raise ValueError("분석할 취약 판정이 없습니다.")
    return ( 
    "당신은 Linux 보안점검 분석 보조 시스템입니다.\n"
    "제공된 사실만 근거로 한국어로 분석하세요.\n"
    "모든 점검 ID를 누락이나 중복 없이 포함하세요.\n"
    "위험도와 기존 판정은 변경하지 마세요.\n"
    "확인되지 않은 사실은 생성하지 마세요.\n"
    "각 설명은 한 문장으로 간결하게 작성하세요.\n"
    "실제 조치를 실행하지 마세요.\n"
    "아래 구조의 JSON 객체로만 응답하세요.\n\n"
    '{"items": [{"id": "점검 ID", '
    '"review": "관리자 검토 의견", '
    '"verification": "조치 후 검증 방법", '
    '"caution": "변경 전 주의사항"}]}\n\n'
    "점검 데이터:\n"
    + json.dumps(facts, ensure_ascii=False, indent=2)
)

def validate_analysis(text, report): 
    try:
        result = json.loads(text)
    except json.JSONDecodeError:
        raise RuntimeError("AI 응답이 올바른 JSON 형식이 아닙니다.")

    if not isinstance(result, dict):
        raise RuntimeError("AI 응답 구조가 올바르지 않습니다.")

    items = result.get("items")

    if not isinstance(items, list):
        raise RuntimeError("AI 분석 항목이 누락되었습니다.")

    known_ids = {rule.id for rule in RULES}
    expected_ids = {
        item["id"]
        for item in report["findings"]
        if item["status"] == "fail"
        and item["id"] in known_ids
    }

    seen_ids = set()

    for item in items:
        if not isinstance(item, dict):
            raise RuntimeError("AI 분석 항목의 형식이 잘못되었습니다.")

        item_id = item.get("id")

        if not isinstance(item_id, str) or item_id not in expected_ids:
            raise RuntimeError("존재하지 않는 점검 ID입니다.")

        if item_id in seen_ids:
            raise RuntimeError("중복된 점검 ID가 발견되었습니다.")

        seen_ids.add(item_id)

        for field in ("review", "verification", "caution"):
            value = item.get(field)

            if not isinstance(value, str) or not value.strip():
                raise RuntimeError(f"AI 필수 항목 누락: {field}")

    if seen_ids != expected_ids:
        raise RuntimeError("일부 취약 항목의 AI 분석이 누락되었습니다.")

    if len(text) > 12000:
        raise RuntimeError("AI 응답의 허용 크기를 초과했습니다.")

    return text

def analyze(report):
    model=configured_model()
    if not model:raise ValueError("SECGUARD_OLLAMA_MODEL에 설치한 로컬 모델명을 설정하세요.")
    prompt=prompt_for(report)
    payload={"model":model,"stream":False,"format": "json","options":{"num_predict":1600,"temperature":0.2},"prompt":prompt}
    if not INFERENCE_LOCK.acquire(blocking=False):
        raise AnalysisBusy("다른 AI 분석이 진행 중입니다. 완료 후 다시 실행하세요.")
    conn=None
    try:
        conn=http.client.HTTPConnection("127.0.0.1",11434,timeout=180)
        conn.request("POST","/api/generate",json.dumps(payload,ensure_ascii=False).encode("utf-8"),
                     {"Content-Type":"application/json"})
        response=conn.getresponse()
        body=response.read(65537)
        if response.status!=200 or len(body)>65536:
            raise RuntimeError("Ollama 응답 오류 또는 응답 크기 초과입니다. 서버 및 설치 모델을 확인하세요.")
        data=json.loads(body)
        if not isinstance(data,dict):
            raise RuntimeError("Ollama 응답 형식이 올바르지 않습니다.")
        text=data.get("response")
        if data.get("done_reason") == "length":  
            raise RuntimeError("AI 답변이 출력 제한에 도달했습니다. 재분석이 필요합니다.")  
        if data.get("done") is not True or not isinstance(text,str) or not text.strip():
            raise RuntimeError("Ollama 응답이 완료되지 않았거나 비어 있습니다.")
        
        validated_text = validate_analysis(text.strip(), report)

        return { 
            "provider": "ollama",
            "model": model,
            "response": validated_text
        }
    except (OSError,http.client.HTTPException,ValueError) as exc:
        raise RuntimeError("로컬 Ollama 서버에 연결할 수 없거나 응답이 올바르지 않습니다.") from exc
    finally:
        try:
            if conn:conn.close()
        finally:INFERENCE_LOCK.release()
