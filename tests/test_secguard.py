"""Unit and API tests using an explicitly test-only SQLite SQL adapter.
Production uses MySQL exclusively. The adapter cannot validate MySQL server behavior.
"""
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch,MagicMock
from fastapi.testclient import TestClient
from secguard import db
from secguard.app import app
from secguard.ai import prompt_for,configured_model,validate_analysis
from secguard.fixtures import sample
from secguard.rules import evaluate
from secguard.schema import Evidence
from migrate import load_source,import_rows

SCHEMA="""
CREATE TABLE settings(setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL);
CREATE TABLE assets(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,address TEXT NOT NULL,kind TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE scans(id INTEGER PRIMARY KEY AUTOINCREMENT,asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,source TEXT NOT NULL,created_at TEXT NOT NULL,score INTEGER,coverage INTEGER NOT NULL);
CREATE TABLE findings(scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,rule_id TEXT NOT NULL,status TEXT NOT NULL,severity TEXT NOT NULL,payload TEXT NOT NULL,state TEXT,PRIMARY KEY(scan_id,rule_id));
CREATE TABLE analyses(scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,provider TEXT NOT NULL,model TEXT NOT NULL,response TEXT NOT NULL,created_at TEXT NOT NULL);
"""
def analysis_response(report, review="검토용 AI 분석"):
    return json.dumps({
        "items": [
            {
                "id": finding["id"],
                "review": review,
                "verification": "점검 기준을 다시 확인하세요.",
                "caution": "변경 전 업무 영향을 확인하세요.",
            }
            for finding in report["findings"]
            if finding["status"] == "fail"
        ]
    }, ensure_ascii=False)


class TestAdapter:
    # Test-only bridge for backend behavior; not part of runtime configuration.
    def __init__(self,path):self.path=path
    def initialize(self):
        with self.connect() as c:c.raw.executescript(SCHEMA)
    @contextmanager
    def connect(self):
        raw=sqlite3.connect(self.path)
        raw.row_factory=sqlite3.Row
        raw.execute("PRAGMA foreign_keys=ON")
        class Conn:
            def __init__(self,raw):self.raw=raw
            def execute(self,sql,params=()):
                c=self.raw.execute(sql.removesuffix(" FOR UPDATE"),params)
                return db.Result([dict(r) for r in c.fetchall()] if c.description else [],c.rowcount,c.lastrowid)
            def executemany(self,sql,params):self.raw.executemany(sql,params)
        try:
            with raw:yield Conn(raw)
        finally:raw.close()

class RulesTest(unittest.TestCase):
    def test_scenarios(self):
        self.assertEqual(evaluate(sample("vulnerable"))["score"],39)
        self.assertEqual(evaluate(sample("hardened"))["score"],100)
        self.assertEqual(evaluate({})["coverage"],0)
        self.assertIsNone(evaluate({})["score"])
    def test_schema(self):
        with self.assertRaises(ValueError):Evidence.model_validate(sample("hardened"))
        with self.assertRaises(ValueError):Evidence.model_validate({"schema_version":1,"origin":"linux_collector","password":"secret"})
    def test_prompt_excludes_asset_info_and_unexpected_evidence(self):
        report=evaluate(sample("vulnerable"))
        report["asset_name"]="HOST-PRIVATE"
        report["address"]="IP-PRIVATE"
        report["findings"][0]["observed"]="CREDENTIAL-PRIVATE"
        prompt=prompt_for(report)
        self.assertIn("SSH-01",prompt)
        self.assertNotIn("PRIVATE",prompt)
        with self.assertRaises(ValueError):prompt_for(evaluate(sample("hardened")))
        with patch.dict(os.environ,{"SECGUARD_OLLAMA_MODEL":"example:cloud"}):
            self.assertIsNone(configured_model())

class AnalysisValidationTest(unittest.TestCase):
    def setUp(self):
        self.report = evaluate(sample("vulnerable"))
        self.valid = analysis_response(self.report)

    def test_valid_json(self):
        self.assertEqual(validate_analysis(self.valid, self.report), self.valid)

    def test_invalid_json_and_structure(self):
        for response in ("검토용 AI 분석", "{", "[]", "{}", '{"items": null}', '{"items":[null]}'):
            with self.subTest(response=response):
                with self.assertRaises(RuntimeError):
                    validate_analysis(response, self.report)

    def test_missing_duplicate_and_unexpected_ids(self):
        items = json.loads(self.valid)["items"]
        invalid_items = [
            items[:-1],
            items + [items[0]],
            items[:-1] + [dict(items[-1], id="TEST-99")],
            items[:-1] + [dict(items[-1], id="SSH-03")],
        ]
        for case in invalid_items:
            with self.subTest(ids=[item["id"] for item in case]):
                with self.assertRaises(RuntimeError):
                    validate_analysis(json.dumps({"items": case}), self.report)

    def test_invalid_required_fields(self):
        for field in ("review", "verification", "caution"):
            for value in (None, "", "   ", 123):
                with self.subTest(field=field, value=value):
                    result = json.loads(self.valid)
                    result["items"][0][field] = value
                    with self.assertRaises(RuntimeError):
                        validate_analysis(json.dumps(result), self.report)
            result = json.loads(self.valid)
            del result["items"][0][field]
            with self.subTest(missing=field):
                with self.assertRaises(RuntimeError):
                    validate_analysis(json.dumps(result), self.report)

    def test_response_size_limit(self):
        result = json.loads(self.valid)
        result["items"][0]["review"] = "x" * 12001
        with self.assertRaises(RuntimeError):
            validate_analysis(json.dumps(result), self.report)


class MigrationTest(unittest.TestCase):
    def test_migration_preserves_values_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/"old.db"; target=Path(tmp)/"new.db"
            raw=sqlite3.connect(src)
            raw.executescript(SCHEMA.replace("setting_key","key").replace("setting_value","value"))
            raw.execute("INSERT INTO settings VALUES('seeded','1')")
            raw.execute("INSERT INTO assets VALUES(7,'테스트 자산','로컬','linux','2026-12-18T00:00:00+00:00')")
            raw.execute("INSERT INTO scans VALUES(9,7,'collected','2026-12-18T00:00:00+00:00',39,100)")
            report=evaluate(sample("vulnerable"))
            for f in report["findings"]:
                raw.execute("INSERT INTO findings VALUES(?,?,?,?,?,?)",(9,f["id"],f["status"],f["severity"],json.dumps(f,ensure_ascii=False),"resolved" if f["status"]=="fail" else None))
            raw.commit();raw.close()
            before=src.read_bytes();rows=load_source(src)
            adapter=TestAdapter(target);adapter.initialize()
            with adapter.connect() as conn:
                counts=import_rows(conn,rows)
                self.assertEqual(counts,{"settings":1,"assets":1,"scans":1,"findings":10})
            self.assertEqual(src.read_bytes(),before)
            with adapter.connect() as conn:
                result=db.get_detail(conn,9)
                self.assertEqual(result["asset_name"],"테스트 자산")
                self.assertEqual(result["findings"][0]["state"],"resolved")
                self.assertIsNone(result["analysis"])
                with self.assertRaises(ValueError):import_rows(conn,rows)
                aid=conn.execute("INSERT INTO assets(name,address,kind,created_at) VALUES(?,?,?,?)",("new","","linux",db.now())).lastrowid
                self.assertGreater(aid,7)

class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.adapter=TestAdapter(Path(self.tmp.name)/"test.db")
        self.patch1=patch("secguard.db.connect",self.adapter.connect)
        self.patch2=patch("secguard.db.initialize_schema",self.adapter.initialize)
        self.patch1.start();self.patch2.start()
        self.client=TestClient(app,base_url="http://127.0.0.1",client=("127.0.0.1",50000),headers={"X-SecGuard":"local"})
        self.client.__enter__()
    def tearDown(self):
        self.client.__exit__(None,None,None)
        self.patch2.stop();self.patch1.stop();self.tmp.cleanup()
    def test_dashboard_seed(self):
        r=self.client.get("/api/dashboard");self.assertEqual(r.status_code,200)
        data=r.json();self.assertEqual(len(data["assets"]),2);self.assertEqual(data["database"],"mysql");self.assertEqual(data["ai_mode"],"ollama")
    def test_full_workflow(self):
        a=self.client.post("/api/assets",json={"name":"LINUX-TEST","kind":"linux"})
        self.assertEqual(a.status_code,201);aid=a.json()["id"]
        e=sample("vulnerable");e["origin"]="linux_collector"
        result=self.client.post(f"/api/assets/{aid}/import",json=e)
        self.assertEqual(result.status_code,201);sid=result.json()["id"]
        self.assertEqual(self.client.patch(f"/api/scans/{sid}/findings/SSH-01",json={"state":"resolved"}).status_code,200)
        fake=MagicMock(status=200)
        expected=analysis_response(evaluate(e))
        updated=analysis_response(evaluate(e), "새 AI 의견")
        fake.read.return_value=json.dumps({"done":True,"done_reason":"stop","response":expected}).encode()
        with patch.dict(os.environ,{"SECGUARD_OLLAMA_MODEL":"qwen2.5:3b"}),patch("secguard.ai.http.client.HTTPConnection") as mock_conn:
            conn=mock_conn.return_value
            conn.getresponse.return_value=fake
            result=self.client.post(f"/api/scans/{sid}/ai",json={})
            self.assertEqual(result.status_code,200)
            self.assertEqual(result.json()["model"],"qwen2.5:3b")
            self.assertEqual(mock_conn.call_args.args,("127.0.0.1",11434))
            payload=json.loads(conn.request.call_args.args[2])
            self.assertNotIn("LINUX-TEST",payload["prompt"])
            self.assertEqual(payload["format"],"json")
            self.assertIs(payload["stream"],False)
            self.assertEqual(conn.request.call_args.args[1],"/api/generate")
            report=self.client.get(f"/api/scans/{sid}").json()
            self.assertEqual(report["score"],39);self.assertEqual(report["analysis"]["response"],expected)
            self.assertEqual(report["findings"][0]["state"],"resolved")
            fake.read.return_value=json.dumps({"done":True,"done_reason":"stop","response":updated}).encode()
            self.assertEqual(self.client.post(f"/api/scans/{sid}/ai",json={}).status_code,200)
            saved=self.client.get(f"/api/scans/{sid}").json()["analysis"]
            self.assertEqual(saved["response"],updated)
            for invalid in (
                {"done":True,"done_reason":"length","response":updated},
                {"done":False,"response":updated},
                {"done":True,"response":"{invalid"},
                {"done":True,"response":json.dumps({"items":[]})},
                {"done":True,"response":""},
            ):
                with self.subTest(invalid=invalid):
                    fake.read.return_value=json.dumps(invalid).encode()
                    self.assertEqual(self.client.post(f"/api/scans/{sid}/ai",json={}).status_code,502)
                    report=self.client.get(f"/api/scans/{sid}").json()
                    self.assertEqual(report["analysis"],saved)
                    self.assertEqual(report["score"],39)
                    self.assertEqual(report["findings"][0]["state"],"resolved")
            fake.status=500
            self.assertEqual(self.client.post(f"/api/scans/{sid}/ai",json={}).status_code,502)
            self.assertEqual(self.client.get(f"/api/scans/{sid}").json()["analysis"],saved)
        self.assertEqual(self.client.request("DELETE",f"/api/assets/{aid}",json={}).status_code,200)
        self.assertEqual(self.client.get(f"/api/scans/{sid}").status_code,404)
    def test_safe_and_invalid(self):
        with patch.dict(os.environ,{"SECGUARD_OLLAMA_MODEL":""}):
            self.assertEqual(self.client.post("/api/scans/1/ai",json={}).status_code,400)
        with patch.dict(os.environ,{"SECGUARD_OLLAMA_MODEL":"qwen2.5:3b"}):
            self.assertEqual(self.client.post("/api/scans/2/ai",json={}).status_code,400)
        self.assertEqual(self.client.post("/api/assets",headers={"Origin":"http://attacker.invalid"},json={"name":"bad","kind":"demo"}).status_code,403)
        self.assertEqual(self.client.get("/api/dashboard",headers={"Host":"attacker.invalid"}).status_code,403)
        for url in ("/","/app.js","/style.css","/openapi.json"):
            self.assertEqual(self.client.get(url).status_code,200)

if __name__=="__main__":unittest.main()
