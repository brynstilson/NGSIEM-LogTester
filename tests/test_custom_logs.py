import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from app_settings import AppSettings
from custom_logs import MAX_ENTRIES, MAX_LOG_CHARS, CustomLogError, CustomLogs
from falcon_client import FalconClient
from forensic_log import ForensicLog

HEADERS = {"X-Requested-By": "ngsiem-logtester"}
XML = "<Event><System><EventID>4625</EventID></System></Event>"


@pytest.fixture
def paths(tmp_path):
    return {"custom": tmp_path / "custom_logs.json", "forensic": tmp_path / "logs" / "forensic.jsonl", "tmp": tmp_path}


@pytest.fixture
def web(paths):
    client = FalconClient("id", "secret", "http://127.0.0.1:1", timeout=1)
    return create_app(client, forensic=ForensicLog(paths["forensic"]),
                      app_settings=AppSettings(paths["tmp"] / "s.json", paths["tmp"] / "b"),
                      custom_logs=CustomLogs(paths["custom"])).test_client()


def save(web, name="Failed logon", log=XML, mode="xml", headers=HEADERS):
    return web.post("/api/custom-logs", json={"name": name, "log": log, "mode": mode}, headers=headers)


def records(paths):
    return [json.loads(line) for line in paths["forensic"].read_text(encoding="utf-8").splitlines()]


def test_saved_log_is_listed_and_loads_with_its_mode(web, paths):
    result = save(web).get_json()
    assert result["success"] and not result["replaced"]
    listed = web.get("/api/custom-logs").get_json()["entries"]
    assert [(e["name"], e["mode"]) for e in listed] == [("Failed logon", "xml")]
    assert "log" not in listed[0]
    loaded = web.get(f"/api/custom-logs/{result['id']}").get_json()
    assert (loaded["log"], loaded["mode"], loaded["name"]) == (XML, "xml", "Failed logon")
    assert json.loads(paths["custom"].read_text())["entries"][0]["log"] == XML


def test_saving_the_same_name_replaces_the_entry(web):
    first = save(web, name="Okta", log='{"a": 1}', mode="event").get_json()
    second = save(web, name="  okta ", log='{"a": 2}', mode="raw").get_json()
    assert second["replaced"] and second["id"] == first["id"]
    assert len(second["entries"]) == 1
    loaded = web.get(f"/api/custom-logs/{first['id']}").get_json()
    assert (loaded["log"], loaded["mode"]) == ('{"a": 2}', "raw")


def test_entries_are_sorted_by_name(web):
    for name in ("beta", "Alpha", "gamma"):
        save(web, name=name)
    assert [e["name"] for e in web.get("/api/custom-logs").get_json()["entries"]] == ["Alpha", "beta", "gamma"]


def test_timestamp_tokens_are_filled_on_load(web):
    entry_id = save(web, log="<E><T>{{ISO_MS}}</T><N>{{EPOCH}}</N></E>").get_json()["id"]
    log = web.get(f"/api/custom-logs/{entry_id}").get_json()["log"]
    assert re.fullmatch(r"<E><T>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z</T><N>\d{10}</N></E>", log)


def test_delete_removes_the_entry(web):
    entry_id = save(web).get_json()["id"]
    result = web.delete(f"/api/custom-logs/{entry_id}", headers=HEADERS).get_json()
    assert result["success"] and result["entries"] == []
    assert web.get(f"/api/custom-logs/{entry_id}").status_code == 404
    assert web.delete(f"/api/custom-logs/{entry_id}", headers=HEADERS).status_code == 404


def test_changes_need_the_page_header(web):
    assert save(web, headers={}).status_code == 400
    entry_id = save(web).get_json()["id"]
    assert web.delete(f"/api/custom-logs/{entry_id}").status_code == 400
    assert len(web.get("/api/custom-logs").get_json()["entries"]) == 1


@pytest.mark.parametrize("name, log, mode", [
    ("", XML, "xml"), ("   ", XML, "xml"), ("x" * 81, XML, "xml"), ("bad\x07name", XML, "xml"),
    ("ok", "", "xml"), ("ok", "   ", "xml"), ("ok", "x" * (MAX_LOG_CHARS + 1), "raw"),
    ("ok", XML, "carrier-pigeon"), (5, XML, "xml"), ("ok", ["not", "text"], "xml"),
])
def test_invalid_entries_are_refused(web, paths, name, log, mode):
    response = save(web, name=name, log=log, mode=mode)
    assert response.status_code == 400
    assert not paths["custom"].exists()


def test_the_number_of_entries_is_limited(tmp_path):
    store = CustomLogs(tmp_path / "c.json")
    for i in range(MAX_ENTRIES):
        store.save(f"log {i}", "x", "raw")
    with pytest.raises(CustomLogError):
        store.save("one more", "x", "raw")
    store.save("log 0", "replacing is still allowed", "raw")


def test_a_damaged_file_reads_as_empty(tmp_path):
    path = tmp_path / "c.json"
    path.write_text("{not json")
    assert CustomLogs(path).list() == []
    path.write_text(json.dumps({"entries": [{"id": 1}, "junk", {"id": "a", "name": "ok", "log": "x", "mode": "raw"}]}))
    assert [e["name"] for e in CustomLogs(path).list()] == ["ok"]


def test_saves_and_deletes_are_recorded_in_the_forensic_log(web, paths):
    entry_id = save(web).get_json()["id"]
    web.delete(f"/api/custom-logs/{entry_id}", headers=HEADERS)
    saved, deleted = records(paths)
    assert (saved["event"], deleted["event"]) == ("custom_log_saved", "custom_log_deleted")
    assert saved["custom_log_id"] == entry_id and saved["custom_log_name"] == "Failed logon"
    assert saved["log_characters"] == len(XML) and len(saved["log_sha256"]) == 64


def test_page_shows_the_saved_log_selector_below_the_built_in_one(web):
    page = web.get("/").get_data(as_text=True)
    assert page.index('id="sample"') < page.index('id="custom"') < page.index('id="log"')
    assert "{{ISO_MS}}" in page
