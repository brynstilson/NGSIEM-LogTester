"""The desktop launcher's pieces that run without a window: the launch token, setup and the data folder."""
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import desktop
import paths
from app import DESKTOP_COOKIE, create_app
from app_settings import AppSettings
from custom_logs import CustomLogs
from falcon_client import FalconClient
from forensic_log import ForensicLog

TOKEN = "launch-token-123"
HEADERS = {"X-Requested-By": "ngsiem-logtester"}


def main_app(tmp_path):
    client = FalconClient("id", "secret", "http://127.0.0.1:1", timeout=1)
    return create_app(client, forensic=ForensicLog(tmp_path / "f.jsonl"),
                      app_settings=AppSettings(tmp_path / "s.json", tmp_path / "b"),
                      custom_logs=CustomLogs(tmp_path / "c.json"), desktop_token=TOKEN).test_client()


def test_without_the_window_cookie_everything_is_refused(tmp_path):
    web = main_app(tmp_path)
    for path in ("/", "/api/settings", "/api/sample-events", "/api/custom-logs"):
        assert web.get(path).status_code == 403
    assert web.get("/desktop-login?token=wrong").status_code == 403
    assert web.get("/desktop-login").status_code == 403


def test_the_launch_token_opens_the_app_for_the_window(tmp_path):
    web = main_app(tmp_path)
    response = web.get(f"/desktop-login?token={TOKEN}")
    assert response.status_code == 302 and response.headers["Location"] == "/"
    cookie = response.headers["Set-Cookie"]
    assert f"{DESKTOP_COOKIE}={TOKEN}" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert web.get("/").status_code == 200
    assert web.get("/api/sample-events").get_json()["success"]


def test_a_wrong_cookie_is_refused(tmp_path):
    web = main_app(tmp_path)
    web.set_cookie(DESKTOP_COOKIE, "guess")
    assert web.get("/api/settings").status_code == 403


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "_data_dir", tmp_path)
    for key in ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_BASE_URL"):
        monkeypatch.delenv(key, raising=False)
    return tmp_path


def setup_client(saved, cancelled=None, problem=None, monkeypatch=None):
    monkeypatch.setattr(desktop, "check_credentials", lambda *args: problem)
    app = desktop.create_setup_app(TOKEN, on_saved=lambda: saved.append(True),
                                   on_cancel=(lambda: cancelled.append(True)) if cancelled is not None else None)
    web = app.test_client()
    web.get(f"/desktop-login?token={TOKEN}")
    return web


def post(web, **values):
    body = {"client_id": "a1b2c3", "client_secret": "S3cret-value", "base_url": "https://api.us-2.crowdstrike.com", **values}
    return web.post("/api/setup", json=body, headers=HEADERS)


def test_setup_needs_the_window_cookie(data, monkeypatch):
    app = desktop.create_setup_app(TOKEN, on_saved=lambda: None)
    assert app.test_client().get("/").status_code == 403


def test_setup_tests_then_saves_the_credentials(data, monkeypatch):
    saved = []
    web = setup_client(saved, monkeypatch=monkeypatch)
    assert "Connect to the Falcon API" in web.get("/").get_data(as_text=True)
    assert post(web).get_json()["success"]
    assert saved == [True]
    env = (data / ".env").read_text()
    assert "FALCON_CLIENT_ID=a1b2c3" in env and "FALCON_CLIENT_SECRET=S3cret-value" in env
    assert "FALCON_BASE_URL=https://api.us-2.crowdstrike.com" in env
    assert os.environ["FALCON_CLIENT_ID"] == "a1b2c3"
    if os.name == "posix":
        assert stat.S_IMODE((data / ".env").stat().st_mode) == 0o600


def test_setup_keeps_other_settings_in_env(data, monkeypatch):
    (data / ".env").write_text("APP_ADMIN_PASSWORD=keep-me\nFALCON_CLIENT_ID=old\n")
    web = setup_client([], monkeypatch=monkeypatch)
    assert post(web).get_json()["success"]
    env = (data / ".env").read_text()
    assert "APP_ADMIN_PASSWORD=keep-me" in env and "FALCON_CLIENT_ID=a1b2c3" in env and "old" not in env


def test_rejected_credentials_are_not_saved(data, monkeypatch):
    saved = []
    web = setup_client(saved, problem="Falcon authentication failed: access denied", monkeypatch=monkeypatch)
    response = post(web)
    assert response.status_code == 400 and "access denied" in response.get_json()["message"]
    assert saved == [] and not (data / ".env").exists()


@pytest.mark.parametrize("values", [
    {"client_id": ""}, {"client_secret": ""}, {"client_id": "has space"}, {"client_secret": "new\nline=x"},
    {"base_url": "https://evil.example.com"}, {"base_url": ""},
])
def test_unusable_values_are_refused_before_contacting_falcon(data, monkeypatch, values):
    calls = []
    monkeypatch.setattr(desktop, "check_credentials", lambda *args: calls.append(args))
    app = desktop.create_setup_app(TOKEN, on_saved=lambda: None)
    web = app.test_client()
    web.get(f"/desktop-login?token={TOKEN}")
    assert post(web, **values).status_code == 400
    assert calls == [] and not (data / ".env").exists()


def test_setup_posts_need_the_page_header(data, monkeypatch):
    web = setup_client([], monkeypatch=monkeypatch)
    assert web.post("/api/setup", json={}).status_code == 400


def test_cancel_only_when_there_is_an_app_to_return_to(data, monkeypatch):
    cancelled = []
    web = setup_client([], cancelled=cancelled, monkeypatch=monkeypatch)
    assert web.post("/api/setup/cancel", headers=HEADERS).get_json()["success"] and cancelled == [True]
    first_run = setup_client([], monkeypatch=monkeypatch)
    assert first_run.post("/api/setup/cancel", headers=HEADERS).status_code == 400


def test_the_data_folder_is_beside_the_executable_when_frozen(tmp_path, monkeypatch):
    exe = tmp_path / "portable" / "NGSIEM-LogTester.exe"
    exe.parent.mkdir()
    monkeypatch.setattr(paths, "_data_dir", None)
    monkeypatch.delenv("NGSIEM_LOGTESTER_DATA_DIR", raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    assert paths.data_dir() == exe.parent / "NGSIEM-LogTester-data"


def test_an_unwritable_folder_falls_back_to_user_data(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "_data_dir", None)
    monkeypatch.delenv("NGSIEM_LOGTESTER_DATA_DIR", raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(paths, "_writable", lambda folder: False)
    monkeypatch.setattr(paths, "_user_data_dir", lambda: tmp_path / "user")
    assert paths.data_dir() == tmp_path / "user"


def test_the_data_folder_can_be_set(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "_data_dir", None)
    monkeypatch.setenv("NGSIEM_LOGTESTER_DATA_DIR", str(tmp_path / "custom"))
    assert paths.data_dir() == (tmp_path / "custom").resolve()


def test_from_source_the_data_folder_is_the_app_folder(monkeypatch):
    monkeypatch.setattr(paths, "_data_dir", None)
    monkeypatch.delenv("NGSIEM_LOGTESTER_DATA_DIR", raising=False)
    assert paths.data_dir() == paths.SOURCE_DIR
