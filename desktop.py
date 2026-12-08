"""Desktop launcher: runs NG-SIEM Log Tester in its own application window.

The web server runs inside this process on a random port of 127.0.0.1, and a native window (pywebview:
WebView2 on Windows, WebKit on macOS, Qt WebEngine or WebKitGTK on Linux) shows it, so the operator
never opens a browser. A random token, handed only to the window, is required on every request, so
other programs on the machine can't use the server and the API client's rights.

On first run, or from File > Change Falcon API credentials, the window shows a setup page that tests
the credentials against Falcon before saving them to .env in the data folder (see paths.py).

Run from source with `python desktop.py`, or build a single executable with `python build_desktop.py`.
"""
import logging
import os
import re
import secrets
import subprocess
import sys
import threading
import traceback

from paths import data_dir, frozen, resource_dir

DESKTOP_TITLE = "NG-SIEM Log Tester"
CLOUDS = (
    ("US-1", "https://api.crowdstrike.com"),
    ("US-2", "https://api.us-2.crowdstrike.com"),
    ("EU-1", "https://api.eu-1.crowdstrike.com"),
    ("US-GOV-1", "https://api.laggar.gcw.crowdstrike.com"),
)
CREDENTIAL = re.compile(r"^[A-Za-z0-9._\-]{1,200}$")


def env_path():
    return data_dir() / ".env"


def redirect_output():
    """A windowed executable has no console. Send output to logs/desktop.log in the data folder."""
    if frozen() or sys.stderr is None or sys.stdout is None:
        log_dir = data_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        stream = open(log_dir / "desktop.log", "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr = stream
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)  # No line per request.


def load_settings():
    from dotenv import load_dotenv
    load_dotenv(env_path(), override=True)


def has_credentials():
    return bool(os.environ.get("FALCON_CLIENT_ID") and os.environ.get("FALCON_CLIENT_SECRET"))


def save_credentials(client_id, client_secret, base_url):
    """Write the credentials to .env, keeping any other settings in it, readable only by this user."""
    from dotenv import set_key
    path = env_path()
    if not path.exists():
        path.touch(mode=0o600)
    for key, value in (("FALCON_CLIENT_ID", client_id), ("FALCON_CLIENT_SECRET", client_secret),
                       ("FALCON_BASE_URL", base_url)):
        set_key(str(path), key, value, quote_mode="never")
        os.environ[key] = value
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def check_credentials(client_id, client_secret, base_url):
    """None if Falcon accepts the credentials, otherwise why not."""
    from falcon_client import ActivityLog, FalconClient, FalconError
    try:
        FalconClient(client_id, client_secret, base_url, timeout=20)._token(ActivityLog(), force=True)
    except FalconError as exc:
        message = str(exc).replace(" See the verbose log for details.", "")
        if message.startswith("Could not reach"):
            message += " Check this computer's network connection and the Falcon cloud you chose."
        return message
    return None


def create_setup_app(desktop_token, on_saved, on_cancel=None):
    """The credentials page. Shares the desktop token and cookie with the main app."""
    from flask import Flask, g, jsonify, redirect, render_template, request

    from app import DESKTOP_COOKIE
    from security import LOOPBACK_NAMES, host_name, password_matches

    app = Flask("ngsiem_logtester_setup", template_folder=str(resource_dir() / "templates"))

    @app.before_request
    def guard():
        g.csp_nonce = secrets.token_urlsafe(16)
        if host_name(request.host) not in LOOPBACK_NAMES:
            return jsonify(success=False, message="Unknown host name."), 421
        if request.endpoint == "desktop_login":
            return None
        if not password_matches(request.cookies.get(DESKTOP_COOKIE), desktop_token):
            return jsonify(success=False, message="Open NG-SIEM Log Tester from its own window."), 403
        if request.method == "POST" and request.headers.get("X-Requested-By") != "ngsiem-logtester":
            return jsonify(success=False, message="Missing request header."), 400
        return None

    @app.after_request
    def headers(response):
        nonce = g.get("csp_nonce", "")
        response.headers["Content-Security-Policy"] = (
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/desktop-login")
    def desktop_login():
        if not password_matches(request.args.get("token"), desktop_token):
            return jsonify(success=False, message="Open NG-SIEM Log Tester from its own window."), 403
        response = redirect("/")
        response.set_cookie(DESKTOP_COOKIE, desktop_token, httponly=True, samesite="Strict", path="/")
        return response

    @app.get("/")
    def index():
        current = os.environ.get("FALCON_BASE_URL") or CLOUDS[0][1]
        intro = ("Enter the API client this app uses. You can change it later from File > Change Falcon API "
                 "credentials." if on_cancel is None else
                 "Enter the API client to use from now on. The current one stays in use if you cancel.")
        return render_template(
            "setup.html", csp_nonce=g.csp_nonce, intro=intro, clouds=CLOUDS, base_url=current,
            client_id=os.environ.get("FALCON_CLIENT_ID", ""), env_path=str(env_path()),
            secret_placeholder="Enter the secret again to change it" if has_credentials() else "",
            can_cancel=on_cancel is not None)

    @app.post("/api/setup")
    def setup():
        data = request.get_json(silent=True) if request.is_json else None
        if not isinstance(data, dict):
            return jsonify(success=False, message="Expected a JSON request."), 415
        client_id = str(data.get("client_id") or "").strip()
        client_secret = str(data.get("client_secret") or "").strip()
        base_url = str(data.get("base_url") or "")
        if not CREDENTIAL.match(client_id) or not CREDENTIAL.match(client_secret):
            return jsonify(success=False, message="Enter the API client ID and secret exactly as Falcon shows them."), 400
        if base_url not in dict(CLOUDS).values():
            return jsonify(success=False, message="Choose your Falcon cloud."), 400
        problem = check_credentials(client_id, client_secret, base_url)
        if problem:
            return jsonify(success=False, message=f"Falcon didn't accept these credentials: {problem}"), 400
        try:
            save_credentials(client_id, client_secret, base_url)
        except OSError as exc:
            return jsonify(success=False, message=f"The credentials couldn't be saved to {env_path()}: {exc}"), 500
        on_saved()
        return jsonify(success=True)

    @app.post("/api/setup/cancel")
    def cancel():
        if on_cancel is None:
            return jsonify(success=False, message="Enter credentials to continue."), 400
        on_cancel()
        return jsonify(success=True)

    return app


class Switch:
    """A WSGI app that forwards to whichever app is current: the setup page or the main app."""

    def __init__(self):
        self.app = None
        self._lock = threading.Lock()

    def set(self, app):
        with self._lock:
            self.app = app

    def __call__(self, environ, start_response):
        with self._lock:
            app = self.app
        return app(environ, start_response)


class Desktop:
    def __init__(self):
        self.token = secrets.token_urlsafe(32)
        self.switch = Switch()
        self.main_app = None
        self.window = None
        self.server = None

    @property
    def base_url(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def start_server(self):
        from werkzeug.serving import make_server

        from app import QuietRequestHandler
        self.server = make_server("127.0.0.1", 0, self.switch, threaded=True, request_handler=QuietRequestHandler)
        threading.Thread(target=self.server.serve_forever, name="local-server", daemon=True).start()

    def show_main(self):
        from app import create_app
        from falcon_client import ActivityLog
        from rules import refresh_minutes_from
        if self.main_app is not None:
            self.main_app.extensions["rulebook"].stop_refresher()
        try:
            minutes = refresh_minutes_from(os.environ.get("RULE_REFRESH_MINUTES"))
        except ValueError:
            minutes = None  # create_app falls back to its default.
        # The launch token replaces the browser sign-in; HOST, PORT and the access password don't apply.
        self.main_app = create_app(desktop_token=self.token, access_password="", allowed_hosts="",
                                   rule_refresh_minutes=minutes)
        self.main_app.extensions["rulebook"].start_refresher(ActivityLog)
        self.switch.set(self.main_app)

    def show_setup(self, can_cancel=False):
        self.switch.set(create_setup_app(self.token, on_saved=self.show_main,
                                         on_cancel=self.cancel_setup if can_cancel else None))

    def cancel_setup(self):
        if self.main_app is not None:
            self.switch.set(self.main_app)

    # ---------------------------------------------------------------- menu actions
    def change_credentials(self):
        self.show_setup(can_cancel=has_credentials() and self.main_app is not None)
        self.window.load_url(f"{self.base_url}/")

    def open_data_folder(self):
        folder = str(data_dir())
        if sys.platform == "win32":
            os.startfile(folder)  # noqa: S606 - opens the folder in Explorer
        elif sys.platform == "darwin":
            subprocess.Popen(["open", folder])
        else:
            subprocess.Popen(["xdg-open", folder])

    def reload(self):
        self.window.load_url(f"{self.base_url}/")

    def quit(self):
        self.window.destroy()

    def run(self):
        import webview
        from webview.menu import Menu, MenuAction, MenuSeparator

        load_settings()
        self.start_server()
        if has_credentials():
            self.show_main()
        else:
            self.show_setup()
        menu = [
            Menu("File", [
                MenuAction("Change Falcon API credentials...", self.change_credentials),
                MenuAction("Open data folder", self.open_data_folder),
                MenuSeparator(),
                MenuAction("Quit", self.quit),
            ]),
            Menu("View", [MenuAction("Reload", self.reload)]),
        ]
        # Links to vendor documentation open in the system browser, not in this window.
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
        self.window = webview.create_window(
            DESKTOP_TITLE, f"{self.base_url}/desktop-login?token={self.token}",
            width=1280, height=900, min_size=(900, 600), text_select=True, menu=menu)
        try:
            # Linux uses Qt WebEngine, which the executable bundles; Windows and macOS use the system web view.
            webview.start(private_mode=True, gui="qt" if sys.platform.startswith("linux") else None)
        finally:
            if self.main_app is not None:
                self.main_app.extensions["rulebook"].stop_refresher()
            self.server.shutdown()


def main():
    redirect_output()
    try:
        Desktop().run()
    except Exception:
        traceback.print_exc()
        raise


if __name__ == "__main__":
    main()
