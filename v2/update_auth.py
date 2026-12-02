"""Fresh native administrator authentication for a local update.

Only the fixed loopback NocoBase API is contacted. Credentials and tokens are
never written to disk by this module, placed in argv, or returned to a browser.
"""
import getpass
import io
import json
import re
import urllib.request
import warnings

from gateway_tls_web import LocalRedirect, root_authorized
from initial_login import read_login

SIGN_IN = "http://127.0.0.1:13000/api/auth:signIn"
TOKEN = re.compile(r"[A-Za-z0-9._-]{1,8192}")
MAX_RESPONSE = 128 * 1024


def require_root(token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token) or not root_authorized("Bearer " + token):
        raise ValueError("Требуется действующая штатная роль root")
    return token


def authenticate(account, password):
    if (not isinstance(account, str) or not 1 <= len(account) <= 256 or not account.isprintable()
            or not isinstance(password, str) or not 1 <= len(password) <= 1024 or not password.isprintable()):
        raise ValueError("Некорректные данные входа")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), LocalRedirect())
    request = urllib.request.Request(SIGN_IN, method="POST",
                                    data=json.dumps({"account": account, "password": password}).encode(),
                                    headers={"Content-Type": "application/json", "Accept": "application/json",
                                             "X-Authenticator": "basic"})
    try:
        with opener.open(request, timeout=5) as response:
            raw = response.read(MAX_RESPONSE + 1)
            if response.status != 200 or len(raw) > MAX_RESPONSE:
                raise ValueError("Invalid authentication response")
        data = json.loads(raw)
        token = data["data"]["token"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("Не удалось подтвердить актуальные данные входа администратора") from None
    return require_root(token)


def session_from_login(login_file, *, prompt=False):
    if not prompt:
        return authenticate(*read_login(login_file))
    # No echo and no fallback to redirected stdin. Do not generate a new
    # password or silently use the original installation password.
    try:
        with io.TextIOWrapper(io.FileIO("/dev/tty", "r+"), encoding="utf-8",
                              line_buffering=True) as tty, warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            tty.write("Логин действующего администратора: ")
            tty.flush()
            line = tty.readline()
            if not line:
                raise EOFError
            account = line.strip()
            password = getpass.getpass("Текущий пароль: ", stream=tty)
            return authenticate(account, password)
    except (OSError, EOFError, getpass.GetPassWarning):
        raise ValueError("Не удалось безопасно прочитать данные входа из терминала") from None


def read_session(stream):
    raw = stream.read(8193)
    if not isinstance(raw, bytes) or len(raw) > 8192:
        raise ValueError("Invalid update session")
    try:
        token = raw.decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid update session") from None
    return require_root(token)
