"""Synthetic, disposable V2 smoke only; no external endpoints or real records."""
import json
import os
import sys
import ssl
import urllib.error
import urllib.parse
import urllib.request

assert os.environ.get("GITHUB_ACTIONS") == "true"
assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
CA = os.environ.get("NOCOBASE_TEST_HTTPS_CA")
HOST = os.environ.get("NOCOBASE_TEST_HTTPS_HOST", "127.0.0.1")
PORT = int(os.environ.get("NOCOBASE_TEST_HTTPS_PORT", "18443"))
BASE = f"https://{HOST}:{PORT}/api/" if CA else "http://127.0.0.1:13000/api/"
# Prevent proxying credentials, following redirects, or printing response bodies.
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=CA)))

def call(action, *, token=None, values=None, query=None, expected=(200,), post=False,
         with_status=False, role=None, with_payload=False):
    url = BASE + action
    if query:
        url += "?" + urllib.parse.urlencode(query)
    headers = {"Accept": "application/json", "X-Authenticator": "basic"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if role is not None:
        headers["X-Role"] = role
    data = None
    if values is not None or post:
        headers["Content-Type"] = "application/json"
        data = json.dumps(values if values is not None else {}).encode()
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with opener.open(req, timeout=20) as res:
            status, body = res.status, res.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    if status not in expected:
        raise AssertionError(f"{action}: status {status}, expected {expected}")
    payload = None if status >= 400 or not body else json.loads(body)
    # Native analytical actions can respond with a raw array.
    data = payload.get("data") if isinstance(payload, dict) and not with_payload else payload
    return (status, data) if with_status else data

def key(record):
    value = record["id"]
    assert isinstance(value, (str, int)) and not isinstance(value, bool)
    return str(value)

def main():
    root_username = os.environ["INIT_ROOT_USERNAME"]
    root_password = os.environ["INIT_ROOT_PASSWORD"]
    call("auth:signIn", values={"account": root_username, "password": "invalid-ci-password"}, expected=(401,))
    session = call("auth:signIn", values={"account": root_username, "password": root_password})
    token = session["token"]
    assert isinstance(token, str) and token
    print("Native password authentication passed")
    if sys.argv[1:] == ["--verify-restart"]:
        rows = call("departments:list", token=token, query={"filter": json.dumps({"title": "Переименованный корпус"})})
        assert isinstance(rows, list) and len(rows) == 1
        assert rows[0]["title"] == "Переименованный корпус" and rows[0]["parentId"]
        parent = call("departments:get", token=token, query={"filterByTk": str(rows[0]["parentId"])})
        assert parent["title"] == "Синтетическая организация"
        return
    assert not sys.argv[1:]
    call("departments:list", expected=(401, 403))
    call("departments:create", values={"title": "Forbidden guest"}, expected=(401, 403))
    root = call("departments:create", token=token, values={"title": "Синтетическая организация"}, expected=(200, 201))
    root_id = key(root)
    child = call("departments:create", token=token, values={"title": "Синтетический корпус", "parentId": root_id}, expected=(200, 201))
    child_id = key(child)
    assert child_id != root_id
    found = call("departments:get", token=token, query={"filterByTk": child_id})
    assert key(found) == child_id and str(found["parentId"]) == root_id
    assert found["title"] == "Синтетический корпус"
    call("departments:update", token=token, query={"filterByTk": child_id}, values={"title": "Переименованный корпус"})
    updated = call("departments:get", token=token, query={"filterByTk": child_id})
    assert updated["title"] == "Переименованный корпус" and str(updated["parentId"]) == root_id
    call("departments:update", query={"filterByTk": child_id}, values={"title": "Forbidden"}, expected=(401, 403))
    # Native tree plugin must reject a self-parent and a descendant parent.
    # Generic upstream validation errors may be mapped to HTTP 500; check
    # both the refusal and the unchanged native records, never status alone.
    for node, parent in ((child_id, child_id), (root_id, child_id)):
        call("departments:update", token=token, query={"filterByTk": node},
             values={"parentId": parent}, expected=(400, 422, 500))
        actual_root = call("departments:get", token=token, query={"filterByTk": root_id})
        actual_child = call("departments:get", token=token, query={"filterByTk": child_id})
        assert key(actual_root) == root_id and actual_root.get("parentId") is None
        assert key(actual_child) == child_id and str(actual_child["parentId"]) == root_id
    print("CORE-01: native tree self-parent and descendant-parent rejected; original hierarchy preserved")
    call("departments:destroy", token=token, query={"filterByTk": root_id}, post=True, expected=(400,))
    preserved = call("departments:get", token=token, query={"filterByTk": child_id})
    assert key(preserved) == child_id and str(preserved["parentId"]) == root_id and preserved["title"] == updated["title"]
    print("Native department hierarchy, rename, guest ACL and protected parent deletion passed")

if __name__ == "__main__":
    main()
