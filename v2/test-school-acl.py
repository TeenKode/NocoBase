"""Native tests for the school catalog reader and deny-by-default access."""
import importlib.util
import os
from pathlib import Path
import secrets
from unittest.mock import patch
import urllib.request

import update_status_web as status_web

spec = importlib.util.spec_from_file_location("native_api", Path(__file__).with_name("test-native-api.py"))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
call = native.call


def check():
    root = call("auth:signIn", values={
        "account": os.environ["INIT_ROOT_USERNAME"],
        "password": os.environ["INIT_ROOT_PASSWORD"],
    })["token"]
    public = call("schoolSites:create", values={
        "title": "Синтетическая площадка", "code": "internal", "published": True,
    }, token=root, expected=(200, 201))
    private = call("schoolSites:create", values={
        "title": "Закрытая площадка", "code": "closed", "published": False,
    }, token=root, expected=(200, 201))
    person = call("schoolPeople:create", values={"title": "Синтетический человек"},
                  token=root, expected=(200, 201))
    role = "schoolCatalogReader"
    account = "school_reader_ci"
    password = secrets.token_hex(24)
    user = call("users:create", values={
        "username": account, "nickname": "Читатель", "email": "reader@example.test",
        "password": password, "roles": [role],
    }, token=root, expected=(200, 201))
    reader = call("auth:signIn", values={"account": account, "password": password})["token"]
    # Exercise the actual shared ACL probe against the real native API.
    # Only the fixed production loopback port changes on the disposable runner.
    request = urllib.request.Request
    def ci_request(url, *args, **kwargs):
        assert url == "http://127.0.0.1:13000/api/roles:check"
        return request("http://127.0.0.1:13002/api/roles:check", *args, **kwargs)
    with patch.object(urllib.request, "Request", side_effect=ci_request):
        assert status_web.root_authorized("Bearer " + root), "Native root denied"
        assert not status_web.root_authorized("Bearer " + reader), "Reader granted host administration"
        assert not status_web.root_authorized("Bearer invalid-ci-token"), "Invalid session accepted"
        assert not status_web.root_authorized(""), "Guest granted host administration"
    print("Native host status authorization: root allowed, reader/invalid/guest denied")
    call("schoolSites:list", expected=(401, 403))
    allowed = call("schoolSites:list", token=reader)
    assert [str(row["id"]) for row in allowed] == [str(public["id"])]
    assert allowed[0]["title"] == public["title"] and "code" not in allowed[0]
    assert "organizationId" not in allowed[0] and "organization" not in allowed[0]
    hidden = call("schoolSites:get", query={"filterByTk": str(private["id"])}, token=reader, expected=(200, 403, 404))
    assert hidden is None, "A scoped-out record was returned"
    call("schoolSites:export", token=reader, post=True, expected=(401, 403))
    call("schoolPeople:list", token=reader, expected=(401, 403))
    call("schoolPeople:get", query={"filterByTk": str(person["id"])}, token=reader, expected=(401, 403))
    call("schoolSites:update", query={"filterByTk": str(public["id"])}, values={"title": "Forbidden"},
         token=reader, expected=(401, 403))
    call(f"roles/{role}/users:remove", values=[user["id"]], token=root, expected=(200, 204))
    call("schoolSites:list", token=reader, expected=(401, 403))
    print("Native school ACL passed: scope, fields, guest, export, mutation, sensitive collections and revocation")


if __name__ == "__main__":
    check()
