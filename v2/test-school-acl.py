"""Native tests for the school catalog reader and deny-by-default access."""
import importlib.util
import os
from pathlib import Path
import secrets
import subprocess
import sys
import update_auth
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
    # Actual native sign-in and separate model process through anonymous stdin.
    session = update_auth.authenticate(os.environ["INIT_ROOT_USERNAME"], os.environ["INIT_ROOT_PASSWORD"])
    command = [sys.executable, str(Path(__file__).with_name("school-model.py")),
               "--host", "127.0.0.1", "--port", "13000", "--local-http", "--session-stdin"]
    subprocess.run(command, input=session.encode("ascii"), check=True, timeout=300)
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
    import core_registry_ci
    scope_link = core_registry_ci.exercise(call, root)
    import domain_registry_ci
    domain_registry_ci.exercise(call, root, scope_link=scope_link)
    import pre_as_of_ci
    pre_as_of_ci.seed(call, root, scope_link)
    import edu_class_ci
    edu_class_ci.seed(call, root)
    import edu_form_readiness_ci
    edu_form_readiness_ci.seed(call, root)
    import edu_transfer_rehearsal_ci
    edu_transfer_rehearsal_ci.exercise(call, root)
    import hr_assignment_ci
    hr_assignment_ci.seed(call, root)
    import soc_meal_coverage_ci
    soc_meal_coverage_ci.seed(call, root)
    import domain_validation_ci
    domain_validation_ci.exercise(call, root)
    import domain_race_ci
    domain_race_ci.exercise(call, root)
    import backup_acl_ci
    backup_acl_ci.exercise(call, root, reader)
    import report_versions_ci
    accounts = report_versions_ci.exercise(call, root)
    import report_selection_ci
    report_selection_ci.exercise(call, root, {**accounts, None: reader})
    import school_acl_inventory_ci
    model_spec = importlib.util.spec_from_file_location("school_model_ci", Path(__file__).with_name("school-model.py"))
    model = importlib.util.module_from_spec(model_spec)
    model_spec.loader.exec_module(model)
    school_acl_inventory_ci.exercise(call, root, reader, model.REGISTRIES)
    assert status_web.root_authorized("Bearer " + root), "Native root denied"
    assert not status_web.root_authorized("Bearer " + reader), "Reader granted host administration"
    import catalog_role_retirement_ci
    catalog_role_retirement_ci.owned(native)
    # authenticate first signs in and issues a bearer, even if require_root
    # then correctly denies the update session. Isolate that issuance from
    # the reader whose complete two-session inventory will be witnessed.
    update_reader_name = catalog_role_retirement_ci.UPDATE_AUTH_READER
    update_reader_password = secrets.token_hex(24)
    update_reader = call("users:create", values={
        "username": update_reader_name, "nickname": update_reader_name,
        "email": update_reader_name + "@example.test", "password": update_reader_password, "roles": [role],
    }, token=root, expected=(200, 201))
    try:
        update_auth.authenticate(update_reader_name, update_reader_password)
    except ValueError as error:
        if str(error) != "Требуется действующая штатная роль root":
            raise AssertionError("Reader update denial did not reach native root validation") from None
    else:
        raise AssertionError("Reader granted update session")
    denied = subprocess.run(command, input=reader.encode("ascii"), capture_output=True, timeout=30)
    assert denied.returncode != 0, "Reader admitted to model update"
    print("Native update session passed: fresh root accepted; reader denied before model migration")
    assert not status_web.root_authorized("Bearer invalid-ci-token"), "Invalid session accepted"
    assert not status_web.root_authorized(""), "Guest granted host administration"
    # Go through the actual HTTPS proxy to the production-shaped socket.
    origin = native.BASE.removesuffix("/api/")
    assert origin == "https://127.0.0.1:18443"
    def status_request(token=None, origin_header=origin, path=status_web.ROUTE, expected=200):
        headers = {"Origin": origin_header}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(origin + path, data=b"", headers=headers, method="POST")
        try:
            with native.opener.open(request, timeout=25) as response:
                code, body = response.status, response.read(65537)
                assert response.headers.get("X-Otkrytie-Updates") == "1"
                assert response.headers.get("Cache-Control") == "no-store"
        except urllib.error.HTTPError as error:
            with error:
                code, body = error.code, error.read(65537)
        assert code == expected, f"Host status HTTP {code}, expected {expected}"
        assert len(body) <= 65536
        if code != 200:
            assert b'"staging"' not in body, "Denied role received staging summary"
        if code == 200:
            import json
            data = json.loads(body)
            assert data["schema"] == 1
            assert data["staging"] in ({"state": "none"}, {"state": "present"}, {"state": "unavailable"})
            assert data["installed_version"] == os.environ["OTKRYTIE_CI_VERSION"]
            assert data["runtime_consistent"] is True
            assert data["apply_enabled"] is False and data["stable_enabled"] is False
            assert data["history"]["state"] == "absent"
            assert data["operation"] == {"availability": "absent", "record": None}
            assert data["verification"]["availability"] == "available"
            # The restart fixture was verified earlier; the authorized
            # HTTP bridge test has since replaced it with a completed refusal.
            record = data["verification"]["record"]
            assert record["state"] == "verification_refused"
            assert record["target"] == os.environ["OTKRYTIE_CI_VERSION"]
            assert record["finished_at"] is not None
            assert set(data["verification"]["record"]) == {"target", "state", "started_at", "finished_at"}
    if os.environ.get("OTKRYTIE_TEST_VERIFY_HTTPS") == "1":
        import verify_https_fixture_ci
        verify_https_fixture_ci.exercise(root, reader)
    status_request(root)
    status_request(reader, expected=403)
    status_request(expected=403)
    status_request("invalid-ci-token", expected=403)
    status_request(root, origin_header="https://other.example.test", expected=403)
    status_request(reader, path=status_web.RELEASE_ROUTE, expected=403)
    print("Native HTTPS host diagnostics passed: root allowed, reader/invalid/guest/cross-origin denied")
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
    import site_selection_ci
    site_selection_ci.exercise(native, root, reader, public, private)
    import form_kind_capture_ci
    form_kind_capture_ci.exercise(native, root, reader, public)
    import edu_graduation_batch_ci
    edu_graduation_batch_ci.exercise(native, root, reader, public)
    import edu_transfer_workflow_ci
    edu_transfer_workflow_ci.exercise(native, root, reader, public)
    import hr_workload_change_ci
    hr_workload_change_ci.exercise(native, root, reader, public)
    catalog_role_retirement_ci.exercise(native, root, user, password, reader, public, private,
                                        update_auth_reader=update_reader)
    print("Native school ACL passed: scope, fields, guest, export, mutation, sensitive collections and revocation")
    import representation_restrict_ci
    representation_restrict_ci.exercise(native, root)
    import pre_report_cell_ci
    pre_report_cell_ci.seed(call, root)
    import hr_workload_ci
    hr_workload_ci.seed(call, root)
    import edu_graduation_roster_ci
    edu_graduation_roster_ci.seed(call, root)


if __name__ == "__main__":
    check()
