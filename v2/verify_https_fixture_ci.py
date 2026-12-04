"""Disposable HTTPS regression fixture; never installed with the product."""
import http.client
import json
import os
import ssl


def exercise(root, reader):
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    context = ssl.create_default_context(cafile=os.environ["NOCOBASE_TEST_HTTPS_CA"])
    origin = "https://127.0.0.1:18444"
    version = os.environ["OTKRYTIE_CI_VERSION"]

    def request(token=root, origin_header=origin, extra=(), target="/_otkrytie/updates/verify", body=b"", length=None):
        connection = http.client.HTTPSConnection("127.0.0.1", 18444, context=context, timeout=45)
        try:
            connection.putrequest("POST", target)
            if origin_header is not None:
                connection.putheader("Origin", origin_header)
            if token is not None:
                connection.putheader("Authorization", "Bearer " + token)
            connection.putheader("X-Otkrytie-Version", version)
            for key, value in extra:
                connection.putheader(key, value)
            connection.putheader("Content-Length", str(len(body) if length is None else length))
            connection.endheaders(body)
            response = connection.getresponse()
            raw = response.read(65537)
            assert len(raw) <= 65536
            return response.status, raw
        finally:
            connection.close()

    status, raw = request(extra=(("X-Otkrytie-Origin", "https://forged.example"),))
    assert status == 200
    data = json.loads(raw)
    assert data == {"schema": 1, "state": "verification_refused", "target": version,
                    "signature_verified": False, "compatibility": "unknown", "apply_enabled": False}
    for token in (reader, None, "invalid-ci-token"):
        assert request(token=token)[0] == 403
    assert request(origin_header="https://other.example.test",
                   extra=(("X-Otkrytie-Origin", "https://other.example.test"),))[0] == 403
    assert request(origin_header=None)[0] == 403
    assert request(extra=(("X-Otkrytie-Version", version),))[0] == 400
    assert request(body=b"x")[0] == 400
    assert request(target="/_otkrytie/updates/verify?version=" + version)[0] == 404
    print("CI-only HTTPS verification fixture: installed-version refusal and ACL/Origin/body/query checks passed")
