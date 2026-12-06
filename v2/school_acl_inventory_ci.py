"""SEC-01: prove default-deny across the complete native school registry inventory."""
import re


def exercise(call, root, reader, registries):
    names = [entry[0] for entry in registries]
    if (not names or len(names) != len(set(names)) or "schoolSites" not in names
            or not all(isinstance(n, str) and re.fullmatch(r"school[A-Z][A-Za-z0-9]*", n) for n in names)):
        raise ValueError("Unexpected school registry inventory")
    for name in names:
        # Ensure the resource really exists and an authorized principal can
        # read it; a denial on a nonexistent API would not prove ACL.
        if not isinstance(call(name + ":list", token=root), list):
            raise ValueError("Native school collection unavailable")
        for token in (None, reader):
            if token is not None and name == "schoolSites":
                continue  # The catalog reader's field/scope test is separate.
            call(name + ":list", token=token, expected=(401, 403))
            call(name + ":create", token=token, values={"title": "Denied synthetic fixture"}, expected=(401, 403))
    print(f"SEC-01: native default-deny list/create verified across {len(names)} school collections")
