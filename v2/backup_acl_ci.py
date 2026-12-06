"""CF-02: native backup API access boundary on a disposable fixture."""
import re


def exercise(call, root, reader):
    # Establish that the earlier real backup is still present. A denial on a
    # nonexistent archive alone would not prove access control.
    records = call("backup:list", token=root)
    if not isinstance(records, list):
        raise AssertionError("Native backup inventory unavailable")
    candidates = [row["name"] for row in records if isinstance(row, dict)
                  and row.get("inProgress") is False
                  and isinstance(row.get("name"), str)
                  and re.fullmatch(r"backup_[A-Za-z0-9_-]{1,150}\.nbdata", row["name"])]
    if not candidates:
        raise AssertionError("No completed native backup fixture")
    name = sorted(candidates)[0]
    for token in (None, reader):
        for action, kwargs in (
            ("backup:list", {}),
            ("backup:create", {"post": True}),
            ("backup:status", {"query": {"name": name}}),
            ("backup:download", {"query": {"name": name}}),
            ("backups:list", {}),
            ("backups:create", {"post": True}),
            ("backups:download", {"query": {"filterByTk": name}}),
            ("backups:download", {"query": {"filterByTk": name}, "post": True}),
            ("backupSettings:get", {"query": {"filterByTk": "1"}}),
        ):
            call(action, token=token, expected=(401, 403), **kwargs)
    # Check that denied requests did not start a backup or change inventory.
    after = call("backup:list", token=root)
    def names(rows):
        return sorted(row["name"] for row in rows)
    if names(after) != names(records):
        raise AssertionError("Backup inventory changed during denied requests")
    print("CF-02: guest and authenticated reader denied native backup API and download token issuance")
