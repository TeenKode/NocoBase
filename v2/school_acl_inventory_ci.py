"""SEC-01: prove default-deny across the complete native school registry inventory."""
import re


def exercise(call, root, reader, registries):
    names = [entry[0] for entry in registries]
    if (not names or len(names) != len(set(names)) or 'schoolSites' not in names
            or not all(isinstance(n, str) and re.fullmatch(r'school[A-Z][A-Za-z0-9]*', n) for n in names)):
        raise ValueError('Unexpected school registry inventory')
    covered = 0
    for name in names:
        rows = call(name + ':list', token=root)
        if not isinstance(rows, list):
            raise ValueError('Native school collection unavailable')
        sample = None
        if rows:
            record_id = rows[0].get('id')
            if isinstance(record_id, bool) or not isinstance(record_id, (str, int)) or not str(record_id):
                raise ValueError('Unexpected native record identity')
            query = {'filterByTk': str(record_id)}
            sample = call(name + ':get', token=root, query=query)
            if not isinstance(sample, dict) or str(sample.get('id')) != str(record_id):
                raise ValueError('Native record unavailable')
            covered += 1
        for token in (None, reader):
            scoped_reader = token is not None and name == 'schoolSites'
            if not scoped_reader:
                call(name + ':list', token=token, expected=(401, 403))
            call(name + ':create', token=token, values={'title': 'Denied synthetic fixture'}, expected=(401, 403))
            call(name + ':export', token=token, post=True, expected=(401, 403))
            if sample is None:
                continue
            if not scoped_reader:
                call(name + ':get', token=token, query=query, expected=(401, 403))
            call(name + ':update', token=token, query=query, values={'title': 'Denied synthetic mutation'}, expected=(401, 403))
            call(name + ':destroy', token=token, query=query, post=True, expected=(401, 403))
        if sample is not None:
            after = call(name + ':get', token=root, query=query)
            if after != sample:
                raise ValueError('Denied request changed native record')
    print(f'SEC-01: native default-deny list/create/export across {len(names)} collections; direct ID mutation and read coverage {covered} populated collections')
