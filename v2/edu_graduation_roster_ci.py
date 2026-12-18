"""Stock synthetic graduation records and exact comparison on the verified restore."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
import uuid

from period_restore_ci import RESTORED, SOURCE
from report_versions_ci import query, rows
from site_selection_ci import identity


DAY, PRIOR, NEXT = '2027-06-20', '2027-06-19', '2027-06-21'
NULL_DAY, DANGLING_DAY = '2027-06-22', '2027-06-23'
MAIN, OTHER = '9007199254742004', '9007199254742005'
A, B, C, D = '9007199254742020', '9007199254742023', '9007199254742024', '9007199254742027'
MISSING = '9223372036854775807'
PROGRAM = dict(main=MAIN, other=OTHER, unknown_day='9007199254742011', duplicate='9007199254742013',
               null_person='9007199254742015', dangling_person='9007199254742017')
TITLE = 'Синтетический выпуск: '
FORMAT = 'synthetic-edu-graduation-roster-v1'
BASIS = 'internal-edu-recorded-graduation-roster-v1'
SCRIPTS = ('edu_graduation_roster.py', 'edu_graduation_roster.sql', 'pre_enrollment_as_of.py')
CASES = (
    ('exact same-day set', MAIN, DAY, (B, A), (2, 0, 0)),
    ('equal cardinality different person', MAIN, DAY, (A, C), (1, 1, 1)),
    ('recorded unexpected', MAIN, DAY, (A,), (1, 0, 1)),
    ('recorded missing', MAIN, DAY, (A, B, C), (2, 1, 0)),
    ('same-title numeric-colliding alternate program', OTHER, DAY, (C,), (1, 0, 0)),
    ('adjacent previous date', MAIN, PRIOR, (C,), (1, 0, 0)),
    ('adjacent next date', MAIN, NEXT, (D,), (1, 0, 0)),
    ('known empty recorded slice', MAIN, '2027-06-24', (A, B), (0, 2, 0)),
    ('unknown program', MISSING, DAY, (A, B), 'unknown_program'),
    ('unknown expected identity', MAIN, DAY, (A, MISSING), 'unknown_roster_person'),
    ('possibly matching absent program', MAIN, NULL_DAY, (A,), 'unresolved_graduation_program'),
    ('possibly matching dangling program', MAIN, DANGLING_DAY, (B,), 'unresolved_graduation_program'),
    ('possibly matching missing date', PROGRAM['unknown_day'], DAY, (A,), 'unverified_graduation_date'),
    ('missing exact person', PROGRAM['null_person'], DAY, (A,), 'unresolved_graduation_person'),
    ('dangling exact person', PROGRAM['dangling_person'], DAY, (A,), 'unresolved_graduation_person'),
    ('duplicate expected identity', PROGRAM['duplicate'], DAY, (A,), 'duplicate_graduation_person'),
    ('duplicate unexpected identity', PROGRAM['duplicate'], NEXT, (A, B), 'duplicate_graduation_person'),
)


def seed(call, root):
    """Mutations only on the existing disposable native HTTPS source fixture."""
    if MAIN == OTHER or B == C or float(MAIN) != float(OTHER) or float(B) != float(C):
        raise ValueError('Graduation fixture lost its exact-ID control')
    for resource, ids in (('schoolEducationPrograms', PROGRAM.values()), ('schoolPeople', (A, B, C, D))):
        if rows(call, root, resource, **query(id={'$in': list(ids)})):
            raise ValueError('Synthetic graduation source is not fresh')

    def create(resource, label, **fields):
        values = {'title': TITLE + label, **fields}
        made = call(resource + ':create', token=root, values=values, expected=(200, 201))
        saved_id = identity(made.get('id'))
        saved = call(resource + ':get', token=root, query={'filterByTk': saved_id})
        if not isinstance(saved, dict) or identity(saved.get('id')) != saved_id:
            raise ValueError('Unexpected native graduation fixture identity')
        for name, wanted in values.items():
            actual = saved.get(name)
            if wanted is not None and (name == 'id' or name.endswith('Id')):
                actual = identity(actual)
            if name not in saved or actual != wanted:
                raise ValueError('Unexpected native graduation readback')
        return saved_id

    for prog in PROGRAM.values():
        create('schoolEducationPrograms', 'одноимённая программа', id=prog)
    for person in (A, B, C, D):
        create('schoolPeople', 'одноимённая синтетическая карточка', id=person)

    def outcome(program, day, person):
        return create('schoolGraduationResults', 'запись', programId=program, graduatedOn=day, personId=person)

    facts = (
        (MAIN, DAY, A), (MAIN, DAY, B), (OTHER, DAY, C), (MAIN, PRIOR, C), (MAIN, NEXT, D),
        (MAIN, NULL_DAY, A), (None, NULL_DAY, C), (MAIN, DANGLING_DAY, B), (MISSING, DANGLING_DAY, D),
        (PROGRAM['unknown_day'], DAY, A), (PROGRAM['unknown_day'], None, B),
        (PROGRAM['null_person'], DAY, A), (PROGRAM['null_person'], DAY, None),
        (PROGRAM['dangling_person'], DAY, A), (PROGRAM['dangling_person'], DAY, MISSING),
        (PROGRAM['duplicate'], DAY, A), (PROGRAM['duplicate'], DAY, A),
        (PROGRAM['duplicate'], NEXT, A), (PROGRAM['duplicate'], NEXT, B),
        (PROGRAM['duplicate'], NEXT, C), (PROGRAM['duplicate'], NEXT, C),
    )
    if len({outcome(program, day, person) for program, day, person in facts}) != len(facts):
        raise ValueError('Native graduation fixture merged records by name or duplicate reference')
    print('EDU graduation: native exact opaque IDs, same-name controls, adjacent days and ambiguous records saved',
          flush=True)


def manifest(program, day, people):
    return (json.dumps({'format': FORMAT, 'programId': program, 'graduatedOn': day, 'complete': True,
                        'personCount': len(people), 'personIds': list(people)}, sort_keys=True) + '\n').encode('ascii')


def args_for(database, program, day, roster):
    return ['--verified-synthetic-restore', '--reviewed-complete-roster', '--snapshot-db', database,
            '--program-id', program, '--graduated-on', day, '--roster', str(roster)]


def expected(want):
    if isinstance(want, str):
        return 1, '', f'EDU graduation comparison unavailable: {want}\n'
    matched, missing, unexpected = want
    different = bool(missing or unexpected)
    return (3 if different else 0,
            json.dumps({'basis': BASIS, 'status': 'mismatch' if different else 'match', 'matched': matched,
                        'missing': missing, 'unexpected': unexpected}, sort_keys=True) + '\n', '')


# Use an independent owned copy with the exact projected native schema.
# Nonfinite date sentinels cannot be authored through the stock UI/form contract.
NONFINITE = b"""
CREATE TABLE public."schoolPeople" (id bigint PRIMARY KEY);
CREATE TABLE public."schoolEducationPrograms" (id bigint PRIMARY KEY);
CREATE TABLE public."schoolGraduationResults" (
    id bigint PRIMARY KEY, "personId" bigint, "programId" bigint, "graduatedOn" date);
INSERT INTO public."schoolPeople" VALUES (41),(43);
INSERT INTO public."schoolEducationPrograms" VALUES (71),(73);
INSERT INTO public."schoolGraduationResults" VALUES
    (501,41,71,'2027-06-20'), (502,41,73,'2027-06-20'), (503,43,73,'infinity');
"""
NONFINITE_CASES = (
    ('nonfinite on another known program', '71', DAY, ('41',), (1, 0, 0)),
    ('nonfinite on the selected program', '73', DAY, ('41',), 'unverified_graduation_date'),
)


def verify_restored(pg, source, target, work, *, schema, inventory):
    if (os.geteuid() != 0 or (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            != ('true', 'github-hosted') or source != SOURCE or not RESTORED.fullmatch(target)):
        raise ValueError('Expected the verified hosted synthetic graduation restore')
    from report_snapshot_ci import await_restore_idle

    def fingerprint(database):
        return schema(database), inventory(database, work)

    @contextmanager
    def temporary_db(prefix):
        name = prefix + uuid.uuid4().hex[:16]
        pg('createdb', '--template=template0', '--encoding=UTF8', '--owner=otkrytie_v2_ci', name)
        try:
            yield name
        finally:
            pg('dropdb', '--no-password', name)

    with tempfile.TemporaryDirectory(prefix='edu-graduation-ci-', dir='/tmp') as directory:
        stage = Path(directory)
        stage.chmod(0o755)
        scripts = Path(__file__).resolve().parents[1] / 'scripts'
        for name in SCRIPTS:
            shutil.copyfile(scripts / name, stage / name)
            (stage / name).chmod(0o644)
        private = stage / 'roster'
        private.mkdir(mode=0o700)
        actor = pwd.getpwnam('postgres')
        os.chown(private, actor.pw_uid, actor.pw_gid)

        def check(db, case):
            label, program, day, people, want = case
            await_restore_idle(pg, db)
            roster = private / 'synthetic.json'
            raw = manifest(program, day, people)
            with os.fdopen(os.open(roster, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
                file.write(raw)
                os.fchown(file.fileno(), actor.pw_uid, actor.pw_gid)
            before = roster.stat()
            command = ['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B', str(stage / SCRIPTS[0]),
                       *args_for(db, program, day, roster)]
            proc = subprocess.run(command, cwd=stage, capture_output=True, text=True, timeout=45, check=False)
            if (proc.returncode, proc.stdout, proc.stderr) != expected(want):
                raise ValueError('Unexpected synthetic graduation evidence: ' + label)
            after = roster.stat()
            if (roster.read_bytes() != raw or after.st_ino != before.st_ino or after.st_mode != before.st_mode
                    or after.st_uid != before.st_uid or after.st_ctime_ns != before.st_ctime_ns):
                raise ValueError('Graduation comparison changed its reviewed roster')
            roster.unlink()

        for case in CASES:
            check(target, case)

        with temporary_db('otkrytie_ci_grad_source_') as seed, tempfile.TemporaryFile() as archive:
            with tempfile.TemporaryFile() as setup:
                setup.write(b'SET ROLE otkrytie_v2_ci;\n' + NONFINITE)
                setup.seek(0)
                pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', seed, stdin=setup)
            original = fingerprint(seed)
            pg('pg_dump', '-Fc', '--no-owner', '--no-privileges', '--dbname=' + seed, stdout=archive)
            archive.seek(0)
            digest = hashlib.file_digest(archive, 'sha256').digest()
            archive.seek(0)
            with temporary_db('otkrytie_rehearsal_') as restored:
                pg('pg_restore', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges',
                   '--role=otkrytie_v2_ci', '--dbname=' + restored, stdin=archive)
                if fingerprint(restored) != original:
                    raise ValueError('Graduation nonfinite boundary fixture did not restore exactly')
                for case in NONFINITE_CASES:
                    check(restored, case)
                archive.seek(0)
                if (fingerprint(restored) != original or fingerprint(seed) != original
                        or hashlib.file_digest(archive, 'sha256').digest() != digest):
                    raise ValueError('Graduation comparison changed its separate fixture')
    print('EDU graduation: exact set match, equal-count substitution and blocked evidence on unchanged restores', flush=True)
