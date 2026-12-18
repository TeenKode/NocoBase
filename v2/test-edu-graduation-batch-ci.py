"""Offline checks for bounded native pagination and the unread POST proof."""
import json
import unittest

import edu_graduation_batch_ci as batch


def envelope(rows=(), **changes):
    rows = list(rows)
    return {'data': rows, 'meta': dict(page=1, pageSize=batch.PAGE, count=len(rows),
                                      totalPage=1 if rows else 0) | changes}


class BatchGuards(unittest.TestCase):
    def test_empty_page_requires_complete_native_meta(self):
        self.assertEqual(batch.page(envelope()), {})
        for value in (envelope(count=1), envelope(totalPage=1), envelope(page=2),
                      envelope(pageSize=1), envelope(count=False), {'data': []},
                      dict(envelope(), unexpected=True)):
            with self.assertRaises(ValueError):
                batch.page(value)

    def test_incomplete_page_and_exact_duplicate_fail(self):
        row = {'id': batch.ROW_IDS[0]}
        for value in (envelope([row], count=2), envelope([row, row]),
                      envelope([{'id': str(i)} for i in range(1, batch.PAGE+1)]),
                      envelope([{'id': int(batch.ROW_IDS[0])}])):
            with self.assertRaises(ValueError):
                batch.page(value)
        first, second = batch.ROW_IDS
        rows = batch.page(envelope([{'id': first}, {'id': second}]))
        self.assertEqual(float(first), float(second))
        self.assertEqual(set(rows), {first, second})

    def test_close_success_without_reading_or_reposting(self):
        class Headers:
            def get_content_type(self):
                return 'application/json'

        class Success:
            status = 200
            headers = Headers()
            closed = False

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.closed = True

            def read(self, *_):
                raise AssertionError('successful POST body must not be read')

            def geturl(self):
                return batch.BASE + batch.OUTCOMES + ':create'

        class Opener:
            requests = []
            reply = Success()

            def open(self, request, timeout):
                self.requests.append((request, timeout))
                return self.reply

        values = [batch.values(batch.ROW_IDS[i], batch.PROGRAM, batch.DAY, batch.PEOPLE_IDS[i]) for i in range(2)]
        opener = Opener()
        fixture = batch.Native(opener)
        self.assertIsNone(fixture.call(batch.OUTCOMES + ':create', token='synthetic', role='root',
                                       values=values, discard=True))
        self.assertTrue(opener.reply.closed)
        self.assertEqual(fixture.posts, 1)
        self.assertEqual(len(opener.requests), 1)
        request, timeout = opener.requests[0]
        self.assertEqual(timeout, 15)
        self.assertEqual(request.get_method(), 'POST')
        self.assertEqual(request.get_header('X-data-source'), 'main')
        self.assertEqual(json.loads(request.data), values)

    def test_nonwrite_and_unauthorized_discard_are_not_allowed(self):
        fixture = batch.Native(None)
        for args in ({'action': batch.OUTCOMES + ':list', 'values': []},
                     {'action': batch.OUTCOMES + ':create', 'values': [], 'discard': True},
                     {'action': batch.OUTCOMES + ':create', 'values': [], 'token': 'synthetic',
                      'role': batch.READER, 'discard': True}):
            with self.assertRaises(ValueError):
                fixture.call(**args)
        self.assertEqual(fixture.posts, 0)

    def test_pk_and_readback_envelopes_refuse_duplicate_untrusted_json(self):
        raw = '{"errors":[{"message":"Выпуск: ID already exists"}]}'.encode()
        self.assertEqual(batch.decoded(raw), batch.PK_ERROR)
        for error in ({'errors': [{'message': 'Unexpected validation failure'}]},
                      {'errors': [{'message': 'Выпуск: ID already exists', 'code': 'unknown'}]},
                      {'errors': [{'message': 'Выпуск: ID already exists'}, {'message': 'other'}]}):
            self.assertNotEqual(error, batch.PK_ERROR)
        for raw in (b'{"errors":[],"errors":[]}', b'{"secret":NaN}', b'\xff'):
            with self.assertRaisesRegex(ValueError, 'invalid response envelope'):
                batch.decoded(raw)


if __name__ == '__main__':
    unittest.main()
