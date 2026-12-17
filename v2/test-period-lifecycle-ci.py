import unittest
from unittest.mock import Mock, patch
import period_lifecycle_ci as lifecycle


class LifecycleTests(unittest.TestCase):
    def fake(self, mode='correct'):
        state = {'catalog': b'', 'data': b'baseline', 'applies': 0, 'rejected': False, 'links': []}
        complete = '\n'.join(f'{i+1}|{n}|t|CHECK (test)' for i, n in enumerate(sorted(lifecycle.DOMAIN_CHECKS))).encode()
        def pg(sql, *, expected=None):
            if sql == lifecycle.CATALOG: return state['catalog']
            if sql.startswith('SELECT count(*)'): return state['data']
            if sql in lifecycle.BAD_LINKS:
                self.assertEqual(expected, ('23514', 'ck_school_distinct_people'))
                state['links'].append(sql)
                if mode == 'bad_link': state['data'] = b'changed'
            elif sql.startswith('BEGIN;'):
                state['applies'] += 1
                if state['applies'] == 1: state['catalog'] = complete
                elif mode == 'recreated': state['catalog'] = complete.replace(b'1|', b'999|', 1)
            elif sql == lifecycle.BAD_UPDATE:
                self.assertEqual(expected, ('23514', 'ck_school_period'))
                state['rejected'] = True
                if mode == 'bad_mutation': state['data'] = b'changed'
            else: self.fail('unexpected SQL')
            return b''
        def upgrade():
            if mode == 'lost_constraint': state['catalog'] = b''
            if mode == 'changed_data': state['data'] = b'changed'
        return pg, upgrade, state

    def test_full_lifecycle(self):
        pg, upgrade, state = self.fake()
        lifecycle.verify_lifecycle(pg, upgrade)
        self.assertEqual(state['applies'], 2)
        self.assertTrue(state['rejected'])
        self.assertEqual(len(state['links']), 2)
        self.assertEqual(set(state['links']), set(lifecycle.BAD_LINKS))

    def test_lost_constraint_changed_record_or_recreate_detected(self):
        for mode in ('lost_constraint', 'changed_data', 'bad_mutation', 'bad_link', 'recreated'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                pg, upgrade, _ = self.fake(mode)
                lifecycle.verify_lifecycle(pg, upgrade)

    def test_runtime_is_pinned_to_clone(self):
        good = Mock(return_value='DB_DATABASE=otkrytie_v2_cf_plugin\nAPP_PORT=13002\n')
        self.assertEqual(lifecycle.runtime_for_lifecycle('synthetic', good),
                         'DB_DATABASE=otkrytie_v2_period_lifecycle\nAPP_PORT=13002\n')
        good.assert_called_once_with('synthetic')
        for bad in ('DB_DATABASE=production\nAPP_PORT=13002\n',
                    'DB_DATABASE=otkrytie_v2_cf_plugin\nAPP_PORT=13000\n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                lifecycle.runtime_for_lifecycle('synthetic', Mock(return_value=bad))

    def test_unsafe_sql_target_refused(self):
        with patch.object(lifecycle.subprocess, 'run') as run:
            for db, sql in (('production', 'SELECT 1'), (lifecycle.SOURCE_DB, 'UPDATE x SET y=1')):
                with self.subTest(db=db, sql=sql), self.assertRaises(ValueError):
                    lifecycle.pg(db, sql)
            run.assert_not_called()

    def test_nonfixture_host_refused(self):
        with patch.dict(lifecycle.os.environ, {'GITHUB_ACTIONS': 'false'}), self.assertRaises(ValueError):
            lifecycle.main('/opt/otkrytie-v2-ci.test')


if __name__ == '__main__':
    unittest.main()
