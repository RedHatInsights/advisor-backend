# Copyright 2016-2024 the Advisor Backend team at Red Hat.
# This file is part of the Insights Advisor project.

# Insights Advisor is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version.

# Insights Advisor is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
# more details.

# You should have received a copy of the GNU General Public License along
# with Insights Advisor. If not, see <https://www.gnu.org/licenses/>.

from io import StringIO
from unittest.mock import patch

from django.core.management import call_command
from django.db import connections
from django.test import TestCase

from api.management.commands.migrate_with_lock import MIGRATION_LOCK_ID

COMMAND_MODULE = 'api.management.commands.migrate_with_lock'


class MigrateWithLockTestCase(TestCase):
    """
    Session-level advisory locks are not transactional, so these tests can
    run inside TestCase's transaction.  A second database session stands in
    for another replica's init container.  The inner `migrate` call is
    patched out: the tests check the locking around it, not migrate itself.
    """
    def setUp(self):
        self.other = connections.create_connection('default')

    def tearDown(self):
        self.other.close()

    def other_try_lock(self):
        """
        Try to take the migration lock from the other session; release it
        again straight away if that worked.
        """
        with self.other.cursor() as cursor:
            cursor.execute('SELECT pg_try_advisory_lock(%s)', [MIGRATION_LOCK_ID])
            acquired = cursor.fetchone()[0]
            if acquired:
                cursor.execute('SELECT pg_advisory_unlock(%s)', [MIGRATION_LOCK_ID])
        return acquired

    def run_command(self):
        out = StringIO()
        call_command('migrate_with_lock', stdout=out)
        return out.getvalue()

    def test_migrates_while_holding_lock(self):
        lock_free_during_migrate = []

        def fake_migrate(*args, **kwargs):
            lock_free_during_migrate.append(self.other_try_lock())

        with patch(f'{COMMAND_MODULE}.call_command', side_effect=fake_migrate) as migrate:
            output = self.run_command()

        migrate.assert_called_once_with('migrate', interactive=False, verbosity=1)
        self.assertEqual(lock_free_during_migrate, [False])
        self.assertTrue(self.other_try_lock())
        self.assertIn('Acquired migration advisory lock', output)
        self.assertIn('Released migration advisory lock', output)

    def test_releases_lock_when_migrate_fails(self):
        with patch(f'{COMMAND_MODULE}.call_command', side_effect=RuntimeError('boom')):
            with self.assertRaisesRegex(RuntimeError, 'boom'):
                self.run_command()
        self.assertTrue(self.other_try_lock())
