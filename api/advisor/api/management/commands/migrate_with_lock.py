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

from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import connection

# Fixed advisory lock key ("ADV_MIGR") shared by every replica; keep it stable
# so pods from old and new images serialize on the same lock during a rollout.
MIGRATION_LOCK_ID = 0x4144565F4D494752


class Command(BaseCommand):
    help = (
        "Apply database migrations while holding a PostgreSQL advisory lock, "
        "so the init containers of all replicas run migrations one at a time."
    )

    def handle(self, *args, **options):
        self.stdout.write('Waiting for migration advisory lock ...')
        with connection.cursor() as cursor:
            cursor.execute('SELECT pg_advisory_lock(%s)', [MIGRATION_LOCK_ID])
        self.stdout.write('Acquired migration advisory lock')
        try:
            call_command('migrate', interactive=False, verbosity=options['verbosity'])
        finally:
            try:
                with connection.cursor() as cursor:
                    cursor.execute('SELECT pg_advisory_unlock(%s)', [MIGRATION_LOCK_ID])
                self.stdout.write('Released migration advisory lock')
            except Exception:
                self.stderr.write(
                    'Failed to release migration advisory lock; '
                    'it will be released on disconnect.'
                )
