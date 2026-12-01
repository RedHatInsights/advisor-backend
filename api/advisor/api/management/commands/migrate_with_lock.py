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

import os
import time

from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import connection

# Fixed session-level advisory lock key ("ADV_MIGR") used to serialize
# migrations across all Advisor replicas.  Keep it stable: pods running an
# older container_init.sh take the same key, and changing it would let them
# migrate concurrently with newer pods.
MIGRATION_LOCK_ID = 0x4144565F4D494752
# pg_locks splits a 64-bit advisory key into classid (high 32 bits) and
# objid (low 32 bits), with objsubid 1 for the bigint form.
LOCK_KEY_HI = MIGRATION_LOCK_ID >> 32
LOCK_KEY_LO = MIGRATION_LOCK_ID & 0xFFFFFFFF

DEFAULT_LOCK_TIMEOUT_SECONDS = 600
LOCK_POLL_INTERVAL_SECONDS = 2
LOCK_LOG_INTERVAL_SECONDS = 30

ADVISORY_LOCK_HOLDERS_SQL = r"""
SELECT a.pid,
       date_trunc('second', now() - a.xact_start) AS xact_age,
       left(regexp_replace(a.query, '\s+', ' ', 'g'), 120) AS query
FROM pg_locks l
JOIN pg_stat_activity a ON a.pid = l.pid
WHERE l.locktype = 'advisory' AND l.granted
  AND l.classid = %s::oid AND l.objid = %s::oid AND l.objsubid = 1
  AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
ORDER BY a.pid
"""


class Command(BaseCommand):
    help = (
        "Apply database migrations while holding a PostgreSQL advisory lock, "
        "so the init containers of all replicas run migrations one at a time."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            '--timeout',
            type=int,
            default=None,
            help=(
                'Seconds to wait for the migration advisory lock; 0 waits '
                'forever. Defaults to $MIGRATION_LOCK_TIMEOUT_SECONDS, or '
                f'{DEFAULT_LOCK_TIMEOUT_SECONDS} if that is unset.'
            ),
        )

    def lock_timeout(self, options):
        if options['timeout'] is not None:
            timeout = options['timeout']
        else:
            raw = os.getenv(
                'MIGRATION_LOCK_TIMEOUT_SECONDS',
                str(DEFAULT_LOCK_TIMEOUT_SECONDS),
            )
            try:
                timeout = int(raw)
            except ValueError:
                raise CommandError(
                    'MIGRATION_LOCK_TIMEOUT_SECONDS must be an integer, '
                    f'got {raw!r}'
                )
        if timeout < 0:
            raise CommandError('Migration lock timeout must be zero or positive')
        return timeout

    def lock_holders(self):
        with connection.cursor() as cursor:
            cursor.execute(ADVISORY_LOCK_HOLDERS_SQL, [LOCK_KEY_HI, LOCK_KEY_LO])
            return cursor.fetchall()

    def format_holders(self, holders):
        if not holders:
            return 'holder not visible in pg_stat_activity'
        return '; '.join(
            f'PID {pid}, transaction age {age}, query {query!r}'
            for pid, age, query in holders
        )

    def acquire_lock(self, timeout):
        started = time.monotonic()
        next_log = started + LOCK_LOG_INTERVAL_SECONDS
        waited = False
        while True:
            with connection.cursor() as cursor:
                cursor.execute(
                    'SELECT pg_try_advisory_lock(%s)', [MIGRATION_LOCK_ID]
                )
                acquired = cursor.fetchone()[0]
            if acquired:
                if waited:
                    elapsed = time.monotonic() - started
                    self.stdout.write(
                        f'Acquired migration advisory lock after {elapsed:.1f}s'
                    )
                else:
                    self.stdout.write('Acquired migration advisory lock')
                return

            now = time.monotonic()
            elapsed = now - started
            if not waited:
                wait_target = 'indefinitely' if timeout == 0 else f'up to {timeout}s'
                self.stdout.write(
                    f'Waiting for migration advisory lock ({wait_target}) ...'
                )
                waited = True
            if now >= next_log:
                self.stdout.write(
                    f'Still waiting for migration advisory lock '
                    f'({elapsed:.0f}s elapsed); held by '
                    f'{self.format_holders(self.lock_holders())}'
                )
                next_log = now + LOCK_LOG_INTERVAL_SECONDS
            if timeout and elapsed >= timeout:
                raise CommandError(
                    f'Timed out after {timeout}s waiting for the migration '
                    f'advisory lock; held by '
                    f'{self.format_holders(self.lock_holders())}'
                )
            sleep_for = LOCK_POLL_INTERVAL_SECONDS
            if timeout:
                sleep_for = min(sleep_for, max(0.0, timeout - elapsed))
            time.sleep(sleep_for)

    def handle(self, *args, **options):
        self.acquire_lock(self.lock_timeout(options))
        try:
            call_command('migrate', interactive=False, verbosity=options['verbosity'])
        finally:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        'SELECT pg_advisory_unlock(%s)', [MIGRATION_LOCK_ID]
                    )
                self.stdout.write('Released migration advisory lock')
            except Exception as exc:
                # If the session is gone, PostgreSQL has already released it.
                self.stderr.write(
                    f'Could not release migration advisory lock: {exc}'
                )
