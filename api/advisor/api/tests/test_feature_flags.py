# Copyright 2016-2026 the Advisor Backend team at Red Hat.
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

from unittest.mock import patch

from django.test import RequestFactory, SimpleTestCase, override_settings
from UnleashClient import UnleashClient

import feature_flags
from feature_flags import Client, feature_flag_is_enabled, FLAG_ADVISOR_KESSEL_ENABLED
from middleware.feature_flags_context import feature_flags_context


class UnleashClientConnectTests(SimpleTestCase):
    @override_settings(UNLEASH_URL=None, UNLEASH_FAKE_INITIALIZE=False)
    def test_missing_url_creates_no_client(self):
        with self.assertLogs('feature_flags', level='WARNING') as logs, \
                patch('feature_flags.UnleashClient') as unleash_client_class:
            client = Client().connect()

        self.assertIsNone(client)
        unleash_client_class.assert_not_called()
        self.assertIn('No Unleash URL configured', logs.output[0])

    @override_settings(UNLEASH_URL='', UNLEASH_FAKE_INITIALIZE=False)
    def test_empty_url_creates_no_client(self):
        with self.assertLogs('feature_flags', level='WARNING'), \
                patch('feature_flags.UnleashClient') as unleash_client_class:
            client = Client().connect()

        self.assertIsNone(client)
        unleash_client_class.assert_not_called()

    @override_settings(UNLEASH_URL='http://unleash:4242/api', UNLEASH_FAKE_INITIALIZE=False)
    def test_configured_url_is_kept_and_initialized(self):
        with patch.object(UnleashClient, 'initialize_client') as initialize:
            client = Client().connect()

        initialize.assert_called_once()
        self.assertEqual(client.unleash_url, 'http://unleash:4242/api')


@patch.object(feature_flags, '_client', None)
class NoUnleashClientTests(SimpleTestCase):
    @override_settings(KESSEL_ENABLED=True)
    def test_flag_uses_fallback_setting_when_enabled(self):
        self.assertTrue(feature_flag_is_enabled(FLAG_ADVISOR_KESSEL_ENABLED))

    @override_settings(KESSEL_ENABLED=False)
    def test_flag_uses_fallback_setting_when_disabled(self):
        self.assertFalse(feature_flag_is_enabled(FLAG_ADVISOR_KESSEL_ENABLED))

    def test_middleware_skips_context_without_client(self):
        middleware = feature_flags_context(lambda request: 'response')
        self.assertEqual(middleware(RequestFactory().get('/')), 'response')
