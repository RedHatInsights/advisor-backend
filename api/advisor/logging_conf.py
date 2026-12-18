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

#
# Shared logging config for both the Django and gunicorn loggers
#
import json
import os
from os import getenv
import app_common_python
ENVIRONMENT = getenv('ADVISOR_ENV', 'dev').lower()
LOG_LEVEL = getenv('LOG_LEVEL', 'INFO').upper()
USE_CLOUDWATCH_LOGGING = getenv('USE_CLOUDWATCH_LOGGING', 'false').lower()

cfg = app_common_python.LoadedConfig
CLOWDER_ENABLED = os.getenv('CLOWDER_ENABLED', '').lower() == 'true'


def gunicorn_access_path(record):
    """
    Return the request path, without its query string, of a gunicorn.access
    record, or None for any other record.

    Use the request line ('r') rather than the path ('U'): OurFormatter cuts
    record.args down to the keys of the access-log message, which keep 'r' but
    not 'U', so a filter on a second handler (CloudWatch) only sees 'r'.
    """
    if getattr(record, 'name', None) != 'gunicorn.access':
        return None
    record_args = getattr(record, 'args', None)
    if not isinstance(record_args, dict):
        return None
    request_line = record_args.get('r')
    if not isinstance(request_line, str):
        return None
    parts = request_line.split()
    if len(parts) < 2:
        return None
    return parts[1].split('?', 1)[0]


def hide_metrics(record):
    # show metrics if in DEBUG
    if LOG_LEVEL == 'DEBUG':
        return True

    # otherwise do not
    record_name = getattr(record, "name", 'none')
    record_args = getattr(record, "args", None)
    if record_name in ('django.request', 'django.server') and record_args and isinstance(record_args, str):
        args = record_args.split()
        if len(args) > 1 and args[0] == 'GET' and args[1] == '/metrics':
            return False
    elif gunicorn_access_path(record) == '/metrics':
        return False
    return True


# Kubelet readiness and liveness probes, under any API prefix.
PROBE_PATH_SUFFIXES = ('/status/ready/', '/status/live/')


def hide_probes(record):
    """
    Kubelet probes hit the status endpoints every few seconds on every API
    pod, and their access records made up almost all of the API's log lines.
    Drop the successful ones outside DEBUG; a failing probe is still logged.
    """
    if LOG_LEVEL == 'DEBUG':
        return True

    path = gunicorn_access_path(record)
    if path is None or not path.endswith(PROBE_PATH_SUFFIXES):
        return True
    return not str(record.args.get('s', '')).startswith('2')


SATELLITE_SYSTEMS_PATH_PREFIX = '/r/insights/v1/systems/'


def hide_expected_satellite_404s(record):
    """
    Satellite clients routinely ask about systems Advisor does not hold, so a
    large share of django.request 404 warnings are expected.  gunicorn.access
    already records every request with its status, so the warning is duplicate
    noise; drop it outside DEBUG.
    """
    if LOG_LEVEL == 'DEBUG':
        return True

    if getattr(record, 'name', None) != 'django.request':
        return True
    if getattr(record, 'status_code', None) != 404:
        return True
    record_args = getattr(record, 'args', None)
    if not isinstance(record_args, (list, tuple)) or len(record_args) < 2:
        return True
    path = record_args[1]
    return not (
        isinstance(path, str)
        and path.startswith(SATELLITE_SYSTEMS_PATH_PREFIX)
    )


# Used by Django's settings.py
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'handlers': {
        'console': {
            'level': LOG_LEVEL,
            'class': 'logging.StreamHandler' if ENVIRONMENT == 'dev' else 'advisor_logging.AdvisorStreamHandler',
            'formatter': 'dev' if ENVIRONMENT == 'dev' else 'json',
            'filters': ['hide_metrics', 'hide_probes', 'hide_expected_satellite_404s', 'otel_context']
        },
    },
    'formatters': {
        'dev': {
            'format': '[%(asctime)s] %(levelname)s [%(name)s.%(module)s.%(funcName)s:%(lineno)d] '
                      '[%(thread)d  %(threadName)s] [%(process)d] %(message)s',
            'datefmt': '%H:%M:%S',
        },
        'json': {
            'class': 'advisor_logging.OurFormatter',
            'format': json.dumps({"extra": {"component": 'insights-advisor-api'}}),
        },
    },
    'loggers': {
        'django.request': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False
        },
        'django.server': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False
        },
        'advisor-log': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        'gunicorn.access': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        'gunicorn.error': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        'api.management': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        'api.scripts': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        'UnleashClient': {
            'handlers': ['console'],
            'level': 'WARNING',
            'propagate': False,
        },
        # OpenTelemetry's SDK logs a WARNING for every span attribute it
        # truncates to OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT.  Long
        # db.statement values are routine here, so downgrade that message to
        # DEBUG rather than flooding production logs.
        'opentelemetry.attributes': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
            'filters': ['otel_attribute_truncation'],
        },
    },
    'filters': {
        'hide_metrics': {
            '()': 'django.utils.log.CallbackFilter',
            'callback': hide_metrics
        },
        'hide_probes': {
            '()': 'django.utils.log.CallbackFilter',
            'callback': hide_probes
        },
        'hide_expected_satellite_404s': {
            '()': 'django.utils.log.CallbackFilter',
            'callback': hide_expected_satellite_404s
        },
        'otel_context': {
            '()': 'telemetry.OTelContextualFilter',
        },
        'otel_attribute_truncation': {
            '()': 'telemetry.OTelAttributeTruncationFilter',
        },
    },
}


def load_cloudwatch_logging():
    if CLOWDER_ENABLED:
        cw = cfg.logging.cloudwatch
        AWS_ACCESS_KEY_ID = os.environ.get('AWS_ACCESS_KEY_ID', cw.accessKeyId)
        AWS_SECRET_ACCESS_KEY = os.environ.get('AWS_SECRET_ACCESS_KEY', cw.secretAccessKey)
        AWS_REGION_NAME = os.environ.get('AWS_REGION_NAME', cw.region)
        CW_LOG_GROUP = os.environ.get('CW_LOG_GROUP', cw.logGroup)
    else:
        AWS_ACCESS_KEY_ID = getenv('AWS_ACCESS_KEY_ID')
        AWS_SECRET_ACCESS_KEY = getenv('AWS_SECRET_ACCESS_KEY')
        AWS_REGION_NAME = getenv('AWS_REGION_NAME', 'us-east-1')
        CW_LOG_GROUP = getenv('CW_LOG_GROUP', 'platform-dev')

    CW_CREATE_LOG_GROUP = os.environ.get('CW_CREATE_LOG_GROUP', "").lower() == "true"
    CW_LOG_STREAM = os.environ.get('HOSTNAME', os.uname())

    if AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY:

        import boto3
        CW_CLIENT = boto3.client(
            'logs',
            aws_access_key_id=AWS_ACCESS_KEY_ID,
            aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
            region_name=AWS_REGION_NAME
        )

        LOGGING['handlers']['cloudwatch'] = {
            'level': LOG_LEVEL,
            'class': 'watchtower.CloudWatchLogHandler',
            'boto3_client': CW_CLIENT,
            'log_group': CW_LOG_GROUP,
            'stream_name': str(CW_LOG_STREAM),
            'formatter': 'json',
            'create_log_group': CW_CREATE_LOG_GROUP,
            'filters': ['hide_metrics', 'hide_probes', 'hide_expected_satellite_404s', 'otel_context']
        }
        for logger in LOGGING['loggers']:
            LOGGING['loggers'][logger]['handlers'].append('cloudwatch')


if USE_CLOUDWATCH_LOGGING == 'true':
    load_cloudwatch_logging()


# Used by gunicorn's --config option
logconfig_dict = LOGGING
