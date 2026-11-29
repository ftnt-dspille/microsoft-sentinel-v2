"""Azure Resource Manager client for Microsoft Sentinel (Microsoft.SecurityInsights).

Auth: OAuth2 client credentials against Microsoft Entra ID, scope
``https://management.azure.com/.default``. The app registration needs
Microsoft Sentinel Contributor on the workspace (Log Analytics Reader is enough
for read-only operations). Tokens are cached in-process per (authority, tenant,
client) until shortly before expiry, so one configuration serves several
operations without a token request each time.

Connector configuration:

- ``resource``: ARM base URL, default ``https://management.azure.com``.
- ``authority_host``: Entra ID host, default ``https://login.microsoftonline.com``.
  Both exist so the offline test server can stand in for Azure; leave the defaults in production.
- ``tenant_id``, ``client_id``, ``client_secret``: the app registration.
- ``WorkspaceSubscriptionId``, ``WorkspaceResourceGroup``, ``WorkspaceName``: the Sentinel workspace.
- ``verify_ssl``: default true.
"""

from __future__ import annotations

import hashlib
import threading
import time
from urllib.parse import urlparse

import requests

from connectors.core.connector import ConnectorError, get_logger

logger = get_logger('microsoft-sentinel-v2')

DEFAULT_ARM = 'https://management.azure.com'
DEFAULT_AUTHORITY = 'https://login.microsoftonline.com'
ARM_SCOPE = 'https://management.azure.com/.default'
API_VERSION = '2025-09-01'
DEFAULT_TIMEOUT = 60
_TOKEN_REFRESH_MARGIN = 60  # seconds before expiry a cached token is stale

_token_cache: dict = {}
_token_lock = threading.Lock()


def _base(url: str, default: str) -> str:
    url = (url or default).strip().rstrip('/')
    if not urlparse(url).scheme:
        url = 'https://' + url
    return url


def _error_text(response) -> str:
    """Azure ARM and Entra errors: {"error": {"code", "message"}} or {"error", "error_description"}."""
    try:
        body = response.json()
    except ValueError:
        return (response.text or response.reason or '').strip()[:500]
    if isinstance(body, dict):
        error = body.get('error')
        if isinstance(error, dict):
            return '{0}: {1}'.format(error.get('code', ''), error.get('message', '')).strip(': ')
        if error:
            return '{0}: {1}'.format(error, body.get('error_description', '')).strip(': ')
    return str(body)[:500]


class SentinelClient:
    """One client per connector call: resolves the config, mints or reuses a token, sends requests."""

    def __init__(self, config: dict):
        config = config or {}
        self.arm = _base(config.get('resource'), DEFAULT_ARM)
        self.authority = _base(config.get('authority_host'), DEFAULT_AUTHORITY)
        self.tenant_id = (config.get('tenant_id') or '').strip()
        self.client_id = (config.get('client_id') or '').strip()
        self.client_secret = config.get('client_secret') or ''
        self.subscription_id = (config.get('WorkspaceSubscriptionId') or '').strip()
        self.resource_group = (config.get('WorkspaceResourceGroup') or '').strip()
        self.workspace = (config.get('WorkspaceName') or '').strip()
        self.verify = config.get('verify_ssl', True) is not False
        missing = [name for name, value in (('tenant_id', self.tenant_id), ('client_id', self.client_id),
                                            ('client_secret', self.client_secret),
                                            ('WorkspaceSubscriptionId', self.subscription_id),
                                            ('WorkspaceResourceGroup', self.resource_group),
                                            ('WorkspaceName', self.workspace)) if not value]
        if missing:
            raise ConnectorError('Missing configuration: ' + ', '.join(missing))

    # --- paths -------------------------------------------------------------

    def workspace_path(self) -> str:
        return ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.OperationalInsights/'
                'workspaces/{2}').format(self.subscription_id, self.resource_group, self.workspace)

    def sentinel_path(self, suffix: str = '') -> str:
        return self.workspace_path() + '/providers/Microsoft.SecurityInsights' + suffix

    # --- token -------------------------------------------------------------

    def token_url(self) -> str:
        return '{0}/{1}/oauth2/v2.0/token'.format(self.authority, self.tenant_id)

    def access_token(self) -> str:
        # The secret is part of the key (as a digest) so a wrong secret never reuses a good token.
        key = (self.authority, self.tenant_id, self.client_id,
               hashlib.sha256(self.client_secret.encode()).hexdigest())
        with _token_lock:
            cached = _token_cache.get(key)
            if cached and time.time() < cached['expires_at'] - _TOKEN_REFRESH_MARGIN:
                return cached['token']
            try:
                response = requests.post(self.token_url(), verify=self.verify, timeout=DEFAULT_TIMEOUT, data={
                    'grant_type': 'client_credentials',
                    'client_id': self.client_id,
                    'client_secret': self.client_secret,
                    'scope': ARM_SCOPE,
                })
            except requests.exceptions.RequestException as error:
                raise ConnectorError('Token request failed: {0}'.format(error))
            if response.status_code != 200:
                raise ConnectorError('Token request failed (HTTP {0}): {1}'.format(
                    response.status_code, _error_text(response)))
            body = response.json()
            _token_cache[key] = {
                'token': body['access_token'],
                'expires_at': time.time() + float(body.get('expires_in', 3600)),
            }
            return _token_cache[key]['token']

    # --- requests ----------------------------------------------------------

    def request(self, method: str, path: str, params=None, body=None, api_version: str = API_VERSION):
        """Send one ARM request. ``path`` is relative to the ARM base; returns the parsed body or {}."""
        if not path.startswith('/'):
            raise ConnectorError('Path must start with / and be relative to the ARM endpoint')
        query = dict(params or {})
        query.setdefault('api-version', api_version)
        url = self.arm + path
        headers = {'Authorization': 'Bearer ' + self.access_token(), 'Accept': 'application/json'}
        try:
            response = requests.request(method, url, params=query, json=body, headers=headers,
                                        verify=self.verify, timeout=DEFAULT_TIMEOUT)
        except requests.exceptions.SSLError:
            raise ConnectorError('SSL certificate validation failed')
        except requests.exceptions.Timeout:
            raise ConnectorError('The request timed out while trying to connect to the server')
        except requests.exceptions.RequestException as error:
            raise ConnectorError('Unable to connect to the server: {0}'.format(error))
        if response.status_code in (200, 201, 202):
            return response.json() if response.text else {}
        if response.status_code == 204:
            return {}
        raise ConnectorError('HTTP {0} {1}: {2}'.format(response.status_code, method, _error_text(response)))
