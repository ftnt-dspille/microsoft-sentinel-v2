"""Operations for the Microsoft Sentinel v2 connector.

Every operation validates its parameters with the input model in typed/models.py, sends one or more ARM
requests through connections.SentinelClient, and returns the parsed body. Errors surface as ConnectorError
with the HTTP status and the Azure error code and message.
"""

from __future__ import annotations

import uuid

from connectors.core.connector import ConnectorError, get_logger

from .connections import API_VERSION, SentinelClient
from .typed import OPERATION_MODELS

logger = get_logger('microsoft-sentinel-v2')

#: stock pattern-type labels -> STIX-style pattern types Sentinel stores
PATTERN_TYPE = {
    "Domain Name": "domain-name",
    "File": "file",
    "IPV4 Address": "ipv4-addr",
    "IPV6 Address": "ipv6-addr",
    "URL": "url",
}


def _input(operation: str, params):
    """Validate the parameters against the operation's input model; a bad value is a ConnectorError."""
    input_model = OPERATION_MODELS[operation][0]
    try:
        return input_model.model_validate(params or {})
    except Exception as error:  # pydantic ValidationError
        first = str(error).splitlines()[0] if str(error) else 'invalid parameters'
        raise ConnectorError('Invalid parameters for {0}: {1}'.format(operation, first))


def _skip(skip_token):
    """Playbooks pass the nextLink of the previous page or the bare token; both reduce to the token."""
    if not skip_token:
        return None
    if '$skipToken=' in skip_token:
        return skip_token.split('$skipToken=', 1)[1].split('&', 1)[0]
    return skip_token


def _drop_empty(values: dict) -> dict:
    return {key: value for key, value in values.items() if value not in (None, '')}


def _strip_empty(value):
    """Recursively drop None, empty strings and empty dicts, keeping False and 0."""
    if isinstance(value, dict):
        cleaned = {k: _strip_empty(v) for k, v in value.items()}
        return {k: v for k, v in cleaned.items() if v not in (None, '', {})}
    if isinstance(value, list):
        return [_strip_empty(v) for v in value if v not in (None, '')]
    return value


def _split(value):
    return [item.strip() for item in value.split(',') if item.strip()] if value else None


def _indicator_payload(p) -> dict:
    pattern_type = PATTERN_TYPE[p.pattern_type]
    properties = {
        'confidence': p.confidence,
        'description': p.description,
        'displayName': p.display_name,
        'threatIntelligenceTags': _split(p.threat_intelligence_tags),
        'threatTypes': _split(p.threat_types),
        'indicatorTypes': _split(p.indicator_types),
        'labels': _split(p.labels),
        'patternType': pattern_type,
        'pattern': "[{0}:value = '{1}']".format(pattern_type, p.pattern) if p.pattern else None,
        'source': p.source,
    }
    if p.additional_fields:
        properties.update(p.additional_fields)
    return {'kind': 'indicator', 'properties': _strip_empty(properties)}


def _watchlist_payload(p) -> dict:
    properties = {
        'displayName': p.display_name,
        'itemsSearchKey': p.items_search_key,
        'provider': p.provider,
        'source': p.source,
        'description': p.description,
    }
    if p.custom_attributes:
        properties.update(p.custom_attributes)
    return _strip_empty({'etag': p.etag, 'properties': properties})


def _client(config) -> SentinelClient:
    return SentinelClient(config)


# --- threat intelligence indicators --------------------------------------------

def create_threat_intelligence_indicator(config, params, connector_info=None):
    p = _input('create_threat_intelligence_indicator', params)
    client = _client(config)
    return client.request('POST', client.sentinel_path('/threatIntelligence/main/createIndicator'),
                          body=_indicator_payload(p))


def get_all_threat_intelligence_indicators(config, params, connector_info=None):
    p = _input('get_all_threat_intelligence_indicators', params)
    client = _client(config)
    query = _drop_empty({'$filter': p.filter, '$orderby': p.orderby,
                         '$top': p.top, '$skipToken': _skip(p.skip_token)})
    return client.request('GET', client.sentinel_path('/threatIntelligence/main/indicators'), params=query)


def get_threat_intelligence_indicator(config, params, connector_info=None):
    p = _input('get_threat_intelligence_indicator', params)
    client = _client(config)
    return client.request('GET', client.sentinel_path('/threatIntelligence/main/indicators/' + p.id))


def update_threat_intelligence_indicator(config, params, connector_info=None):
    p = _input('update_threat_intelligence_indicator', params)
    client = _client(config)
    path = client.sentinel_path('/threatIntelligence/main/indicators/' + p.id)
    body = _indicator_payload(p)
    # The service checks the body's id against the path.
    body['name'] = p.id
    body['id'] = client.arm + path
    return client.request('PUT', path, body=body)


def delete_threat_intelligence_indicator(config, params, connector_info=None):
    p = _input('delete_threat_intelligence_indicator', params)
    client = _client(config)
    client.request('DELETE', client.sentinel_path('/threatIntelligence/main/indicators/' + p.id))
    return {'result': 'Deleted the indicator {0}'.format(p.id)}


# --- incidents ------------------------------------------------------------------

def get_incident_list(config, params, connector_info=None):
    p = _input('get_incident_list', params)
    client = _client(config)
    clauses = []
    if p.created_datetime:
        clauses.append('properties/createdTimeUtc ge ' + p.created_datetime)
    if p.severity:
        clauses.append("properties/severity eq '{0}'".format(p.severity))
    if p.status:
        clauses.append("properties/status eq '{0}'".format(p.status))
    if p.filter:
        clauses.append(p.filter)
    query = _drop_empty({'$filter': ' and '.join(clauses) or None, '$orderby': p.orderby,
                         '$top': p.top, '$skipToken': _skip(p.skip_token)})
    return client.request('GET', client.sentinel_path('/incidents'), params=query)


def get_incident(config, params, connector_info=None):
    p = _input('get_incident', params)
    client = _client(config)
    return client.request('GET', client.sentinel_path('/incidents/' + p.incident_id))


def update_incident(config, params, connector_info=None):
    p = _input('update_incident', params)
    client = _client(config)
    path = client.sentinel_path('/incidents/' + p.incident_id)
    # Labels are additive in the UI: keep the existing ones and append the new names.
    current = client.request('GET', path).get('properties', {}).get('labels') or []
    labels = list(current) + [{'labelName': name} for name in (_split(p.labels) or [])]
    properties = {
        'title': p.title,
        'description': p.description,
        'severity': p.severity,
        'status': p.status,
        'classification': p.classification,
        'classificationComment': p.comment,
        'classificationReason': p.reason,
        'labels': labels,
    }
    if p.custom_attributes:
        properties.update(p.custom_attributes)
    body = _strip_empty({'etag': p.etag, 'properties': properties})
    return client.request('PUT', path, body=body)


def get_alert_list(config, params, connector_info=None):
    p = _input('get_alert_list', params)
    client = _client(config)
    return client.request('POST', client.sentinel_path('/incidents/' + p.incident_id + '/alerts'), body={})


def get_entities_list(config, params, connector_info=None):
    p = _input('get_entities_list', params)
    client = _client(config)
    return client.request('POST', client.sentinel_path('/incidents/' + p.incident_id + '/entities'), body={})


def get_bookmarks_list(config, params, connector_info=None):
    p = _input('get_bookmarks_list', params)
    client = _client(config)
    return client.request('POST', client.sentinel_path('/incidents/' + p.incident_id + '/bookmarks'), body={})


# --- incident relations ---------------------------------------------------------

def _relation_path(client, incident_id, relation_name):
    return client.sentinel_path('/incidents/{0}/relations/{1}'.format(incident_id, relation_name))


def create_incident_relations(config, params, connector_info=None):
    p = _input('create_incident_relations', params)
    client = _client(config)
    return client.request('PUT', _relation_path(client, p.incident_id, p.relation_name),
                          body={'properties': {'relatedResourceId': p.resource_id}})


def get_all_incident_relations(config, params, connector_info=None):
    p = _input('get_all_incident_relations', params)
    client = _client(config)
    query = _drop_empty({'$filter': p.filter, '$orderby': p.orderby,
                         '$top': p.top, '$skipToken': _skip(p.skip_token)})
    return client.request('GET', client.sentinel_path('/incidents/{0}/relations'.format(p.incident_id)),
                          params=query)


def get_incident_relations(config, params, connector_info=None):
    p = _input('get_incident_relations', params)
    client = _client(config)
    return client.request('GET', _relation_path(client, p.incident_id, p.relation_name))


def update_incident_relations(config, params, connector_info=None):
    p = _input('update_incident_relations', params)
    client = _client(config)
    return client.request('PUT', _relation_path(client, p.incident_id, p.relation_name),
                          body={'properties': {'relatedResourceId': p.resource_id}})


def delete_incident_relation(config, params, connector_info=None):
    p = _input('delete_incident_relation', params)
    client = _client(config)
    client.request('DELETE', _relation_path(client, p.incident_id, p.relation_name))
    return {'result': "Deleted relation '{0}' from incident {1}".format(p.relation_name, p.incident_id)}


# --- incident comments ----------------------------------------------------------

def _comment_path(client, incident_id, comment_id=''):
    suffix = '/incidents/{0}/comments'.format(incident_id)
    if comment_id:
        suffix += '/' + comment_id
    return client.sentinel_path(suffix)


def create_incident_comment(config, params, connector_info=None):
    p = _input('create_incident_comment', params)
    client = _client(config)
    # Comment names are GUIDs; the stock connector sent a 128-bit integer, which Azure does not accept.
    return client.request('PUT', _comment_path(client, p.incident_id, str(uuid.uuid4())),
                          body={'properties': {'message': p.message}})


def get_all_incident_comments(config, params, connector_info=None):
    p = _input('get_all_incident_comments', params)
    client = _client(config)
    query = _drop_empty({'$filter': p.filter, '$orderby': p.orderby,
                         '$top': p.top, '$skipToken': _skip(p.skip_token)})
    return client.request('GET', _comment_path(client, p.incident_id), params=query)


def get_incident_comment(config, params, connector_info=None):
    p = _input('get_incident_comment', params)
    client = _client(config)
    return client.request('GET', _comment_path(client, p.incident_id, p.incident_comment_id))


def update_incident_comment(config, params, connector_info=None):
    p = _input('update_incident_comment', params)
    client = _client(config)
    return client.request('PUT', _comment_path(client, p.incident_id, p.incident_comment_id),
                          body={'properties': {'message': p.message}})


def delete_incident_comment(config, params, connector_info=None):
    p = _input('delete_incident_comment', params)
    client = _client(config)
    client.request('DELETE', _comment_path(client, p.incident_id, p.incident_comment_id))
    return {'result': 'Deleted comment {0} from incident {1}'.format(p.incident_comment_id, p.incident_id)}


# --- watchlists -----------------------------------------------------------------

def _watchlist_path(client, alias=''):
    suffix = '/watchlists' + ('/' + alias if alias else '')
    return client.sentinel_path(suffix)


def create_watchlist(config, params, connector_info=None):
    p = _input('create_watchlist', params)
    client = _client(config)
    return client.request('PUT', _watchlist_path(client, p.watchlist_alias), body=_watchlist_payload(p))


def get_all_watchlist(config, params, connector_info=None):
    p = _input('get_all_watchlist', params)
    client = _client(config)
    return client.request('GET', _watchlist_path(client), params=_drop_empty({'$skipToken': _skip(p.skip_token)}))


def get_watchlist(config, params, connector_info=None):
    p = _input('get_watchlist', params)
    client = _client(config)
    return client.request('GET', _watchlist_path(client, p.watchlist_alias))


def update_watchlist(config, params, connector_info=None):
    p = _input('update_watchlist', params)
    client = _client(config)
    return client.request('PUT', _watchlist_path(client, p.watchlist_alias), body=_watchlist_payload(p))


def delete_watchlist(config, params, connector_info=None):
    p = _input('delete_watchlist', params)
    client = _client(config)
    client.request('DELETE', _watchlist_path(client, p.watchlist_alias))
    return {'result': 'Deleted the watchlist {0}'.format(p.watchlist_alias)}


# --- watchlist items ------------------------------------------------------------

def _item_path(client, alias, item_id=''):
    suffix = '/watchlists/{0}/watchlistItems'.format(alias)
    if item_id:
        suffix += '/' + item_id
    return client.sentinel_path(suffix)


def _item_payload(p):
    properties = {'itemsKeyValue': p.items_key_value}
    if p.custom_attributes:
        properties.update(p.custom_attributes)
    return _strip_empty({'etag': p.etag, 'properties': properties})


def create_watchlist_item(config, params, connector_info=None):
    p = _input('create_watchlist_item', params)
    client = _client(config)
    item_id = p.watchlist_item_id or str(uuid.uuid4())
    return client.request('PUT', _item_path(client, p.watchlist_alias, item_id), body=_item_payload(p))


def get_all_watchlist_items(config, params, connector_info=None):
    p = _input('get_all_watchlist_items', params)
    client = _client(config)
    return client.request('GET', _item_path(client, p.watchlist_alias),
                          params=_drop_empty({'$skipToken': _skip(p.skip_token)}))


def get_watchlist_item(config, params, connector_info=None):
    p = _input('get_watchlist_item', params)
    client = _client(config)
    return client.request('GET', _item_path(client, p.watchlist_alias, p.watchlist_item_id))


def update_watchlist_item(config, params, connector_info=None):
    p = _input('update_watchlist_item', params)
    client = _client(config)
    return client.request('PUT', _item_path(client, p.watchlist_alias, p.watchlist_item_id),
                          body=_item_payload(p))


def delete_watchlist_item(config, params, connector_info=None):
    p = _input('delete_watchlist_item', params)
    client = _client(config)
    client.request('DELETE', _item_path(client, p.watchlist_alias, p.watchlist_item_id))
    return {'result': 'Deleted the watchlist item {0}'.format(p.watchlist_item_id)}


# --- generic ARM pass-through ---------------------------------------------------

def execute_api_request(config, params, connector_info=None):
    p = _input('execute_api_request', params)
    client = _client(config)
    if '://' in p.path or p.path.startswith('//'):
        raise ConnectorError('Give a path such as /subscriptions/...; a full URL is refused so the token '
                             'only goes to the configured ARM endpoint')
    body = client.request(p.method, p.path, params=p.query, body=p.body,
                          api_version=p.api_version or API_VERSION)
    return {'body': body}


# --- health ---------------------------------------------------------------------

def check_health(config, connector_info=None):
    """Acquire a token and read one incident from the workspace."""
    client = _client(config)
    client.access_token()
    client.request('GET', client.sentinel_path('/incidents'), params={'$top': 1})
    return True


operations = {
    'create_threat_intelligence_indicator': create_threat_intelligence_indicator,
    'get_all_threat_intelligence_indicators': get_all_threat_intelligence_indicators,
    'get_threat_intelligence_indicator': get_threat_intelligence_indicator,
    'update_threat_intelligence_indicator': update_threat_intelligence_indicator,
    'delete_threat_intelligence_indicator': delete_threat_intelligence_indicator,
    'get_incident_list': get_incident_list,
    'get_incident': get_incident,
    'update_incident': update_incident,
    'get_alert_list': get_alert_list,
    'get_entities_list': get_entities_list,
    'get_bookmarks_list': get_bookmarks_list,
    'create_incident_relations': create_incident_relations,
    'get_all_incident_relations': get_all_incident_relations,
    'get_incident_relations': get_incident_relations,
    'update_incident_relations': update_incident_relations,
    'delete_incident_relation': delete_incident_relation,
    'create_incident_comment': create_incident_comment,
    'get_all_incident_comments': get_all_incident_comments,
    'get_incident_comment': get_incident_comment,
    'update_incident_comment': update_incident_comment,
    'delete_incident_comment': delete_incident_comment,
    'create_watchlist': create_watchlist,
    'get_all_watchlist': get_all_watchlist,
    'get_watchlist': get_watchlist,
    'update_watchlist': update_watchlist,
    'delete_watchlist': delete_watchlist,
    'create_watchlist_item': create_watchlist_item,
    'get_all_watchlist_items': get_all_watchlist_items,
    'get_watchlist_item': get_watchlist_item,
    'update_watchlist_item': update_watchlist_item,
    'delete_watchlist_item': delete_watchlist_item,
    'execute_api_request': execute_api_request,
}
