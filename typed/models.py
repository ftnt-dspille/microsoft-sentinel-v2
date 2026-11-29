"""Pydantic models for every Microsoft Sentinel operation: the input a playbook sends and the output it gets back.

``OPERATION_MODELS`` maps each operation to ``(InputModel, OutputModel)``. Inputs accept the parameter names
the connector's info.json declares (camelCase or ``$`` names, through aliases) and the snake_case field names.
Output models allow extra keys, so an Azure field added later does not break a playbook.
"""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class _Model(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class _In(BaseModel):
    """Input base: unknown keys are ignored, field names and aliases both work."""
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


PATTERN_TYPES = Literal["Domain Name", "File", "IPV4 Address", "IPV6 Address", "URL"]
SEVERITIES = Literal["High", "Medium", "Low", "Informational"]
STATUSES = Literal["New", "Active", "Closed"]
CLOSE_CLASSIFICATIONS = Literal["Undetermined", "TruePositive", "BenignPositive", "FalsePositive"]
CLOSE_REASONS = Literal["InaccurateData", "IncorrectAlertLogic", "SuspiciousActivity", "SuspiciousButExpected"]
HTTP_METHODS = Literal["GET", "PUT", "POST", "PATCH", "DELETE"]


# --- shared odata inputs ------------------------------------------------------

class _Odata(_In):
    filter: Optional[str] = Field(None, alias="$filter")
    orderby: Optional[str] = Field(None, alias="$orderby")
    top: Optional[int] = Field(None, alias="$top", ge=1, le=1000)
    skip_token: Optional[str] = Field(None, alias="$skipToken")


class _SkipOnly(_In):
    skip_token: Optional[str] = Field(None, alias="$skipToken")


# --- threat intelligence indicators ---------------------------------------------

class _IndicatorFields(_In):
    display_name: str = Field(min_length=1, alias="displayName")
    pattern_type: PATTERN_TYPES = Field(alias="patternType")
    pattern: Optional[str] = None
    source: str = Field("Microsoft Sentinel", min_length=1)
    confidence: Optional[int] = Field(None, ge=0, le=100)
    description: Optional[str] = None
    threat_intelligence_tags: Optional[str] = Field(None, alias="threatIntelligenceTags")
    threat_types: Optional[str] = Field(None, alias="threatTypes")
    indicator_types: Optional[str] = Field(None, alias="indicatorTypes")
    labels: Optional[str] = None
    additional_fields: Optional[dict[str, Any]] = None


class CreateIndicatorInput(_IndicatorFields):
    pass


class UpdateIndicatorInput(_IndicatorFields):
    id: str = Field(min_length=1)


class GetAllIndicatorsInput(_Odata):
    pass


class IndicatorIdInput(_In):
    id: str = Field(min_length=1)


# --- incidents ----------------------------------------------------------------

class IncidentListInput(_Odata):
    created_datetime: Optional[str] = Field(None, alias="created_datetime")
    severity: Optional[SEVERITIES] = Field(None, alias="Severity")
    status: Optional[STATUSES] = Field(None, alias="Status")


class IncidentIdInput(_In):
    incident_id: str = Field(min_length=1, alias="incidentId")


class UpdateIncidentInput(_In):
    incident_id: str = Field(min_length=1, alias="incidentId")
    severity: SEVERITIES = Field(alias="Severity")
    status: STATUSES = Field(alias="Status")
    title: str = Field(min_length=1, alias="Title")
    description: Optional[str] = Field(None, alias="Description")
    labels: Optional[str] = None
    etag: Optional[str] = None
    comment: Optional[str] = Field(None, alias="Comment")
    classification: Optional[CLOSE_CLASSIFICATIONS] = None
    reason: Optional[CLOSE_REASONS] = None
    custom_attributes: Optional[dict[str, Any]] = None


class IncidentRelationCreateInput(_In):
    incident_id: str = Field(min_length=1, alias="incidentId")
    relation_name: str = Field(min_length=1, alias="relationName")
    resource_id: str = Field(min_length=1, alias="resourceId")


class IncidentRelationListInput(_Odata):
    incident_id: str = Field(min_length=1, alias="incidentId")


class IncidentRelationNameInput(_In):
    incident_id: str = Field(min_length=1, alias="incidentId")
    relation_name: str = Field(min_length=1, alias="relationName")


# --- incident comments --------------------------------------------------------

class CommentCreateInput(_In):
    incident_id: str = Field(min_length=1, alias="incidentId")
    message: str = Field(min_length=1)


class CommentListInput(_Odata):
    incident_id: str = Field(min_length=1, alias="incidentId")


class CommentIdInput(_In):
    incident_id: str = Field(min_length=1, alias="incidentId")
    incident_comment_id: str = Field(min_length=1, alias="incidentcommentId")


class CommentUpdateInput(CommentIdInput):
    message: str = Field(min_length=1)


# --- watchlists ---------------------------------------------------------------

class WatchlistCreateInput(_In):
    watchlist_alias: str = Field(min_length=1, alias="watchlistAlias")
    display_name: str = Field(min_length=1, alias="displayName")
    items_search_key: str = Field(min_length=1, alias="itemsSearchKey")
    provider: str = Field("Microsoft", min_length=1)
    source: Optional[str] = None
    description: Optional[str] = None
    etag: Optional[str] = None
    custom_attributes: Optional[dict[str, Any]] = None


class WatchlistUpdateInput(WatchlistCreateInput):
    source: str = Field(min_length=1)


class WatchlistAliasInput(_In):
    watchlist_alias: str = Field(min_length=1, alias="watchlistAlias")


class WatchlistListInput(_SkipOnly):
    pass


class WatchlistItemCreateInput(_In):
    watchlist_alias: str = Field(min_length=1, alias="watchlistAlias")
    items_key_value: dict[str, Any] = Field(alias="itemsKeyValue")
    watchlist_item_id: Optional[str] = Field(None, alias="watchlistItemId")
    etag: Optional[str] = None
    custom_attributes: Optional[dict[str, Any]] = None


class WatchlistItemUpdateInput(WatchlistItemCreateInput):
    watchlist_item_id: str = Field(min_length=1, alias="watchlistItemId")


class WatchlistItemIdInput(_In):
    watchlist_alias: str = Field(min_length=1, alias="watchlistAlias")
    watchlist_item_id: str = Field(min_length=1, alias="watchlistItemId")


class WatchlistItemListInput(_SkipOnly):
    watchlist_alias: str = Field(min_length=1, alias="watchlistAlias")


# --- generic ARM pass-through ---------------------------------------------------

class ApiRequestInput(_In):
    path: str = Field(min_length=1, description="ARM path under the ARM endpoint, starting with /.")
    method: HTTP_METHODS = "GET"
    query: Optional[dict[str, Any]] = None
    body: Optional[Any] = None
    api_version: Optional[str] = None


class NoInput(_In):
    """Operations that take no parameters."""


# --- outputs ------------------------------------------------------------------

class ResourceOut(_Model):
    """An ARM resource: indicator, incident, comment, relation, watchlist or watchlist item."""
    id: Optional[str] = None
    name: Optional[str] = None
    type: Optional[str] = None
    etag: Optional[str] = None
    kind: Optional[str] = None
    properties: Optional[dict[str, Any]] = None


class ListOut(_Model):
    """A page of resources. ``nextLink`` is passed back as ``$skipToken`` to read the next page."""
    value: list[Any] = Field(default_factory=list)
    nextLink: Optional[str] = None


class ResultOut(_Model):
    result: str


class ApiResponseOut(_Model):
    """Generic ARM response: the parsed body under ``body`` (dict, list or scalar) plus ``status``."""
    body: Optional[Any] = None


# --- operation -> (input, output) --------------------------------------------

OPERATION_MODELS: dict[str, tuple[type[BaseModel], type[BaseModel]]] = {
    "create_threat_intelligence_indicator": (CreateIndicatorInput, ResourceOut),
    "get_all_threat_intelligence_indicators": (GetAllIndicatorsInput, ListOut),
    "get_threat_intelligence_indicator": (IndicatorIdInput, ResourceOut),
    "update_threat_intelligence_indicator": (UpdateIndicatorInput, ResourceOut),
    "delete_threat_intelligence_indicator": (IndicatorIdInput, ResultOut),
    "get_incident_list": (IncidentListInput, ListOut),
    "get_incident": (IncidentIdInput, ResourceOut),
    "get_alert_list": (IncidentIdInput, ListOut),
    "get_entities_list": (IncidentIdInput, ListOut),
    "get_bookmarks_list": (IncidentIdInput, ListOut),
    "update_incident": (UpdateIncidentInput, ResourceOut),
    "create_incident_relations": (IncidentRelationCreateInput, ResourceOut),
    "get_all_incident_relations": (IncidentRelationListInput, ListOut),
    "get_incident_relations": (IncidentRelationNameInput, ResourceOut),
    "update_incident_relations": (IncidentRelationCreateInput, ResourceOut),
    "delete_incident_relation": (IncidentRelationNameInput, ResultOut),
    "create_incident_comment": (CommentCreateInput, ResourceOut),
    "get_all_incident_comments": (CommentListInput, ListOut),
    "get_incident_comment": (CommentIdInput, ResourceOut),
    "update_incident_comment": (CommentUpdateInput, ResourceOut),
    "delete_incident_comment": (CommentIdInput, ResultOut),
    "create_watchlist": (WatchlistCreateInput, ResourceOut),
    "get_all_watchlist": (WatchlistListInput, ListOut),
    "get_watchlist": (WatchlistAliasInput, ResourceOut),
    "update_watchlist": (WatchlistUpdateInput, ResourceOut),
    "delete_watchlist": (WatchlistAliasInput, ResultOut),
    "create_watchlist_item": (WatchlistItemCreateInput, ResourceOut),
    "get_all_watchlist_items": (WatchlistItemListInput, ListOut),
    "get_watchlist_item": (WatchlistItemIdInput, ResourceOut),
    "update_watchlist_item": (WatchlistItemUpdateInput, ResourceOut),
    "delete_watchlist_item": (WatchlistItemIdInput, ResultOut),
    "execute_api_request": (ApiRequestInput, ApiResponseOut),
}
