# Release notes

## 2.0.0

The v2 Microsoft Sentinel connector. Same operations as 1.1.0 (incidents, incident alerts, entities and bookmarks, incident relations and comments, threat intelligence indicators, watchlists and watchlist items), with these changes:

- Pydantic input and output models for every operation (`typed/models.py`). Inputs keep the parameter names of 1.1.0.
- A new operation, Execute API Request: any Azure Resource Manager endpoint with the connector's credentials. A full URL is refused, so the token only goes to the configured ARM endpoint.
- Authentication is client credentials (service principal, scope `https://management.azure.com/.default`). The 1.1.0 authorization-code step and its Authorization Code field are removed: a service principal cannot complete an interactive consent, and the token was refreshed from a stored code.
- Configuration: `authority_host` is added (Entra ID login endpoint, default public cloud). `code` and `redirect_uri` are removed.
- Create Incident Comment names the comment with a GUID. 1.1.0 sent a 128-bit integer, which the service does not accept.
- Create Watchlist Item honours a supplied `watchlistItemId`.
- Errors: HTTP status and the Azure error code and message are returned. 1.1.0 returned a 404 as an empty success.
- Use-case playbook: Sentinel Incident Triage (escalates High severity, notes linked bookmarks, closes with a classification).

Verification: every operation was run against a live Sentinel workspace, and the success and error mocks in `fixtures/live/` are captured from it (sanitised). Three delete operations and the 429 status are synthetic; `fixtures/registry.py` gives the reason.
