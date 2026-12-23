# Release notes

## 2.0.2

- Optional base-URL override fields (leave empty for the real service; set to a mock server for demos and tests). With the fields empty nothing changes.

## 2.0.1

Sample playbooks now cover every operation: 28 per-operation playbooks were added beside the existing Sentinel Incident Triage use case, so all 32 operations are referenced by a sample. Each one takes its operation's parameters as typed inputs, makes one connector call and returns a summary. Operations whose fields depend on a type (threat intelligence indicator pattern type) are pinned to their first type in the sample. The sample collection is renamed to "Sample - Microsoft Sentinel - 2.0.1".

No connector code changed. Verification: offline tests and the operation-coverage gate pass; the playbooks compile and validate. The new playbooks have not been run against a live workspace.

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
