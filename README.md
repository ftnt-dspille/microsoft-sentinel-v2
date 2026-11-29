# Microsoft Sentinel v2 - FortiSOAR connector

A FortiSOAR connector for Microsoft Sentinel (Microsoft.SecurityInsights through Azure Resource Manager). It
covers incidents, incident alerts, entities and bookmarks, incident relations and comments, threat
intelligence indicators and watchlists with their items, and an Execute API Request operation that calls any
ARM endpoint with the connector's own credentials.

## Authentication and permissions

Register an app in Microsoft Entra ID (single tenant), create a client secret, and grant the app on the
Sentinel workspace:

- Microsoft Sentinel Contributor (incidents, comments, relations, watchlists, indicators, bookmarks)
- Log Analytics Reader (read-only use)

Tokens are requested with client credentials (scope `https://management.azure.com/.default`) and cached
in-process until shortly before expiry.

## Configuration

| Field | Value |
|---|---|
| ARM endpoint URL | `https://management.azure.com` (default) |
| Authority host | `https://login.microsoftonline.com` (default) |
| Tenant ID | `<tenant-id>` |
| Client ID | `<client-id>` |
| Client Secret | the app's secret value |
| Workspace Subscription ID | `<subscription-id>` |
| Workspace Resource Group | `<resource-group>` |
| Workspace Name | `<workspace-name>` |
| Verify SSL | on |

## Operations

Thirty-two operations: the 31 of 1.1.0 (see `info.json`) plus Execute API Request. Each has a pydantic input
and output model in `typed/models.py`. Execute API Request takes a path such as
`/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.OperationalInsights/workspaces/<workspace-name>/tables`
(a full URL is refused) and returns the parsed body under `body`.

Notes on Azure behaviour the operations expose:

- Update Incident Relation is a PUT on the relation name. Azure answers 409 when a relation with that name
  already exists; delete it first, or create a new one with a new name.
- Delete operations are idempotent: Azure returns success for a missing comment, relation or indicator.

## Use-case playbook

`playbooks/playbooks.yaml` (source) and `playbooks/playbooks.json` (built with `fsrpb compile`) hold
Sentinel Incident Triage: it reads the incident, escalates High severity, notes whether bookmarks are linked,
and closes the incident with a classification when asked. Outcomes: triaged, escalated, closed, not_found.

## Setting up a test environment

Use placeholders in any shared notes; keep real identifiers in local, gitignored files.

1. Create a resource group, a Log Analytics workspace, and onboard Microsoft Sentinel to it.
2. Register the app and grant the roles above on the workspace.
3. Seed placeholder data if you want alerts: a custom table with failed sign-ins from a documentation address
   (`203.0.113.0/24`) and example.com accounts, and a scheduled analytics rule over it. Keep ingestion small.
4. Export the connector variables and capture (see below), or run the offline suite only.

The capture tool reads these variables from the environment and writes sanitised mocks:

```
SENTINEL_TENANT_ID, SENTINEL_CLIENT_ID, SENTINEL_CLIENT_SECRET,
SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE
python tools/capture_sentinel.py capture     # all operations, success and error mocks
python tools/capture_sentinel.py status      # 400, 401, 403 and 404 status mocks
```

Every configured value and every GUID is replaced in the output, and the tool refuses to write a file that still
contains a configured value.

## Tests

```
pytest tests/test_offline.py     # fake ARM and Entra server on loopback, no network
pytest tests                     # adds the coverage gate (models, mocks, error mocks, coverage of operations)
```

Mocks: `fixtures/live/` (success and error, captured from a live workspace), `fixtures/live/status/`, and
`fixtures/synthetic/` (the three idempotent deletes and the 429 status). `fixtures/registry.py` gives the
reason for each synthetic mock.

## Packaging

`scripts/package.sh` builds `dist/microsoft-sentinel-v2-<version>.tgz` with a single top-level
`microsoft-sentinel-v2/` directory.
