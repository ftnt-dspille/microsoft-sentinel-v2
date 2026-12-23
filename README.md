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
| ARM endpoint URL, Authority host | leave the defaults for the real service; set to a mock server URL for demos and tests |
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

## Data ingestion

`playbooks/ingestion.yaml` (source) and `playbooks/ingestion.json` (compiled, pinned to this connector's
version, no box configuration IDs) hold the Data Ingestion Wizard chain: collection `Sample - Microsoft
Sentinel - 2.0.0`, with three playbooks.

- `>> Microsoft Sentinel > Init Macros` creates the last-pull-time macro when it is missing.
- `> Microsoft Sentinel > Fetch` reads the watermark and calls `get_incident_list` with
  `$filter=properties/lastModifiedTimeUtc ge <watermark>`, ordered by `lastModifiedTimeUtc`. A cold start reads
  the backfill (7 days by default). A window that reaches Maximum Records Per Run (500) fails the run and does not
  advance the watermark.
- `Microsoft Sentinel > Ingest` returns a sample for the Data Mapping preview (`env_setup`), otherwise upserts one
  FortiSOAR alert per incident, keyed on `sourceId` = the incident's ARM `name`. Severity maps from the
  Sentinel severity (Informational becomes Low). State and status are set on create only, so an analyst's
  triage survives a re-read. The watermark advances last, after the records are written.

Regenerate the YAML with `tools/build_ingestion.py`, which uses the framework's
`fsr_playbooks.ingestion_template` and swaps its REST stand-in Fetch step for the connector operation. Then
`make ingestion INSTANCE=<alias>` compiles and pins the JSON. `tests/test_ingestion_pins.py` and
`tests/test_ingestion_mapping.py` check the pins, the upsert and the Jinja (window, severity, sourceId).

Set it up on a box with the wizard, which keeps the schedule disabled until someone enables it:

```python
client.connectors.ensure_ingestion("microsoft-sentinel-v2", config="<configuration-name>",
                                   cron="*/15 * * * *", enabled=False)
```

`make ingestion-live INSTANCE=<alias>` runs the live proof (`tools/ingestion_live.py`): it deploys the sample,
creates fresh test incidents, pulls twice (the second pull must fetch nothing new), edits an incident and sets an
analyst status to confirm the alert updates in place, and runs the Data Mapping preview. Counts go to
`scratch/ingestion-live.json` (gitignored). It leaves the schedule disabled.

Known limit: the ingestion collection is a separate JSON file and is not merged into `playbooks/playbooks.json`,
the file the connector bundle ships with its use-case collection. On a fresh box it is deployed separately for now
(the live proof tool does this); merging it into the shipped collection is open.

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

### Make targets

- `make test`: offline suite with the coverage gate (`COV_MIN`, default 80). No workspace.
- `make seed`: writes SeedAuth_CL rows through the lab's data collection endpoint and rule (skipped when the seed
  rows are already there), and PUTs a fixed incident, bookmark, relation, comment and watchlist. Writes
  `scratch/seed.json`. Needs the workspace and DCE/DCR names in the environment (`SENTINEL_SUBSCRIPTION_ID`,
  `SENTINEL_RESOURCE_GROUP`, `SENTINEL_WORKSPACE`, `SENTINEL_DCE_NAME`, `SENTINEL_DCR_NAME`) and a signed-in `az`.
- `make warm INSTANCE=<alias>`: writes `.cache/fsr_reference.db`, the box's catalog copy that `fsrpb` needs to
  compile the playbooks. Run it once per box.
- `make live INSTANCE=<alias>`: installs the staged connector if the box does not serve it yet, compiles
  `playbooks/playbooks.yaml`, deploys the collection, and runs every operation and branch in `live.yaml`.
  Writes `docs/live-record.json`. Add `LIVE_ENV=<envrun file>` to load the seed inputs, and
  `PYFSR="-e /path/to/pyfsr"` for a local pyfsr build with the live harness; the box alias is the pyfsr registry name.

## Packaging

`scripts/package.sh` builds `dist/microsoft-sentinel-v2-<version>.tgz` with a single top-level
`microsoft-sentinel-v2/` directory.

The exact permission each operation needs, with the requests it makes: [docs/permissions.md](docs/permissions.md).
