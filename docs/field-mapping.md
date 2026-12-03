---
title: 'Field mapping: sentinel ingestion to SOAR alerts'
category: connectors
status: reference
source: hand-written
topics:
- field-mapping
- ingestion
- data-ingestion
- alerts
- sentinel
summary: 'What the sentinel ingestion playbook maps into the FortiSOAR alerts module:
  mapped fields with the approved type/status maps and sourceId prefixes, the full
  unmapped vendor-field inventory preserved in sourcedata, and the mapping decisions.'
---

# Field mapping: Microsoft Sentinel v2 → SOAR alerts

What the data-ingestion playbook maps from Sentinel incidents (ARM
`get_incident_list`, ordered by `properties/lastModifiedTimeUtc`) into the
FortiSOAR `alerts` module, what it deliberately does not map, and where everything
else lives. Evidence basis: every alert's stored `sourcedata` on a live 8.0.1
appliance (38 incidents, 38 distinct keys); the ingestion spec lives in
`tools/build_ingestion.py` (`SPEC = IngestionSpec(...)`, the only repo using
`severity_expr` for a nested vendor field), rendered by
`fsr_playbooks.ingestion_template`.

## Mapped fields

| SOAR field | Vendor source | Notes |
|---|---|---|
| `name` | `properties.title` | truncated to 250 chars; "Untitled" when absent |
| `sourceId` | `sentinel-` ~ `name` | the ARM resource name (a GUID) as the natural upsert key with an explicit `sentinel-` prefix (other sources emit GUID-shaped ids too), via the template's first-class `source_id_prefix` field |
| `source` | connector label | "Microsoft Sentinel v2" |
| `severity` | `properties.severity` | the repo's `severity_expr` reaches the nested ARM property; resolveRange map `high→High, medium→Medium, low→Low, informational→Low`; unmapped → Medium. Live values: Medium(20), Low(9), High(8), Informational(1) |
| `description` | `properties.description` | HTML-escaped; empty-string default |
| `sourcedata` | full incident JSON | the complete ARM incident resource |
| `state` | (none) | create-only `New` (AlertState); never reset on update |
| `status` | `properties.status` | resolveRange picklist map: `New→Open, Active→Investigating, Closed→Closed`; unmapped values → Open. In `__fieldsToUpdate`, so every re-pull refreshes it |
| `type` | (none) | **NOT mapped**: lands on the platform default "Other / Unknown". See decisions |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Incident lifecycle**: `properties.classification` (Undetermined / FalsePositive), `properties.classificationComment`, `properties.classificationReason`, `properties.owner`/`assignedTo`, `etag`. `properties.status` is mapped (see above); the rest stay here
- **Incident context**: `properties.incidentNumber`, `properties.incidentUrl`, `properties.providerName` (Azure Sentinel / Microsoft XDR), `properties.alertProductNames[]`, `properties.alertsCount`, `properties.bookmarksCount`, `properties.commentsCount`, `properties.labels[]` (`labelName`, `labelType`), `properties.additionalData`, `properties.email`, `properties.id`
- **Timing**: `properties.createdTimeUtc`, `properties.firstActivityTimeUtc`, `properties.lastActivityTimeUtc`, `properties.lastModifiedTimeUtc` (the watermark field)

The alerts module on this schema has no columns for any of these; they ride in
`sourcedata` verbatim.

## Mapping decisions (approved 2026-12-03)

1. **`type`** stays unmapped: incidents carry no category field and the analytic-rule
   provenance inside `additionalData` is too indirect to route honestly, so these
   alerts stay on the platform default `Other / Unknown`.
2. **`status`** follows the vendor incident lifecycle (the strongest candidate of
   the seven sources): `New (10) / Active (10) / Closed (18)` across the stored
   incidents while their SOAR copies all sat `Open`. Map:
   `New→Open, Active→Investigating, Closed→Closed`, implemented as
   `status_expr="vars.item.properties.status"` + `status_map`, refreshed on every
   re-pull. Analyst `state` stays create-only, so triage is never reset: the
   spec's old "never reset triage" comment only ever guarded `state`, which is
   untouched.
3. **`sourceId` prefix**: `sentinel-`, via the template's first-class
   `source_id_prefix` spec field. Stored alerts whose sourceId is still the bare
   ARM name are migrated in place on the appliance; the next ingest run upserts on
   the prefixed key instead of duplicating them.
