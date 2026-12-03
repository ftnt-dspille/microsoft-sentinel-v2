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
| `sourceId` | `name` | the ARM resource name (a GUID) as the natural upsert key. **No source prefix**; a `source_id_prefix` template field is pending |
| `source` | connector label | "Microsoft Sentinel v2" |
| `severity` | `properties.severity` | the repo's `severity_expr` reaches the nested ARM property; resolveRange map `high→High, medium→Medium, low→Low, informational→Low`; unmapped → Medium. Live values: Medium(20), Low(9), High(8), Informational(1) |
| `description` | `properties.description` | HTML-escaped; empty-string default |
| `sourcedata` | full incident JSON | the complete ARM incident resource |
| `state` | (none) | create-only `New` (AlertState); never reset on update |
| `status` | (none) | create-only `Open`. **Vendor `properties.status` is deliberately NOT mapped**: the spec records that triage must never be reset by a re-pull. See decisions |
| `type` | (none) | **NOT mapped**: lands on the platform default "Other / Unknown". See decisions |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Incident lifecycle**: `properties.status` (New(10) / Active(10) / Closed(18) across the stored incidents), `properties.classification` (Undetermined / FalsePositive), `properties.classificationComment`, `properties.classificationReason`, `properties.owner`/`assignedTo`, `etag`
- **Incident context**: `properties.incidentNumber`, `properties.incidentUrl`, `properties.providerName` (Azure Sentinel / Microsoft XDR), `properties.alertProductNames[]`, `properties.alertsCount`, `properties.bookmarksCount`, `properties.commentsCount`, `properties.labels[]` (`labelName`, `labelType`), `properties.additionalData`, `properties.email`, `properties.id`
- **Timing**: `properties.createdTimeUtc`, `properties.firstActivityTimeUtc`, `properties.lastActivityTimeUtc`, `properties.lastModifiedTimeUtc` (the watermark field)

The alerts module on this schema has no columns for any of these; they ride in
`sourcedata` verbatim.

## Decisions pending

1. **`type`**: incidents carry no category field; there is no honest mapping
   signal, so these alerts stay Other / Unknown unless the mapping is driven from
   the analytic-rule provenance inside `additionalData`.
2. **`status`**: the strongest candidate of all seven sources: the vendor
   lifecycle is explicit (New / Active / Closed) and 18/38 stored incidents are
   Closed while their SOAR copies sit Open. The template's status machinery
   (`status_field`/`status_map`, refreshed on update, analyst `state` untouched)
   would map New→Open/New, Active→In Progress, Closed→Closed. This contradicts the
   spec's recorded "never reset triage" comment only if `state` were mapped; it
   would not be.
