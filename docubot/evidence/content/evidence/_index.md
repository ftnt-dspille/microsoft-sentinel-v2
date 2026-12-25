---
title: "Microsoft Sentinel: evidence"
weight: 1
---

The Sentinel connector shown here is the v2 install. The legacy install shares
the tile title but carries no configurations. The playbook run on this page used
a mock Microsoft service, not a real tenant.

The connector's Configurations tab for the v2 install, with the sentinel-v2-lab
configuration selected.

<!-- step: ev01-01-configuration -->
![sentinel-01-configuration](sentinel-01-configuration.png?height=600px)

The Data Ingestion row for the v2 install, with the wizard link and the schedule
state.

<!-- step: ev01-02-ingestion -->
![sentinel-02-ingestion](sentinel-02-ingestion.png?height=600px)

One Sentinel incident as a FortiSOAR alert, with its mapped type and status and
the `sentinel-` source identifier.

<!-- step: ev01-03-ingested-alert -->
![sentinel-03-ingested-alert](sentinel-03-ingested-alert.png?height=600px)

The Sentinel Incident Triage run, FINISHED, against a mock Microsoft service.
The incident was set to active and commented on.

<!-- step: ev01-04-usecase-run -->
![sentinel-04-usecase-run](sentinel-04-usecase-run.png?height=600px)

The OUTPUT pane of the Get Incident step, the incident from the mock service.

<!-- step: ev01-05-step-output -->
![sentinel-05-step-output](sentinel-05-step-output.png?height=600px)
