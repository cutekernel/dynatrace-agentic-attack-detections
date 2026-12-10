# Dynatrace Agentic Attack Detections

Deployable Dynatrace Davis alert pack for detecting high-confidence User-Agent
indicators associated with agentic attack frameworks. It searches Grail spans
and logs and creates a custom alert for each matching host and indicator.

## Prerequisites

- Dynatrace SaaS with Grail
- Python 3
- `dtctl` installed and authenticated
- The installing user needs `settings:objects:write`
- The alert execution user needs:
  - `storage:logs:read`
  - `storage:spans:read`
- When using the current user as the execution user:
  - `davis:analyzers:execute`
- When using a service user as the execution user:
  - `iam:service-users:use`

## What this is for

This pack installs a Davis custom alert that detects high-confidence
agentic-attack User-Agent indicators in Dynatrace spans and logs.

Dynatrace must already ingest the User-Agent in a span or log.
The installer reads `indicators.csv` automatically; customers do not upload it
separately.

Clone the repository:

```bash
git clone https://github.com/cutekernel/dynatrace-agentic-attack-detections.git
cd dynatrace-agentic-attack-detections
```

## Find the deployment parameters

Find the dtctl context:

```bash
dtctl config current-context --plain
```

Find the current user UUID:

```bash
dtctl auth whoami --plain
```

To use a dedicated service user, find its UUID:

```bash
dtctl get users --filter "SERVICE_USER_NAME_OR_EMAIL" --plain
```

This lookup also requires `iam:users:read`.

Use the context as `CUSTOMER_CONTEXT` and the selected user UUID as
`ACTOR_UUID`.

## Upload the custom alert

Validate without changing the tenant:

```bash
python3 install.py \
  --context CUSTOMER_CONTEXT \
  --actor ACTOR_UUID
```

Upload and enable the alert:

```bash
python3 install.py \
  --context CUSTOMER_CONTEXT \
  --actor ACTOR_UUID \
  --apply \
  --enabled
```

Run the upload command only once. Running it again can create a duplicate
detector.

Confirm it was created:

```bash
dtctl describe anomaly-detector \
  "Agentic IOC | Portable user-agent detector" \
  --context CUSTOMER_CONTEXT
```
