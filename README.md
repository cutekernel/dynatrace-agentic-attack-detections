# Dynatrace Agentic Attack Detections

## Prerequisites

- Dynatrace SaaS with Grail
- Python 3
- `dtctl` installed and authenticated
- A user or service user with:
  - `settings:objects:write`
  - `storage:logs:read`
  - `storage:spans:read`
  - `iam:service-users:use`

## What this is for

This pack installs a Davis custom alert that detects high-confidence
agentic-attack User-Agent indicators in Dynatrace spans and logs.

Dynatrace must already ingest the User-Agent in a span or log.
The installer reads `indicators.csv` automatically; customers do not upload it
separately.

Clone the repository:

```bash
git clone git@github.com:cutekernel/dynatrace-agentic-attack-detections.git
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

Use the context as `CUSTOMER_CONTEXT` and the UUID as `SERVICE_USER_UUID`.

## Upload the custom alert

Validate without changing the tenant:

```bash
python3 install.py \
  --context CUSTOMER_CONTEXT \
  --actor SERVICE_USER_UUID
```

Upload and enable the alert:

```bash
python3 install.py \
  --context CUSTOMER_CONTEXT \
  --actor SERVICE_USER_UUID \
  --apply \
  --enabled
```

Confirm it was created:

```bash
dtctl describe anomaly-detector \
  "Agentic IOC | Portable user-agent detector"
```
