#!/usr/bin/env python3
"""Build and validate a portable Dynatrace user-agent IOC alert."""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import tempfile
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
PACK_INDICATORS = SCRIPT_DIR / "indicators.csv"
REPOSITORY_INDICATORS = REPOSITORY_ROOT / "iocs" / "indicators.csv"
TITLE = "Agentic IOC | Portable user-agent detector"


def dql_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def read_indicators(include_medium: bool, path: Path) -> list[str]:
    accepted = {"high", "medium"} if include_medium else {"high"}
    with path.open(newline="", encoding="utf-8") as handle:
        values = {
            row["value"].strip()
            for row in csv.DictReader(handle)
            if row["type"] == "user_agent"
            and row["confidence"] in accepted
            and row["value"].strip()
        }
    return sorted(values, key=str.casefold)


def dql_set(values: list[str], raw_content: bool = False) -> str:
    if raw_content:
        values = [f"*{value}*" for value in values]
    return "{" + ", ".join(dql_string(value) for value in values) + "}"


def build_query(indicators: list[str]) -> str:
    exact = dql_set(indicators)
    # Substring matching short values such as "cyber" against every raw log line
    # is both noisy and expensive. Parsed fields still use the complete list.
    raw_safe_indicators = [value for value in indicators if len(value) >= 8]
    contained = dql_set(raw_safe_indicators, raw_content=True)
    return f"""fetch spans, from: -5m
| filter span.kind == "server"
| fieldsAdd
    observed_at = start_time,
    telemetry_source = "spans",
    source_host = coalesce(host.name, "unknown"),
    user_agent = coalesce(
      user_agent.original,
      `http.request.header.user-agent`,
      browser.user_agent
    )
| fields observed_at, telemetry_source, source_host, dt.smartscape.host, user_agent
| append [
    fetch logs, from: -5m
    | fieldsAdd
        observed_at = timestamp,
        telemetry_source = "logs",
        source_host = coalesce(host.name, "unknown"),
        user_agent = coalesce(
          user_agent.original,
          browser.user_agent,
          `http.request.header.user-agent`,
          userAgent,
          UserAgent,
          http.user_agent,
          aws.cloudtrail.user_agent
        )
    | fields observed_at, telemetry_source, source_host, dt.smartscape.host, user_agent
  ]
| filter isNotNull(user_agent)
| fieldsAdd user_agent = trim(replaceString(user_agent, "+", " "))
| filter matchesValue(user_agent, {exact})
| summarize {{
    hits = count(),
    first_seen = min(observed_at),
    last_seen = max(observed_at),
    telemetry_sources = collectDistinct(telemetry_source)
  }}, by: {{dt.smartscape.host, source_host, indicator = user_agent}}
| append [
    fetch logs, from: -5m
    | fieldsAdd
        source_host = coalesce(host.name, "unknown"),
        parsed_user_agent = coalesce(
          user_agent.original,
          browser.user_agent,
          `http.request.header.user-agent`,
          userAgent,
          UserAgent,
          http.user_agent,
          aws.cloudtrail.user_agent
        )
    | filter isNull(parsed_user_agent)
    | filter matchesValue(content, {contained})
    | summarize {{
        hits = count(),
        first_seen = min(timestamp),
        last_seen = max(timestamp)
      }}, by: {{dt.smartscape.host, source_host}}
    | fieldsAdd
        indicator = "IOC user-agent value in raw log content",
        telemetry_sources = array("raw-log-content")
  ]"""


def build_detector(query: str, actor: str, enabled: bool) -> dict:
    return {
        "schemaId": "builtin:davis.anomaly-detectors",
        "scope": "environment",
        "value": {
            "title": TITLE,
            "description": (
                "Detects high-confidence agentic-framework user-agent IOCs in "
                "standard span/log fields and raw ingested log content."
            ),
            "enabled": enabled,
            "source": "dtctl",
            "analyzer": {
                "name": (
                    "dt.statistics.anomaly_detection."
                    "RecordAnomalyDetectionAnalyzer"
                ),
                "input": [
                    {"key": "query.expression", "value": query},
                    {"key": "alertIdentityFields[0]", "value": "source_host"},
                    {"key": "alertIdentityFields[1]", "value": "indicator"},
                ],
            },
            "eventTemplate": {
                "properties": [
                    {
                        "key": "dt.source_entity",
                        "value": "{dims:dt.smartscape.host}",
                    },
                    {"key": "event.type", "value": "CUSTOM_ALERT"},
                    {
                        "key": "event.name",
                        "value": "Agentic user agent {indicator} on {source_host}",
                    },
                    {
                        "key": "event.description",
                        "value": (
                            "{hits} matches from {first_seen} to {last_seen}. "
                            "Telemetry: {telemetry_sources}."
                        ),
                    },
                    {"key": "dt.alert_group", "value": "agentic-attack"},
                    {"key": "rule_id", "value": "agentic_user_agent_ioc"},
                ]
            },
            # Raw-log fallback scans a five-minute window, so run at the same
            # cadence rather than repeatedly scanning overlapping windows.
            "executionSettings": {"actor": actor, "delay": 300},
        },
    }


def run_dtctl(args: list[str], context: str | None) -> None:
    command = ["dtctl", *args]
    if context:
        command.extend(["--context", context])
    subprocess.run(command, cwd=SCRIPT_DIR, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actor", required=True, help="Service-user UUID")
    parser.add_argument("--context", help="dtctl context")
    parser.add_argument(
        "--indicators",
        type=Path,
        help=(
            "Indicator CSV; defaults to indicators.csv beside this installer "
            "or the repository iocs/indicators.csv"
        ),
    )
    parser.add_argument(
        "--include-medium",
        action="store_true",
        help="Include medium-confidence indicators; increases false positives",
    )
    parser.add_argument(
        "--enabled",
        action="store_true",
        help="Create the detector enabled; disabled is the safe default",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Create the detector after validation; default is dry-run only",
    )
    parser.add_argument(
        "--print-query",
        action="store_true",
        help="Print generated DQL and exit",
    )
    options = parser.parse_args()

    indicator_path = options.indicators
    if indicator_path is None:
        indicator_path = (
            PACK_INDICATORS
            if PACK_INDICATORS.exists()
            else REPOSITORY_INDICATORS
        )
    if not indicator_path.exists():
        parser.error(f"indicator CSV not found: {indicator_path}")

    indicators = read_indicators(options.include_medium, indicator_path)
    query = build_query(indicators)
    if options.print_query:
        print(query)
        return

    detector = build_detector(query, options.actor, options.enabled)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", encoding="utf-8"
    ) as manifest:
        json.dump(detector, manifest, ensure_ascii=False, indent=2)
        manifest.flush()
        run_dtctl(
            ["verify", "query", query, "--fail-on-warn", "--plain"],
            options.context,
        )
        create = [
            "create",
            "anomaly-detector",
            "-f",
            manifest.name,
            "--plain",
        ]
        if not options.apply:
            create.append("--dry-run")
        run_dtctl(create, options.context)

    mode = "created" if options.apply else "validated (dry run)"
    print(f"{TITLE}: {mode} with {len(indicators)} indicators")


if __name__ == "__main__":
    main()
