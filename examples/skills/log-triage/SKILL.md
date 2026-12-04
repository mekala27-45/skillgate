---
name: log-triage
description: Use when triaging application log files for error clusters, stack traces, failure rates, and the first occurrence of an incident.
allowed-tools: [Read, Grep]
---

# Log triage

Read the named log file. Cluster repeated errors by message shape.
Report counts, first and last timestamps, and one sample stack trace
per cluster. Redact tokens and personal data from every sample.
