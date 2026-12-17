---
name: b-summarize
description: Use when summarizing a raw table into a short summary for review by a person on the team.
allowed-tools: [Read]
provides: [input:summary]
requires-inputs: [raw-table]
requires-tools: [table-reader]
requires-permissions: [read]
---

# Summarize

Summarize the raw table. Keep every number traceable to a source row.
