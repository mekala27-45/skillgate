---
name: csv-profiler
description: Use when profiling a CSV or TSV file for column types, missing values, duplicate rows, and summary statistics before analysis.
allowed-tools: [Read, Grep]
---

# CSV profiler

Read the named file. Report row count, column names, inferred types,
missing value counts, duplicate rows, and numeric summaries.
Do not modify the source file. Flag columns that look like identifiers
before any summary leaves the workspace.
