---
name: a-extract
description: Use when extracting a raw table from a named source file for later summary work in a pack.
allowed-tools: [Read]
provides: [input:raw-table, tool:table-reader]
requires-inputs: [source-file]
---

# Extract

Read the named source file and produce the raw table for the next skill.
