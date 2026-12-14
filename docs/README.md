---
id: docs-index
title: Prowler Documentation Index
summary: Routing table and frontmatter conventions for token-efficient agentic navigation of prowler specs.
when_to_read: Always read first when starting a new task to select only the relevant spec docs.
depends_on: []
status: active
---

# Prowler Docs Index

Read **only** the docs matching your current task. Every doc carries YAML frontmatter (`id`, `title`, `summary`, `when_to_read`, `depends_on`, `status`) so agents can route without loading the full folder.

## Routing Table

| Doc | ID | Load When | Depends On |
| :--- | :--- | :--- | :--- |
| [architecture.md](architecture.md) | `architecture` | Creating crates, adding dependencies, checking workspace boundaries or `musl` constraints | — |
| [schema.md](schema.md) | `schema` | Defining or modifying `DiagnosticReport`, `ProbeResult`, timings, or JSON output | `architecture` |
| [probes.md](probes.md) | `probes` | Implementing DNS, TCP/UDP(QUIC), TLS/X.509, HTTP/1.1–2–3, or Traceroute probes | `architecture`, `schema` |
| [cli-and-config.md](cli-and-config.md) | `cli-and-config` | Implementing CLI flags, `prowler.toml`, assertion engine, or exit codes | `schema`, `probes` |
| [tui-spec.md](tui-spec.md) | `tui-spec` | Building or modifying the `ratatui` interactive dashboard, widgets, or keybindings | `schema`, `cli-and-config` |
| [testing-and-docker.md](testing-and-docker.md) | `testing-and-docker` | Writing unit/integration tests, ephemeral test servers, `Dockerfile`, or CI checks | `architecture`, `probes` |

## Frontmatter Contract

When adding or updating a doc in `docs/`:
- Keep each doc concise, normative, and free of tutorial prose.
- Maintain valid YAML frontmatter with keys: `id`, `title`, `summary`, `when_to_read`, `depends_on`, `status` (`draft | active | deprecated`).
- Update the Routing Table above whenever a doc is added, renamed, or retired.
