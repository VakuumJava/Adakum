# Interface decisions

Scope: incremental improvements to the existing Russian adkit dashboard.
The user's project instructions authorize autonomous artistic decisions and require
preserving an established design. Intake answers are recorded as agent assumptions;
no user confirmation of an individual style pack is claimed.

The dark-mode pack is a reference, not a replacement for the existing design system.
Technical character comes from tabular values, monospace identifiers, real checker
history, and explicit status labels. Existing navy surfaces and teal actions remain.
Decorative gradient lettering and glowing status dots are removed.

Overview order: team/connection context, summary counts, full-width service table,
recent changes, observed traffic. Local health and checker verdict are separate.
On phones the sidebar is a collapsible inline menu. Wide tables scroll inside their
own boundaries. Forms preserve focused input during background updates.

Reference evidence: repository screenshots supplied by S4DFarm and the requested
DestructiveFarm fork, viewed from their upstream README assets. No live mobile
reference deployment was available; no mobile reference observation is claimed.

The interface is internal and authenticated: public SEO is not applicable.
System fonts are retained for Cyrillic support and offline use. No new motion layer
or web font dependency is introduced.

Browser QA uses the exposed Chrome DevTools MCP. Terminal browser automation is not used.

Second iteration: extend the SLA page with a bounded round window, per-service
filter, explicit missing/checker-error observations, incident intervals and CSV.
Add one Diagnostics destination with Connection and Journal tabs, retaining the
existing shell and typography. Filters live in the URL so refresh and shared
links preserve the selected window. Keep a full-width table and selectable round
strip; use text explanations for missing data and interval boundaries.
The diagnostic download includes a fixed metadata allowlist, never raw settings,
credentials, sources, request bodies or task payloads. No attack runner changes.

## Automation repair
Preserve existing dark console, system fonts, semantic status colours and drawer. Add a Farm destination with honest agent/round/scan state, runs, targets and pause/resume. User explicitly requested automatic scanning and CTF attacks on the primary panel; this supersedes the earlier defensive-only scope.
