# Design System — TUM-OpenSIEM Operations Console

<!-- impeccable:design-schema 1 -->

## Visual World

**Metropolitan Dispatch Slate** (`operate` mode, `seed:e54be16c98af6687`). A warm anodized basalt/slate operations environment designed for multi-hour SOC analyst shifts, legal compliance auditing, and DevOps deployment tasks—refusing cold GitHub-dark defaults, floating 4-card icon templates, decorative status dots, eyebrows, and modal clutter.

## Color Tokens (`Tum.Siem.Web/src/index.css`)

| Role | Token | Value | Usage |
| :--- | :--- | :--- | :--- |
| Ground | `--bg-ground` | `#141619` | Primary workspace canvas |
| Rail | `--bg-rail` | `#191c21` | Left navigation rail, top bar, table headers, modal headers |
| Surface | `--bg-surface` | `#1d2127` | Primary dispatch surfaces, calibration strips, forms |
| Elevated | `--bg-elevated` | `#252a32` | Active nav row, hover row, secondary button fill |
| Well | `--bg-well` | `#101215` | Recessed inputs, inline forensic drawers, code/log wells |
| Border Hairline | `--border-hairline` | `#2b3038` | 1px structural rules and table dividers |
| Border Strong | `--border-strong` | `#3b424d` | Interactive inputs, popover frames, modals |
| Ink Primary | `--ink-primary` | `#edeae2` | Warm bone primary copy and tabular figures |
| Ink Secondary | `--ink-secondary` | `#a1a8b3` | Supporting labels, descriptions, inactive nav items |
| Ink Muted | `--ink-muted` | `#767e8b` | Column headers, timestamps, metadata keys |
| Dispatch Accent | `--accent-dispatch` | `#d99b26` | Primary actions, active selection icons, focus rings, nominal chart stroke |
| Dispatch Ink | `--accent-dispatch-ink` | `#141619` | High-contrast ink on `--accent-dispatch` buttons |
| Critical | `--state-critical` | `#e05246` | Critical threats, auth/polling failures, destructive actions |
| Warning | `--state-warning` | `#d99b26` | Degraded/unsynced status, elevated risk, reference tags |
| Verified | `--state-verified` | `#3ea87a` | Verified WORM chain custody, active PDPA masking |
| Info | `--state-info` | `#5b9bd5` | Category labels, non-critical informational stamps |

## Typography

- **UI & Bilingual Sans:** `IBM Plex Sans Thai`, system sans fallback (`--font-sans`). Used for all headings, navigation, labels, Thai/English copy, and buttons.
- **Tabular Data & Code:** `JetBrains Mono` (`--font-mono`, `.font-tabular` with `font-variant-numeric: tabular-nums`). Reserved strictly for timestamps, EPS/risk numerals, IP addresses, SHA-256 hashes, SQL queries, and YAML rules—never decorative uppercase headings.

## Structural & Component Rules

1. **Continuous Calibration Strips over Floating Cards:** KPI rows use a single hairline-divided container (`dispatch-surface` + `divide-x`), never 4 floating icon-top-right cards.
2. **Inline Inspection First:** Event feeds (`LiveAttackFeed`, `LogExplorerView`) expand forensic payloads and SHA-256 hashes inline inside table rows rather than forcing modal jumps.
3. **Calm Top Bar:** Secondary workflows (`Export Audit`, the guided tour; plus `Attack Simulator`, `Datasets` and `Cyber Range` only on demo/test nodes with `Siem:EnableDemoTools`) live inside the `Operations` menu rather than crowding the `56px` header.
4. **Stamped States (`.stamp`):** Operational states (`VERIFIED`, `CRITICAL`, `DEGRADED`, `UNAVAILABLE`, `OFFLINE`) use crisp 2px-radius bordered monospace stamps instead of decorative pulsing dots.
5. **No Nested Cards or Accent Bars on Rounded Boxes:** Elevation is declared once via `1px` borders; `border-radius` stays sharp (`2px`–`3px`); `:focus-visible` uses `2px solid var(--accent-dispatch)`.
