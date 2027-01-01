# Ledger and Lease Design Review Methodology

This document defines a methodology for reviewing the design of a local
coordination ledger used in multi-agent development workflows. The goal of a
design review is to verify that the ledger records durable facts accurately,
refuses unsafe state transitions, and never becomes a fresh source of stale or
misleading authority.

## 1. Core premise: what a coordination ledger is for

A coordination ledger earns its maintenance cost only when it records facts
that the underlying worker harness does not track:

- logical work lines, parent-child slicing, branches, and merge evidence
- worktree-to-line ownership across local and remote hosts
- independent review rounds, attempt numbers, candidate commit SHAs, and
  harvested verdicts
- closure obligations and deferred cleanup items
- crash-recovery intent logs for side effects outside the database

Operational state owned by external systems (active worker dispatches, open
terminals, remote host lifecycle, pending inbox deliveries) belongs in mirror
tables for visibility and post-mortem forensics. Mirror tables must never
masquerade as live ground truth for destructive actions.

Equally important, reviewers must reject false motivations. A database cannot
prevent an operator or automation script from clicking a destructive menu item
in a graphical interface. GUI mis-click prevention requires banning destructive
GUI actions and routing them exclusively through CLI wrappers, not building a
ledger.

## 2. Three blocking anti-patterns to check first

Before inspecting individual columns or helper scripts, check the proposal for
three structural flaws that turn a ledger into a hazard.

1. **Destructive safety gates reading mirror tables.**
   - *Failure mode*: Mirror data lags by at least one poll interval, and much
     longer during host sleep or sync failure. A gate reads "no active worker"
     while a worker is still running and destroys its workspace.
   - *Required design*: Destructive gates query live external state and fail
     closed when the harness or host is unreachable. Treat unverifiable
     liveness as live.

2. **Whole-table overwrite on mirror sync.**
   - *Failure mode*: An empty export, timeout, or parser error wipes the mirror
     table. Downstream gates see zero active work, and forensic rows needed for
     post-mortem analysis disappear.
   - *Required design*: Apply per-source delta upserts behind snapshot sanity
     checks. Mark missing rows `vanished` (or set `gone_at`); never `DELETE`.
     Reject the whole batch on error or failed sanity checks.

3. **Executable SQL predicates stored as mutable table data.**
   - *Failure mode*: Storing raw query text inside database rows detaches audit
     logic from source control, code review, and automated CI tests. Mistakes
     then surface only at runtime in two distinct ways: referencing an unknown
     column or renamed table raises a SQLite execution error during a live
     poll, whereas mistyping a string literal (such as an enum status value) or
     inverting a predicate executes cleanly and returns zero rows, silently
     masking real defects as healthy state.
   - *Required design*: Keep every check implementation in versioned source
     code indexed by a stable identifier, and restrict the `rules` table to
     declarative attributes (enable flag, severity, thresholds, and `check_id`).
     Evaluate all checks over a read-only connection, and require a unit test
     per check that seeds a deliberate defect and verifies detection.

### Snapshot sanity and monotonic barriers

For every mirrored external source, verify three invariants:

1. **Collection integrity and empty-drop guard**: Any transport failure,
   timeout, malformed payload, or non-zero exit status aborts ingestion for
   that source and records `collect_failed` without mutating mirror rows.
   Quarantine an unverified empty batch as `rejected_sanity` rather than
   letting it clear mirrored state. A collector returning zero records is
   admissible only when an affirmative liveness signal (such as an upstream
   health-check acknowledgment) accompanies the payload; enforcing this bar
   when active rows would otherwise be marked `vanished` stops a silently
   degraded exporter that exits zero from wiping the mirror.
2. **Monotonic barrier**: Apply a snapshot only if
   `collected_at > last_applied_collected_at` for that source. This stops a
   delayed run resumed after host sleep from overwriting newer state.
3. **Unknown value preservation**: If an external runtime returns an unmapped
   state string, store `state = 'unknown'`, keep the raw string in a separate
   column, and emit an alert event instead of coercing or crashing.

### Check registry and violation deduplication

Named checks must be verified at startup: if any enabled row in `rules`
references a `check_id` absent from the code registry, fail fast with an error
instead of silently skipping. Execute checks through an isolated read-only
SQLite connection (`file:...?mode=ro` plus `PRAGMA query_only=ON`). Track
active findings in a `violations` table keyed by `(check_id, subject)` with a
partial unique index on open rows so alerts fire only on open/close state
transitions rather than repeating on every poll tick.

## 3. Single-writer claims under coordinator takeover

Many ledger proposals claim "there is only one writer: the coordinator" and
therefore treat concurrency control as trivial. Reviewers must challenge this
claim along two axes:

1. **Coordinator failover (Coordinator A / Coordinator B takeover)**: Whenever
   a standby coordinator can take over after the primary hits a quota wall,
   crashes, or stalls, there are at least two coordinator identities capable of
   mutating the ledger.
2. **Background reconciliation**: An independent reconciler process writes
   mirror tables, harvest transitions, and violations concurrently with
   coordinator commands.

### Why `last-seen` heartbeats cause split-brain

A common design lets Coordinator B take over whenever a text `last-seen`
timestamp in a handoff file is older than a threshold (for example, 45 minutes)
and a quota probe shows the primary's pool is exhausted. That signal is unsafe:

- A quota probe proves the provider pool hit a wall; it does not prove
  Coordinator A's current turn has finished. A long-running tool call already
  in progress can still commit side effects or write dispatches.
- A text line in a handoff file provides no atomic compare-and-swap and no
  fencing against a slow or resumed Coordinator A.

### Role leases and fencing epochs

Replace prose heartbeat lines with a dedicated role-lease table that pairs each
exclusive role (such as `coordinator` or `reconciler`) with an owner identity,
a monotonic fencing epoch, and a bounded lease window. For example:

```sql
CREATE TABLE role_leases (
  role_key         TEXT PRIMARY KEY
                   CHECK (role_key IN ('coordinator', 'reconciler')),
  owner_id         TEXT NOT NULL CHECK (length(owner_id) > 0),
  fencing_epoch    INTEGER NOT NULL CHECK (fencing_epoch >= 1),
  granted_at_utc   TEXT NOT NULL,
  heartbeat_at_utc TEXT NOT NULL,
  lease_until_utc  TEXT NOT NULL,
  transfer_reason  TEXT,
  CHECK (heartbeat_at_utc >= granted_at_utc),
  CHECK (lease_until_utc > heartbeat_at_utc)
) STRICT;
```

Verify four lease rules in the design:

1. **Explicit actor and epoch fencing**: Every mutating coordinator CLI command
   passes both its actor identity and the `fencing_epoch` it holds, and
   verifies both `(owner_id, fencing_epoch)` inside the same `BEGIN IMMEDIATE`
   transaction that performs the write. Checking the owner alone is unsafe
   because an A -> B -> A failover sequence returns ownership to A while
   leaving A's pre-failover commands stale.
2. **Renewal as the heartbeat**: Each coordinator heartbeat turn begins by
   calling `lease renew` with its current `(owner_id, fencing_epoch)`,
   replacing manual edits to a `last-seen` text line.
3. **Transactional takeover**: `lease takeover --as <B> --evidence <reason>`
   succeeds only when `lease_until_utc < now`, atomically transferring
   `owner_id`, incrementing `fencing_epoch`, and recording `transfer_reason`.
   Voluntary transfer uses `lease handover`, which likewise increments
   `fencing_epoch`. When a resumed Coordinator A attempts its next renewal or
   write with its pre-failover epoch, fencing rejects it and forces it into
   read-only mode.
4. **Reconciler lock-free collection**: The reconciler acquires the
   `reconciler` role lease (receiving a fresh `fencing_epoch`), releases all DB
   locks during slow external probes, and re-checks both `owner_id` and
   `fencing_epoch` at the start of its short apply transaction. If the lease
   expired during host sleep and another run took over, the late run records
   `fenced_out` and discards its stale batch.

### Single-owner-per-table discipline

Concurrency between the coordinator and reconciler stays clean when every table
has exactly one logical owner:

- **Ledger tables** (`lines`, `worktrees`, `line_worktrees`, `dispatch_links`,
  `ops`, `closure_steps`, `rules`, `cleanup_pending`): owned by coordinator
  commands. Never place coordinator-owned foreign keys (such as `line_id`) on a
  mirror row where sync upserts could erase them; use a link table.
- **Mirror tables** (`sync_runs`, `hosts`, `dispatches`, `terminals`,
  `inbox_pending`, `host_procs`, `tree_activity`): owned exclusively by the
  reconciler.
- **Shared tables**: `role_leases`, `violations`, and append-only `events`
  (with `AUTOINCREMENT` integer primary keys, never timestamp primary keys, and
  triggers blocking `UPDATE` and `DELETE`). Every state mutation must append an
  event in the same transaction.

## 4. Decoupling reconciliation from model-quota budgets

A frequent architectural mistake is hanging ledger reconciliation on the
coordinator's periodic LLM heartbeat loop.

### Deterministic OS-scheduled probes vs. LLM-loop fires

If each reconciliation tick runs inside an LLM scheduled turn:

- Every poll burns model tokens, encouraging long intervals that leave mirrors
  stale.
- When the coordinator hits a quota wall, reconciliation stops completely -
  creating total blindness at the exact moment failover and monitoring matter
  most.
- Overlapping LLM turns and scheduled fires produce bursty double-writes.

The correct split separates **observation** from **judgment**:

- **Reconciler** (zero model quota): Deterministic CLI script invoked by an OS
  scheduler (Task Scheduler, systemd timer, launchd, cron) with overlap
  suppression and a hard runtime cap. Writes mirror tables, verdict harvesting,
  violations, and generated handoff files.
- **Coordinator heartbeat** (budgeted): Periodic LLM turn or interactive
  session. Calls `status`, interprets alerts, and issues bounded ledger or
  action commands.
- **Pre-dispatch quota probe** (on-demand): Live probe executed inside the
  dispatch action gate. Writes an audit snapshot to `pools`; never polled
  blindly by the reconciler.

Verify SQLite operational hygiene for this split:

- Set `PRAGMA journal_mode=WAL` once at database creation so readers (status
  queries, handoff rendering, human inspection) do not block writers.
- Route all writes through a single Python/CLI entrypoint whose shared
  `connect()` sets per-connection PRAGMAs: `foreign_keys=ON`,
  `busy_timeout=5000`, and `synchronous=FULL`. Raw SQLite CLI access is
  restricted to read-only inspection.
- Verify the database file resides on a local filesystem excluded from cloud
  sync folders (sync clients moving `-wal`/`-shm` files corrupt SQLite).
- Check `meta.schema_version` at startup and refuse to run on mismatch rather
  than silently auto-migrating. Schedule daily `VACUUM INTO` backups.

## 5. Intent logs, coupled action wrappers, and generated handoffs

Two human/LLM realities must be engineered around rather than wished away:

1. **External half-transactions**: SQLite WAL recovers interrupted database
   transactions automatically, but it cannot recover an external side effect
   that succeeded just before a process crash or context compaction. Use an
   `ops` intent log: commit `state='intent'` before the external action, execute
   the action, then commit `done` or `failed`. On startup, reconcile aged
   `intent` rows against live external truth. Never auto-retry destructive
   operations.
2. **Skipped out-of-band recording**: Relying on an agent to call a separate
   bookkeeping command before or after launching work breaks down as soon as
   context compaction, retries, or operator shortcuts drop the extra step. Make
   ledger updates an unavoidable part of the execution path: expose a single
   dispatch entrypoint that mints the attempt nonce, logs the intent, persists
   the assignment, and starts the worker in one flow. Backstop this entrypoint
   with periodic process-table audits that alert on any live worker lacking a
   corresponding ledger nonce.

### Reviewing generated handoff documents

If the ledger generates a human-readable handoff document, verify five
prerequisites before cutting over from hand-edited status files:

1. **Evict normative rules**: Move any operational rules out of the handoff
   document into versioned documentation so regeneration never erases policy.
2. **Migrate external monitors**: Any standby coordinator or watchdog that
   previously scraped the handoff file must switch to `lease status --json`.
3. **Keep editorial notes in a separate file**: Machine-generated status views
   and free-form engineering commentary have incompatible lifecycles and should
   not share a file. Maintain open design decisions, rationale, and operator
   notes in a dedicated human-maintained document referenced from the generated
   report, rather than carving editable marker regions into generated output
   and splicing them back with pattern matching.
4. **Deterministic rendering with a freshness header**: Keep all timestamps in
   a single top header alongside per-source freshness ages and host-suspension
   warnings. The body must sort deterministically so unchanged state produces
   byte-identical files. Track `(template_sha, body_sha256)` to distinguish
   template changes from state drift.
5. **Atomic write and manual-edit protection**: Write to a temp file and rename
   atomically. Before overwriting, compare the on-disk hash with the last
   rendered hash; if someone edited the file manually, archive a timestamped
   copy and emit an alert rather than silently discarding their edits.

## 6. Machine-enforceable disciplines vs. prose-only rules

During design review, audit the team's operational rules and classify every
item into one of four enforcement tiers. Rules that depend on reading terminal
visuals or applying human judgment should stay prose-only rather than becoming
hollow database rows.

- **`schema`** (SQLite `CHECK`, `UNIQUE`, partial indexes, triggers; rejects
  bad writes immediately): Parallel review caps; single live attempt per round;
  ordered closure checklists (archive before worktree removal; all steps seeded
  and finished before closing a line); mandatory override `op_id` for
  non-default review agents; state-dependent column invariants (`cooling`
  requires `cooling_until`, `merged` requires `merged_sha`).
- **`action_gate`** (live, fail-closed checks inside CLI wrappers before side
  effects): Worktree removal liveness gate; pre-dispatch quota and host-cooling
  gates; inbox manifest completeness checks; foreground-process verification
  before sending terminal commands.
- **`reconcile_check`** (read-only SQL checks run by the OS-scheduled
  reconciler, feeding `violations`): Unacknowledged inbox messages past age
  threshold; orphaned remote processes with unregistered nonces; review
  processes running outside their dedicated worktree; local workspace
  disk-activity stalls; overdue reviews; stale sources; expired coordinator
  leases; missed post-wall retries; blind verdicts lacking evidence artifacts.
- **`prose_only`** (versioned documentation indexed by stable permanent rule
  IDs): Terminal TUI rendering diagnostics; specification writing craft;
  context-window rotation judgment; escalation ladders requiring human
  discretion.

### Prefer observable outcomes over unobservable registrations

When reviewing a proposed table, ask whether the recorded state can be verified
from outside the process that wrote it. For example, tracking a coordinator's
background wait handles in a `waits` table adds little value because an
external reconciler cannot verify whether a dead LLM turn is still listening.
Checking the observable outcome - an unacknowledged completion message sitting
in the inbox past a time threshold - is simpler, cheaper, and impossible to
spoof.

## 7. Phased migration and objective abandonment criteria

A complete design review concludes with a safe rollout sequence and explicit
exit criteria:

1. **P0 (immediate, ledger-independent)**: Ship the fail-closed destructive
   wrappers (such as live-checked worktree removal) and ban destructive GUI
   actions immediately. Do not wait for the database to be ready.
2. **P1 (shadow run)**: Run the OS-scheduled reconciler and render to a
   separate shadow handoff file across multiple cycles, including at least one
   host suspend/resume and one coordinator takeover drill, until semantic diffs
   disappear and `sync_runs` shows no unexplained failures.
3. **P2 (atomic cutover)**: Switch the generated handoff to the canonical path
   and delete legacy regex-patching editors in the same commit.
4. **P3 (observation window with abandonment criteria)**: Commit to retiring
   the ledger and reverting to CLI wrappers plus hand-edited notes if any
   pre-agreed failure bar triggers - such as an erroneous action caused by stale
   ledger data, repeated multi-hour silent sync failures, frequent manual
   overrides of generated handoffs, or maintenance effort exceeding recovery
   time saved.
