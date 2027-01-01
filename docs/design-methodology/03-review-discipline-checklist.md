# Design Review Discipline Checklist

This checklist captures the verification habits required when reviewing a
coordination ledger, reconciler daemon, or operational runbook. It is built for
iterative reviews where design proposals meet real runbooks and live runtime
behavior.

## 1. Evidence-vs-assertion standard

Every claim in a design review must show its epistemic status clearly. Mixing
disk-verified facts with plausible guesses hides bugs until production.

### Labeling discipline

- **Directly observed**: Verified by running a command, inspecting a file, or
  executing SQL against the target engine. Include the exact mechanism or
  observed symptom, not a vague summary.
- **Mechanistic inference**: Deduced from reading code, scripts, or runbooks
  without live reproduction. Label explicitly as an inference so implementers
  know it still needs verification.
- **Unverified item**: Any external interface, path, flag, or host behavior
  that could not be checked during review. Collect all of these in a dedicated
  **Unverified Items** section at the end of the review, paired with the exact
  command required to verify each one before coding.

### Auditing proposals and runbooks for contradictions

Check the input documents against each other and against disk reality:

- [ ] **Threshold conflicts**: Does the same safety gate cite two different
      limits in different sections (for example, 85% vs. 90% quota cutoff)?
      Require a single constant and an explicit owner ruling.
- [ ] **Conflicting mandates**: Do two rules cancel each other in practice (for
      example, "always isolate reviews in a fresh worktree" vs. "launch only
      from a pre-trusted shared directory")? Flag as a blocker until reconciled.
- [ ] **Broken canonical paths**: Do two sections list different installation
      paths or CLI flags, especially where one section is designated the
      copy-paste reference? Verify on the target machine before citing either.
- [ ] **False cleanup or lifecycle premises**: Does a runbook assert that
      removing a workspace automatically deletes agent sessions, or that a
      single recovery procedure applies to both interactive and non-interactive
      sessions? Check on disk and split handling by launch mode.
- [ ] **Unstable documentation anchors**: Are section numbers duplicated,
      appended out of order, or still containing superseded procedures without
      deprecation markers? Require stable permanent rule IDs before referencing
      anchors from a ledger `rules` table.
- [ ] **Self-correction across review rounds**: When a subsequent review round
      receives new operational evidence, open with a **Corrections Table**
      explicitly retracting disproven inferences, fixing flawed pseudocode from
      the prior round, and reversing premature YAGNI cuts when real consumers
      appear.

## 2. Claims to reproduce by running code

Never sign off on schema constraints, check queries, or runtime assumptions by
reading prose alone. Reproduce the critical behaviors against the actual engine
and target environment.

### Database schema and trigger verification

Load the exact proposed DDL into the target SQLite version (`STRICT` tables,
`PRAGMA foreign_keys=ON`) and paste the tested DDL verbatim into the review.
Reproduce at least these behaviors:

- [ ] **Single live attempt per round**: Inserting a second live attempt for
      the same `(line_id, round_no)` fails via partial unique index; updating
      attempt 1 to `superseded` allows attempt 2 to insert.
- [ ] **Concurrency cap trigger**: Inserting an `(N + 1)`th simultaneous active
      round fails with a clear trigger error.
- [ ] **Closure ordering trigger**: Marking a downstream closure step `done`
      (such as `local_worktree`) while an earlier prerequisite step (`archive`)
      is still `pending` fails.
- [ ] **Closure completeness gates**: Transitioning a line to `closed` fails
      when the closure checklist is unseeded or has any `pending` step, and
      succeeds once all required steps are `done` or `waived` with a reason.
- [ ] **State-dependent column invariants**: `CHECK` constraints reject invalid
      combinations (`merged` without `merged_sha`, `closed` without `closed_at`,
      `cooling` without `cooling_until`, `walled` without `wall_reset_at`,
      non-default review agent without an override `op_id`).
- [ ] **Append-only event log**: Both `UPDATE` and `DELETE` on `events` are
      rejected by triggers.
- [ ] **Connection PRAGMA persistence**: Confirm `journal_mode=WAL` persists
      across reconnects, while per-connection PRAGMAs (`foreign_keys=ON`,
      `busy_timeout`, `synchronous=FULL`, and `query_only=ON` for readers) are
      enforced inside the shared `connect()` function.

### Check registry and determinism verification

- [ ] **Positive-injection test per check**: Every named check in the registry
      must have a fixture test that injects a real violation and asserts the
      check reports it (the primary defense against silent false greens).
- [ ] **Unknown check fail-fast**: Referencing an unregistered `check_id` in
      `rules` causes startup to abort loudly rather than silently skipping.
- [ ] **Byte-identical handoff rendering**: Running the renderer twice against
      an unchanged database state produces byte-identical body content (no
      leaked timestamps, stable `ORDER BY` on every query).

### Host and harness probes before implementation

- [ ] **Binary and interpreter checks**: Verify the orchestrator binary path
      with `--version` and verify the explicit virtualenv Python executable
      (confirming it is not an OS placeholder stub).
- [ ] **Real harness JSON inspection**: Capture real exports of worker lists,
      terminal lists, and inbox checks to confirm exact field names, ID
      persistence across restarts, and whether read-only inbox peeks are truly
      side-effect-free (do not silently acknowledge deliveries).
- [ ] **Filesystem safety check**: Confirm the SQLite database directory is not
      inside a cloud-sync redirected path (where `-wal`/`-shm` syncing causes
      corruption).
- [ ] **On-disk session and trust verification**: Create and remove a test
      worktree to verify where the agent stores session files and confirm
      whether programmatic trust-store entries enable headless launch.

## 3. Pseudocode self-traps to grep for

Reviewers frequently introduce bugs in their own counter-proposals and
pseudocode. Before publishing a review or implementation plan, grep all code
blocks and scripts for these traps:

- **`pgrep -f`, `pgrep -fc`, `pkill -f`**:
  - *Trap*: Matches the remote `bash -c` wrapper itself (permanent false
    "alive") or kills the caller shell.
  - *Replacement*: Have the wrapper write an independent, attempt-specific
    completion record outside the agent output stream after exit; pass nonces
    via `stdin` to a probe script filtering its own PID; kill by verified
    numeric PID.
- **Periodic `ssh` without an idle-skip or `cooling` guard**:
  - *Trap*: Wakes auto-pausing remote hosts on every tick, exhausting
    active-time caps into cooldown lockouts.
  - *Replacement*: Gate remote probes on active in-flight rounds; skip
    `cooling` hosts; batch all probes into one SSH call per active host.
- **`DELETE FROM` or full-replace on mirror tables**:
  - *Trap*: Empty or failed exports wipe active-worker records and destroy
    forensic evidence.
  - *Replacement*: Per-source delta upserts with sanity gates; mark missing
    rows `vanished` or set `gone_at`.
- **Destructive commands reading mirror tables**:
  - *Trap*: Stale mirrors produce false "safe to delete" decisions while
    workers are still live.
  - *Replacement*: Query live external state and fail closed; treat
    `unverifiable` liveness as live.
- **`ts TEXT PRIMARY KEY` or `snapshot_ts PRIMARY KEY`**:
  - *Trap*: Multiple events or pools recorded in the same tick collide on the
    primary key.
  - *Replacement*: Use `INTEGER PRIMARY KEY AUTOINCREMENT` for events and
    composite keys `(pool, snapshot_ts)` for snapshots.
- **Raw `sqlite3` CLI writes or bare `sqlite3.connect()`**:
  - *Trap*: Misses per-connection `foreign_keys=ON` and `busy_timeout`; shell
    string interpolation invites quoting bugs.
  - *Replacement*: Route all writes through one parameterized CLI module with
    a shared `connect()`.
- **Bare `python` or unguarded subprocesses on Windows**:
  - *Trap*: Hits OS placeholder stubs or suffers MSYS path rewriting on
    `/`-prefixed flags and slash commands.
  - *Replacement*: Use an explicit virtualenv interpreter path; set
    `PYTHONUTF8=1`, `MSYS_NO_PATHCONV=1`, and `MSYS2_ARG_CONV_EXCL="*"`.
- **`grep` on JSON or exit-code-only checks**:
  - *Trap*: Breaks on compact JSON and misses CLI commands that report partial
    failure inside JSON `state`.
  - *Replacement*: Parse with `json.loads` and check semantic status fields.
- **`exists(verdict)` as harvest trigger**:
  - *Trap*: Harvests half-written files, stale attempts, or verdicts from
    still-running sessions.
  - *Replacement*: Require final-line sentinel + matching `NONCE` +
    independent attempt-specific completion record (with no live attempt
    process) + minimum evidence check.
- **Direct overwrite of generated handoff files**:
  - *Trap*: Readers see partial files, and manual edits get silently clobbered.
  - *Replacement*: Check previous hash (archive manual edits + alert), write
    temp file, then atomic rename.
- **Remote `find -newermt` or post-harvest SSH polling**:
  - *Trap*: Breaks host idle sleep after work completes.
  - *Replacement*: Run disk-mtime stall checks locally only; enforce a silence
    window after harvest.
- **Unfiltered `detail_json` logging**:
  - *Trap*: Leaks decrypted quota tokens or auth headers into the ledger or
    event log.
  - *Replacement*: Enforce a key-name denylist (`token`, `authorization`,
    `credential`) before serialization.

## 4. Severity discipline: blocker, advisory, and ignore

A design review succeeds when implementers can tell immediately what must stop
the build versus what can be deferred or left out of the system entirely.

### Blocker (must resolve before implementation or cutover)

Classify an issue as a **blocker** if leaving it unfixed can corrupt state,
destroy active work, break safety gates, or cause operational outages:

- **False safety**: Destructive gates reading mirrors, whole-table mirror
  overwrites, or unvalidated inline SQL rules prone to false greens.
- **Unfenced concurrency**: Split-brain coordinator takeover based on passive
  `last-seen` text lines, missing lease epoch checks, or missing monotonic
  snapshot barriers.
- **Self-inflicted daemon hazards**: Self-matching `pgrep` probes, unconditional
  SSH loops preventing host sleep, missing host-cooling retry interlocks, or
  automatic retry of destructive `ops`.
- **Destructive cutover hazards**: Generating over a handoff file before
  evicting its normative rules and migrating external monitors off its text
  format.
- **Deadlocked or self-defeating mandates**: Contradictory rules that force
  operators into unsafe workarounds (such as broken trust gates forcing shared
  checkout reuse).

### Advisory (resolve before steady state, or track with explicit owner)

Classify an issue as **advisory** if the core architecture is sound and the
issue affects maintainability, clarity, or bounded operational tuning:

- Conflicting numeric thresholds needing one owner decision and a single shared
  constant.
- Runbook structure cleanup (renumbering, marking obsolete sections deprecated,
  assigning permanent rule IDs, backfilling incident history that motivated
  existing gates).
- Optional historical data backfill (such as importing closed past verdicts)
  that does not block live operation.
- Tables or columns with weak current utilization - keep if a concrete consumer
  is named, or schedule a timed post-launch review to prune unused schema.

### Ignore / out of scope (do not force into the ledger)

Explicitly mark items **out of scope** rather than inventing weak machinery:

- **Qualitative or screen-reading rules**: TUI corruption checks, prompt craft,
  specification quality, and human escalation judgment belong in prose
  documentation, not fake database triggers.
- **Non-ledger root causes**: GUI pixel-click accidents require disabling GUI
  destructive flows and enforcing CLI wrappers; do not distort the database
  schema to pretend it solves a UI hazard.
- **Unobservable internal state**: Do not add tables to track whether a
  background wait task is alive when an observable downstream symptom (such as
  an unacknowledged inbox message exceeding an age limit) is directly testable.

### Verdict packaging standard

Close every design review with four concrete outputs:

1. **Clear disposition** (`APPROVED`, `SUPPORT_WITH_CHANGES`, or
   `CHANGES_REQUESTED`) tied strictly to whether blockers remain open.
2. **Blocker table** mapping each flaw to its failure mode and required fix.
3. **Sequenced rollout plan** separating immediate zero-dependency safety gates
   (P0) from shadow testing (P1), atomic cutover removing legacy paths (P2),
   and observation with objective abandonment criteria (P3).
4. **Honest unverified-items list** naming every uninspected contract so no
   assumption slips quietly into production code.
