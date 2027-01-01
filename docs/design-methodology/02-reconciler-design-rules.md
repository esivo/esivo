# Reconciler Design Rules

This document distills operational design rules for a deterministic
reconciliation daemon in a multi-agent coordination system. Each rule addresses
a concrete failure mode observed when monitoring local workspaces, remote
review hosts, and failover coordinators.

## 1. Execution structure and platform hygiene

A reconciler runs on an OS scheduler (Task Scheduler, systemd timer, launchd,
or cron) with zero LLM calls, overlap suppression (`MultipleInstances=IgnoreNew`
or equivalent), and a hard runtime cap shorter than its polling interval.

Structure every run into four distinct phases:

1. **Lease and intent recovery**: Verify `meta.schema_version` and check
   registry coverage, acquire the `reconciler` role lease with
   `BEGIN IMMEDIATE` (recording the run's `owner_id` and `fencing_epoch`), and
   reconcile aged `ops` rows stuck in `intent` against live external state
   (never auto-retrying destructive operations).
2. **Lock-free collection**: Collect external snapshots while holding **no
   database locks**, enforcing a per-source hard timeout so a stalled host or
   CLI call cannot wedge the run.
3. **Fenced atomic apply**: Open one short `BEGIN IMMEDIATE` transaction,
   re-verify that the `reconciler` role lease still matches both the current
   `run_id` (`owner_id`) and its acquired `fencing_epoch` (aborting as
   `fenced_out` if either changed), apply each source that passed completeness,
   monotonic-timestamp, and sanity checks, and record every source outcome in
   `sync_runs`.
4. **Checks, render, backup**: Execute registered checks over a dedicated
   read-only SQLite connection (`mode=ro`, `PRAGMA query_only=ON`), write any
   generated handoff atomically via temp-file rename, and run daily
   `VACUUM INTO` backups.

### Subprocess and environment safeguards

- **Explicit interpreter paths**: Invoke the reconciler with the full path to
  its dedicated virtual environment interpreter rather than bare `python`
  (some operating systems ship placeholder `python` stubs that exit silently).
- **UTF-8 and path-translation guards**: Force UTF-8 output (`PYTHONUTF8=1`)
  and disable POSIX argument rewriting (`MSYS_NO_PATHCONV=1`,
  `MSYS2_ARG_CONV_EXCL="*"`) on every subprocess call. Without this guard,
  shells on Windows rewrite slash-prefixed arguments - including remote Linux
  paths and interactive slash commands such as `/exit` - into local filesystem
  paths.
- **Structured parsing and secret redaction**: Parse CLI JSON outputs with a
  real JSON parser rather than line-oriented `grep`, trust semantic status
  fields inside the JSON payload when exit codes are coarse, and filter
  sensitive keys (`token`, `authorization`, `credential`) before serializing
  `detail_json` into events or alerts.

## 2. Liveness probing that cannot match its own command line

### Failure mode

A common pattern for checking whether a remote agent process is still running
is:

```sh
ssh remote-host "pgrep -f <nonce>"
```

This pattern fails permanently. The remote shell (`bash -c "pgrep -f <nonce>"`)
contains `<nonce>` in its own command line, so `pgrep -f` matches the shell
executing the probe and reports the agent as alive forever. Harvest gates that
wait for process exit deadlock indefinitely. The sister trap, `pkill -f`, can
terminate the wrapper or management shell itself.

### Rules

1. **Record completion outside the agent's output stream**: Never append an
   `RC=` line to the agent's stdout/stderr log and treat it as proof of exit.
   Because the agent's own output (or a tool it invokes) writes directly to
   that log while the process is still alive, a printed `RC=0` line produces a
   premature false-exit signal. Instead, launch non-interactive CLI review
   agents through a single standardized wrapper that directs agent output to an
   attempt-specific log and, only after the agent exits, atomically writes an
   independent, attempt-specific completion record in a wrapper-controlled
   state directory outside the agent's output stream:

   ```sh
   cd <dedicated-worktree> || exit 1
   rc=0
   <cli-agent> <non-interactive-flags> "$(cat <inbox>/prompt.txt)" \
     >"<outbox>/run.<nonce>.log" 2>&1 || rc=$?
   tmp="<wrapper-state>/exit.<nonce>.json.tmp"
   printf '{"nonce":"%s","exit_code":%d,"finished_at":"%s"}\n' \
     "<nonce>" "$rc" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$tmp"
   mv -f "$tmp" "<wrapper-state>/exit.<nonce>.json"
   ```

   Because `<wrapper-state>/exit.<nonce>.json` is keyed by the attempt nonce,
   lives outside the agent's output stream, and is published via atomic rename
   only after process termination, agent output cannot forge completion and
   prior attempts cannot collide with it.
2. **Keep search targets off the remote shell command line**: Deploy a small
   read-only probe script to the remote host and pass its request payload
   (active attempt nonces, paths, and any harvested verdict paths to re-hash)
   over `stdin` as JSON. Inside the script, inspect `ps -eo pid,lstart,args`
   with fixed-string matching and explicitly exclude the probe script's own
   PID. For ad-hoc command-line checks where a script is unavailable, use the
   bracketed pattern trick (`grep -E '[n]once'`) so the pattern text does not
   match itself literally.
3. **Terminate by verified PID, never by broad pattern**: When cleaning up a
   prior attempt or orphan process, collect the exact PID (and start time) from
   `ps`, verify it is not the current shell, send the kill signal to the
   numeric PID, and confirm the PID is gone before proceeding.
4. **Never equate a terminal handle with process identity**: Terminal names and
   multiplexer handles are recycled across restarts and suspends. Key terminal
   mirrors by `(environment, runtime_id, handle)` and use them for diagnostics
   only. Before sending any command to an existing terminal, verify its current
   foreground process; otherwise a surviving interactive session that missed an
   exit command will swallow the next launch command as a user prompt.

## 3. Batched remote probes that let sleeping hosts sleep

### Failure mode

Many remote execution hosts auto-pause after an idle window (for example, 30
minutes) and enforce a cumulative active-time cap followed by a mandatory
cooldown lockout. If a reconciler opens an SSH connection on every 10- or
30-minute tick to scan for verdicts or orphan processes, SSH traffic wakes the
host continuously, prevents idle sleep, burns through the active window, and
triggers avoidable cooldown outages.

### Rules

1. **Gate remote collection on active workload**: Run remote probe sources only
   when the ledger has at least one in-flight round (`dispatched`, `running`,
   or `landed`) on that host. When no remote work is active, skip SSH entirely
   and record `outcome = 'skipped_idle'` in `sync_runs` so staleness alerts do
   not confuse intentional silence with broken collection.
2. **Model `paused` and `cooling` host states explicitly**: Query host status
   via the host control API rather than inferring state from SSH timeouts.
   - `paused`: host is idle-suspended; SSH would wake it. Skip unless work is
     genuinely in flight.
   - `cooling`: host is in mandatory cooldown until `cooling_until` (parsed
     from control API or SSH error signature). Do not connect and do not
     dispatch retries to that host until `cooling_until` passes.
   Because host suspend freezes processes in memory and resumes them upon
   wakeup, a paused or cooling host is never grounds to mark an in-flight round
   as `lost`. Suppress per-row staleness alerts for suspended hosts in favor of
   a single host-level status line.
3. **One batched SSH call per active host**: When a host has active rounds,
   open one SSH connection running the pre-staged read-only probe script (with
   one retry on transient connection drop during wakeup). Pass a JSON request
   on `stdin` containing both `active_attempts` (active nonces and their
   verdict, completion-record, log, and evidence paths) and
   `harvested_verdicts` (paths of previously harvested verdicts on that host to
   re-hash opportunistically). Return a single JSON document covering:
   - for each active attempt: verdict file tail line, SHA-256 hash, and mtime;
     independent completion record (`exit.<nonce>.json`) presence and parsed
     fields; attempt log tail lines (for quota-wall banners) and byte count;
     evidence directory file count; matching process PID, start time, and
     `/proc/<pid>/cwd`
   - for each requested harvested verdict path: current SHA-256 hash and mtime
     for opportunistic tamper verification
   - full agent process list for orphan and lingering-session detection
4. **Keep disk-activity scans local**: Detecting stalled workers by filesystem
   modification time (`find -newermt`, excluding `.git` and virtual
   environments) is far more reliable than trusting terminal spinners, but run
   these scans strictly on local worktrees, never over SSH against remote hosts
   that should stay asleep.

## 4. Progressive verdicts, harvest gates, and silence windows

### Failure mode

Review agents write verdict files across multiple tool calls; a verdict file
can exist and contain text minutes before the review finishes. Worse, a frozen
attempt resumed after host suspend can overwrite the verdict file with an
earlier attempt's conclusion, or an interactive launch can write a verdict and
linger indefinitely waiting for more input.

### Rules

1. **Enforce a three-part harvest gate**: Transition a round to `harvested`
   only when all three conditions hold simultaneously:
   - The final non-empty line matches the verdict sentinel and echoes the
     current attempt's exact `NONCE` (rejecting half-writes, old sections, and
     stale attempts).
   - The wrapper's independent, attempt-specific completion record
     (`<wrapper-state>/exit.<nonce>.json`) exists outside the agent's output
     stream, parses cleanly with matching `nonce` and integer `exit_code`, and
     no live process matching `nonce` remains in the probe snapshot. If the
     verdict sentinel is present before completion is recorded or while the
     process is still alive, record `landed` only.
   - Evidence minimums pass (non-empty evidence artifacts and attempt log size
     above a minimum floor). A valid verdict lacking evidence is marked `blind`
     and raises an alert instead of passing silently.
   Store the raw verdict line and free-form open-item text alongside the
   normalized verdict enum so minor vocabulary variations do not crash parsing.
2. **Distinguish quota-wall behavior by launch mode**: If the attempt log
   records a session or quota limit banner and the independent completion
   record (`exit.<nonce>.json`) is present, the non-interactive process has
   exited: mark the round `walled`, record `wall_reset_at`, and alert if it is
   not retried after reset. If no completion record exists and the process is
   still alive, an interactive session may be waiting to auto-resume; do not
   double-dispatch until process state is resolved. Standardizing on a single
   non-interactive launch wrapper eliminates lingering interactive sessions.
3. **Enter a silence window after harvest**: Once the final active round on a
   remote host transitions to `harvested` (or `walled`/`blind`/`superseded`),
   no in-flight rounds remain on that host. The idle-skip precondition takes
   effect immediately, starting a silence window with zero SSH probes so the
   host can reach idle auto-pause cleanly.
4. **Opportunistic post-harvest tamper checks**: Do not wake a sleeping host
   solely to re-hash already harvested verdicts. Instead, include previously
   harvested verdict paths in the `harvested_verdicts` field of the batched
   probe request whenever another active round already requires probing that
   host, and verify them again inside explicit closure or precheck gates.
   Whenever a retry attempt is dispatched for the same round, kill and verify
   exit of all prior-attempt nonce processes first and mark prior attempts
   `superseded`.

## 5. Session-store cleanup assumptions must be verified, not assumed

### Failure mode

Closure procedures frequently assume that anchoring a review agent inside a
dedicated Git worktree means `git worktree remove` deletes both the workspace
and the agent's session state. On disk, many CLI agents persist conversation
transcripts and project metadata outside the worktree in a home-directory store
indexed by a slug of the working path (for example,
`~/.<agent-dir>/projects/<normalized-path-slug>/`). Deleting the worktree
leaves orphaned session histories behind indefinitely.

A related failure occurs with directory trust dialogs: creating an ad-hoc
marker file inside a new worktree without verifying how the agent actually
checks trust fails silently, causing operators to fall back to a shared
pre-trusted checkout and breaking worktree isolation.

### Rules

1. **Inspect actual filesystem side effects before writing closure logic**:
   Run a test launch in a disposable worktree, remove the worktree, and inspect
   the user home directory to verify every directory created by the agent
   runtime.
2. **Make session-store cleanup an explicit closure step**: Track
   `session_storage` as a distinct step in the ordered closure checklist after
   worktree removal and host-process cleanup.
   - For file-backed stores on local or remote hosts, move the path-slugged
     session directory to a controlled trash location programmatically.
   - For histories managed only through a desktop GUI panel, require explicit
     human completion rather than automating fragile right-click UI actions.
3. **Verify trust-store mechanics and enforce worktree isolation**: If a
   dedicated worktree requires trust approval for headless execution, update
   the agent's real trust store programmatically (backing it up first and
   verifying with a trivial headless smoke prompt) during worktree creation.
   Enforce isolation in the reconciler with a check (`C-REVIEW-CWD`) comparing
   each live review process's `/proc/<pid>/cwd` against the registered
   `worktrees.path_raw`.

## 6. Double-coordinator split-brain handling

### Failure mode

When Coordinator A (primary) and Coordinator B (standby) share a ledger to
survive quota walls, passive failover ("take over when `last-seen` exceeds 45
minutes and the primary pool is walled") creates a split-brain window.
Coordinator A may be slow rather than dead, or still completing a tool call
that commits a new dispatch after Coordinator B starts acting, violating
concurrency limits and duplicating work.

### Rules

1. **Authority lives in a fenced lease, never in a text timestamp**: Maintain
   a single row in `role_leases` for `role_key = 'coordinator'` recording the
   current holder (`owner_id`), monotonic `fencing_epoch`, grant and heartbeat
   timestamps, and `lease_until_utc`. Coordinator A renews this lease at the
   start of every turn using its held `(owner_id, fencing_epoch)`.
2. **Takeover requires lease expiry and bumps `fencing_epoch`**: Coordinator B
   runs `lease takeover --as <B> --evidence <probe-summary>`. The transaction
   succeeds only if `lease_until_utc < now`, atomically updating `owner_id` and
   incrementing `fencing_epoch`. Voluntary return to Coordinator A uses an
   explicit `lease handover` command that likewise increments `fencing_epoch`.
3. **Require BOTH expected holder and epoch on every mutation**: Every mutating
   coordinator command (including lease renewal) must supply both its actor
   identity and the `fencing_epoch` it holds, and assert both
   (`owner_id = :actor AND fencing_epoch = :expected_epoch`) inside the same
   `BEGIN IMMEDIATE` write transaction. Never permit a holder-only check: after
   an A -> B -> A takeover sequence, `owner_id` returns to A, so a holder-only
   check would allow a stale pre-failover command from epoch 1 to overwrite
   state written under epochs 2 and 3. Checking both holder and epoch rejects
   stale turns immediately and forces them into read-only mode.
4. **Decouple expiry detection from authority transfer**: The reconciler runs
   a read-only check (`C-COORD-LEASE`) that raises an alert when
   `lease_until_utc < now`, but the reconciler never steals or mutates the
   coordinator lease itself. Standby coordinators inspect `lease status --json`
   rather than scraping prose handoff files.
5. **Preserve mirror integrity across failover**: Because mirrors are owned
   solely by the OS-scheduled reconciler and coordinator links live in separate
   tables (`dispatch_links`, `ops`), a coordinator takeover never interrupts
   mirror ingestion or corrupts dispatch attribution.
