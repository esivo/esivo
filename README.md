# esivo

**Every step is verified openly.**

esivo is a governance toolkit for AI-assisted development: it keeps a
tamper-evident local ledger of work lines, review rounds, verdicts and
merge evidence, so every step of a change can be checked against
recorded facts instead of memory or claims.

> **Status: early development.** The CLI surface and the ledger schema
> are still moving. There is no release yet - the `main` branch holds
> the current Stage B candidate and is the best place to read the code.

## What it does today

The `packages/esivo` core implements a manual review workflow end to
end:

- a versioned ledger (`db init`, `status --json`) on a fresh v8
  schema, with idempotent initialization that refuses to rebuild over
  an existing database
- project binding against a Git checkout using a declared canonical
  HTTPS identity plus physical-origin verification; moved, forked,
  renamed or mis-formed targets are refused with distinct error codes
  and zero side effects
- an engine lease so only one coordinator acts against a project at a
  time
- a controlled precheck gate that verifies a verdict document
  byte-for-byte against the candidate commit and never touches the
  network unless a simulated run is explicitly acknowledged
- an acceptance harness that emits per-gate receipts: install, bind,
  reject, precheck, language, privacy and dependency gates

## Requirements

- Python 3.11 or newer (the core has **no third-party runtime
  dependencies** - standard library only)
- Git (used for workspace and origin verification)

## Running from source

No packages are published yet; run from a checkout:

```bash
git clone https://github.com/esivo/esivo.git
cd esivo
python -m pip install ./packages/esivo
esivo db init --db ./trial.db
esivo status --json --db ./trial.db
```

The install step needs `setuptools` in the build environment (pip
fetches it automatically when building).

## Scope and non-goals (v1)

- **Manual runtime only.** Work is dispatched as task files and
  completed with human-verified evidence. No scheduler, no daemon, no
  background services (per the project decision to provide recipes
  for cron/launchd/systemd/Task Scheduler instead of abstracting
  timers).
- **No surprise networking.** The core makes no outbound connections.
  Push/PR actions run only through your own configured Git remotes,
  and only after a controlled precheck passes.
- Orca integration and messaging relays are out of scope for v1.

## Trust model, in one paragraph

Recorded evidence can be verified, not trusted: artifacts referenced
by the ledger are checked against recorded hashes, manual reports are
labeled as registered rather than verified, and identity is resolved
from the physical Git checkout rather than claimed. The ledger records
who did what; it does not certify that any party performed work
correctly - that is what the independent review rounds are for.

## License

[Apache-2.0](LICENSE).
