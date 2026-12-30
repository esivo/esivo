# SPDX-License-Identifier: Apache-2.0
"""Manual runtime stub: task-file generation placeholder.

The v1 runtime is manual-only (spec section 4): generate a task file,
register it, dispatch placeholders idempotently, and collect manual
completion evidence. Wave 1 ships the deterministic placeholder
renderer below; file writing, registration, and dispatch arrive in a
later wave.
"""

TASK_FILE_NAME = "esivo-manual-task.md"


def generate_task_file_text(
    *,
    line_name: str,
    title: str,
    steps: "tuple[str, ...]",
) -> str:
    """Return the text of a manual task file (placeholder renderer).

    Deterministic ASCII markdown so later waves can hash-compare
    generated files. No filesystem access happens here in wave 1.
    """
    lines = [
        "# Esivo manual task",
        "",
        f"line: {line_name}",
        f"title: {title}",
        "",
        "steps:",
    ]
    lines.extend(f"- {step}" for step in steps)
    return "\n".join(lines) + "\n"
