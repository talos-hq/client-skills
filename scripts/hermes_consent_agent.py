#!/usr/bin/env python3
"""Agent-side CLI for consent-gated sudo.

Commands:

    hermes_consent_agent.py request --reason "graphics driver is wedged" -- id -u
    hermes_consent_agent.py run <id>
    hermes_consent_agent.py status <id>
    hermes_consent_agent.py list

There is no ``approve`` command. The Hermes gateway writes
``~/.hermes/consent/<id>.approved`` itself when the configured person taps the
Telegram button; this CLI never writes ``<id>.approved`` or ``<id>.denied``.
The root helper treats the approval file as untrusted input and checks the
approver id, the TTL and the argv hash regardless.

Nothing here runs as root. ``run`` shells out to the single sudoers-approved
helper and reports its exit code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import TypedDict

from _env import EnvKey, get_env

# Overridable because NixOS puts the helper on the system path instead of
# /usr/local/libexec. The override cannot widen privilege: sudo still matches
# the literal path against the one rule in sudoers, so pointing it elsewhere
# only gets a "password is required" refusal.
HELPER_PATH = Path(
    get_env(EnvKey.HERMES_CONSENT_HELPER, "/usr/local/libexec/hermes-consent-exec")
)
CONFIG_PATH = Path("/etc/hermes-consent/config.json")
STATE_DIR = Path("/var/lib/hermes-consent")
ID_RE = re.compile(r"^[0-9a-f]{32}$")


class CliCommand(Enum):
    """Supported subcommands for the agent CLI."""

    REQUEST = "request"
    RUN = "run"
    STATUS = "status"
    LIST = "list"


@dataclass(frozen=True, slots=True)
class SplitCommand:
    """Result of splitting CLI arguments at the first bare ``--``."""

    head: list[str]
    command: list[str]


class RequestPayload(TypedDict):
    """Wire JSON schema written for a consent request."""

    id: str
    argv: list[str]
    argv_sha256: str
    reason: str
    requested_at: str


class RequestJson(TypedDict, total=False):
    """Wire JSON schema read from an existing consent request file."""

    id: str
    argv: list[str]
    argv_sha256: str
    reason: str
    requested_at: str


class ApprovalJson(TypedDict, total=False):
    """Wire JSON schema read from an existing approval file."""

    id: str
    approver_telegram_user_id: int
    update_id: int
    message_id: int
    approved_at: str
    argv_sha256: str


class ConfigJson(TypedDict, total=False):
    """Wire JSON schema read from ``/etc/hermes-consent/config.json``."""

    agent_user: str
    telegram_user_id: int
    ttl_minutes: int | float


class StatusReport(TypedDict, total=False):
    """Wire JSON schema printed by ``status``."""

    id: str
    request: RequestJson
    approved: bool
    approval: ApprovalJson | None
    used: bool
    ttl_minutes: int | float | None
    telegram_user_id: int | None


class ListEntryJson(TypedDict):
    """Wire JSON schema for one item printed by ``list --json``."""

    id: str
    requested_at: str | None
    reason: str | None
    argv: list[str] | None
    approved: bool


@dataclass(frozen=True, slots=True)
class RequestSummary:
    """Typed summary of a single consent request on disk."""

    id: str
    requested_at: str | None
    reason: str | None
    argv: list[str] | None
    approved: bool

    def to_json(self) -> ListEntryJson:
        return {
            "id": self.id,
            "requested_at": self.requested_at,
            "reason": self.reason,
            "argv": self.argv,
            "approved": self.approved,
        }


def argv_digest(argv: Sequence[str]) -> str:
    """Must match hermes_consent_exec.argv_digest byte for byte."""
    return hashlib.sha256(b"\0".join(arg.encode("utf-8") for arg in argv)).hexdigest()


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def consent_dir() -> Path:
    return Path.home() / ".hermes" / "consent"


def fail(message: str, code: int = 1) -> int:
    print(f"hermes-consent: error: {message}", file=sys.stderr)
    return code


def check_id(approval_id: str) -> str | None:
    if not ID_RE.match(approval_id):
        return "approval id must be 32 lowercase hex characters"
    return None


def write_request_json(path: Path, payload: RequestPayload, mode: int = 0o600) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def parse_request_file(path: Path) -> RequestJson | None:
    """Parse a consent request JSON object at the filesystem edge."""
    try:
        loaded: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(loaded, dict):
        return None
    result: RequestJson = {}
    if isinstance(loaded.get("id"), str):
        result["id"] = loaded["id"]
    raw_argv = loaded.get("argv")
    if isinstance(raw_argv, list) and all(isinstance(item, str) for item in raw_argv):
        result["argv"] = list(raw_argv)
    if isinstance(loaded.get("argv_sha256"), str):
        result["argv_sha256"] = loaded["argv_sha256"]
    if isinstance(loaded.get("reason"), str):
        result["reason"] = loaded["reason"]
    if isinstance(loaded.get("requested_at"), str):
        result["requested_at"] = loaded["requested_at"]
    return result


def parse_approval_file(path: Path) -> ApprovalJson | None:
    """Parse an approval JSON object at the filesystem edge."""
    try:
        loaded: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(loaded, dict):
        return None
    result: ApprovalJson = {}
    if isinstance(loaded.get("id"), str):
        result["id"] = loaded["id"]
    approver = loaded.get("approver_telegram_user_id")
    if isinstance(approver, int) and not isinstance(approver, bool):
        result["approver_telegram_user_id"] = approver
    update_id = loaded.get("update_id")
    if isinstance(update_id, int) and not isinstance(update_id, bool):
        result["update_id"] = update_id
    message_id = loaded.get("message_id")
    if isinstance(message_id, int) and not isinstance(message_id, bool):
        result["message_id"] = message_id
    if isinstance(loaded.get("approved_at"), str):
        result["approved_at"] = loaded["approved_at"]
    if isinstance(loaded.get("argv_sha256"), str):
        result["argv_sha256"] = loaded["argv_sha256"]
    return result


def parse_config_file(path: Path) -> ConfigJson | None:
    """Parse the root consent config JSON object at the filesystem edge."""
    try:
        loaded: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(loaded, dict):
        return None
    result: ConfigJson = {}
    if isinstance(loaded.get("agent_user"), str):
        result["agent_user"] = loaded["agent_user"]
    telegram_user_id = loaded.get("telegram_user_id")
    if isinstance(telegram_user_id, int) and not isinstance(telegram_user_id, bool):
        result["telegram_user_id"] = telegram_user_id
    ttl_minutes = loaded.get("ttl_minutes")
    if isinstance(ttl_minutes, int | float) and not isinstance(ttl_minutes, bool):
        result["ttl_minutes"] = ttl_minutes
    return result


def split_command(argv: list[str]) -> SplitCommand:
    """Split sys.argv at the first bare ``--``: options before, argv after."""
    if "--" not in argv:
        return SplitCommand(head=argv, command=[])
    index = argv.index("--")
    return SplitCommand(head=argv[:index], command=argv[index + 1 :])


def command_request(argv: list[str]) -> int:
    split = split_command(argv)
    parser = argparse.ArgumentParser(
        prog="hermes_consent_agent.py request",
        description="Record a root command you want a human to approve.",
    )
    parser.add_argument("--reason", required=True, help="one line the human will read")
    args = parser.parse_args(split.head)
    command = split.command
    if not command:
        return fail("nothing to approve: put the command after `--`")
    if any(not part for part in command):
        return fail("argv contains an empty argument")
    if not command[0].startswith("/"):
        return fail(
            "argv[0] must be an absolute path (the helper execs it, no PATH search)"
        )
    reason = str(args.reason).strip()
    if not reason:
        return fail("--reason must not be empty")

    directory = consent_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    approval_id = secrets.token_hex(16)
    payload: RequestPayload = {
        "id": approval_id,
        "argv": command,
        "argv_sha256": argv_digest(command),
        "reason": reason,
        "requested_at": now_iso(),
    }
    write_request_json(directory / f"{approval_id}.json", payload)
    print(approval_id)
    print(f"reason: {reason}", file=sys.stderr)
    print(f"command: {command!r}", file=sys.stderr)
    print("approval needed from the configured Telegram user", file=sys.stderr)
    return 0


# There is deliberately no ``approve`` handler. The gateway records the
# human's Telegram tap as ``<id>.approved`` itself; this CLI must never be able
# to write ``<id>.approved`` or ``<id>.denied``, so an agent has no convenient
# primitive for minting its own consent.


def command_run(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="hermes_consent_agent.py run",
        description="Ask the root helper to execute an approved request.",
    )
    parser.add_argument("approval_id")
    args = parser.parse_args(argv)

    problem = check_id(args.approval_id)
    if problem:
        return fail(problem)
    if not HELPER_PATH.exists():
        return fail(f"{HELPER_PATH} is not installed; run install_consent_sudo.py")

    completed = subprocess.run(
        ["sudo", "-n", str(HELPER_PATH), "run", args.approval_id],
        check=False,
    )
    if completed.returncode != 0:
        return fail(f"helper exited {completed.returncode} for {args.approval_id}")
    return 0


def command_status(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hermes_consent_agent.py status")
    parser.add_argument("approval_id")
    args = parser.parse_args(argv)

    problem = check_id(args.approval_id)
    if problem:
        return fail(problem)
    directory = consent_dir()
    request = parse_request_file(directory / f"{args.approval_id}.json")
    if request is None:
        return fail(f"no request {args.approval_id}")
    approval = parse_approval_file(directory / f"{args.approval_id}.approved")
    marker = STATE_DIR / f"{args.approval_id}.used"
    try:
        used = marker.exists()
    except OSError:
        used = False
    report: StatusReport = {
        "id": args.approval_id,
        "request": request,
        "approved": approval is not None,
        "approval": approval,
        "used": used,
        "ttl_minutes": None,
    }
    config = parse_config_file(CONFIG_PATH)
    if config is not None:
        report["ttl_minutes"] = config.get("ttl_minutes")
        report["telegram_user_id"] = config.get("telegram_user_id")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def command_list(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hermes_consent_agent.py list")
    parser.add_argument("--json", action="store_true", help="emit one JSON array")
    args = parser.parse_args(argv)

    directory = consent_dir()
    entries: list[RequestSummary] = []
    if directory.is_dir():
        for path in sorted(directory.glob("*.json")):
            request = parse_request_file(path)
            if request is None:
                continue
            entries.append(
                RequestSummary(
                    id=request.get("id", path.stem),
                    requested_at=request.get("requested_at"),
                    reason=request.get("reason"),
                    argv=request.get("argv"),
                    approved=(directory / f"{path.stem}.approved").exists(),
                )
            )
    entries.sort(key=lambda entry: entry.requested_at or "")
    if args.json:
        print(
            json.dumps([entry.to_json() for entry in entries], indent=2, sort_keys=True)
        )
        return 0
    if not entries:
        print("no pending requests")
        return 0
    for entry in entries:
        state = "approved" if entry.approved else "pending"
        print(
            f"{entry.id}  {state:8}  {entry.requested_at}  "
            f"{entry.reason}  {entry.argv!r}"
        )
    return 0


_COMMAND_HANDLERS: dict[CliCommand, Callable[[list[str]], int]] = {
    CliCommand.REQUEST: command_request,
    CliCommand.RUN: command_run,
    CliCommand.STATUS: command_status,
    CliCommand.LIST: command_list,
}


def parse_cli_command(raw: str) -> CliCommand | None:
    """Parse a raw CLI subcommand name at the argv edge."""
    for member in CliCommand:
        if member.value == raw:
            return member
    return None


def format_command_names() -> list[str]:  # pyrighter: edge
    """Serialize supported CLI subcommand names for help/error output."""
    return sorted(member.value for member in CliCommand)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    command = parse_cli_command(argv[1])
    if command is None:
        return fail(f"unknown command {argv[1]!r}; one of {format_command_names()}", 2)
    return _COMMAND_HANDLERS[command](argv[2:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
