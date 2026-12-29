#!/usr/bin/env python3
"""Root-side half of consent-gated sudo for Hermes agents.

Installed by ``scripts/install_consent_sudo.py`` as
``/usr/local/libexec/hermes-consent-exec`` (root:root 0755). It is the *only*
command the agent's sudoers entry names, and it is the only place where the
approval checks are made, because it is the only thing that runs as root.

Usage (the agent never calls this directly; ``hermes_consent_agent.py run``
does):

    sudo /usr/local/libexec/hermes-consent-exec run <approval-id>

It reads three things:

* ``/etc/hermes-consent/config.json`` — trusted, root-owned: the Telegram user
  id allowed to approve, the approval TTL, and the agent user.
* ``~<agent>/.hermes/consent/<id>.json`` — the request: argv, sha256(argv),
  reason, requested_at.
* ``~<agent>/.hermes/consent/<id>.approved`` — the approval written by the
  gateway after the human tapped a Telegram button: approver id, update_id,
  message_id, approved_at, sha256(argv).

Every check is made here, after sudo has already granted root, then the argv is
exec'd once. Every attempt — allowed or denied — appends one JSON line to
``/var/log/hermes-consent.log``.

This file must stay dependency-free (stdlib only) and runnable on the stock
``python3`` of the host. It is copied verbatim by the installer.
"""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import NoReturn, TypedDict

CONFIG_PATH = Path("/etc/hermes-consent/config.json")
STATE_DIR = Path("/var/lib/hermes-consent")
LOG_PATH = Path("/var/log/hermes-consent.log")

ID_RE = re.compile(r"^[0-9a-f]{32}$")
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MAX_TTL_MINUTES = 24 * 60


class _EnvKey(Enum):
    """Inline mirror of ``docs/env.json`` keys used by this standalone helper."""

    SUDO_USER = "SUDO_USER"
    TERM = "TERM"
    LANG = "LANG"
    LC_ALL = "LC_ALL"
    PATH = "PATH"
    HOME = "HOME"
    USER = "USER"
    LOGNAME = "LOGNAME"
    SHELL = "SHELL"


ENV_ALLOWLIST: tuple[_EnvKey, ...] = (
    _EnvKey.TERM,
    _EnvKey.LANG,
    _EnvKey.LC_ALL,
)


def _env_get(key: _EnvKey, default: str = "") -> str:  # pyrighter: edge
    return os.environ.get(key.value, default)


def _env_get_optional(key: _EnvKey) -> str | None:  # pyrighter: edge
    return os.environ.get(key.value)


class Decision(Enum):
    """Audit decision recorded for every consent-exec invocation."""

    ALLOWED = "allowed"
    DENIED = "denied"


class DenyCode(Enum):
    """Machine-readable denial reason codes written to stderr and audit log."""

    BAD_CONFIG = "bad_config"
    NOT_ROOT = "not_root"
    BAD_ARGS = "bad_args"
    BAD_ID = "bad_id"
    WRONG_INVOKER = "wrong_invoker"
    NO_REQUEST = "no_request"
    NO_APPROVAL = "no_approval"
    BAD_REQUEST = "bad_request"
    REQUEST_TAMPERED = "request_tampered"
    APPROVER_MISMATCH = "approver_mismatch"
    BAD_APPROVAL = "bad_approval"
    EXPIRED = "expired"
    ARGV_HASH_MISMATCH = "argv_hash_mismatch"
    STATE_ERROR = "state_error"
    REPLAY = "replay"
    EXEC_ERROR = "exec_error"


AuditScalar = int | float | str | bool | None


def _to_audit_scalar(value: object) -> AuditScalar:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    return repr(value)


class AuditRecord(TypedDict, total=False):
    """Wire JSON schema for one line in ``/var/log/hermes-consent.log``."""

    ts: str
    event: str
    decision: str
    reason: str
    message: str
    config: str
    id: str
    sudo_user: str
    argv: list[str]
    argv_sha256: str
    approver_telegram_user_id: AuditScalar
    update_id: AuditScalar
    message_id: AuditScalar


class UsedMarker(TypedDict):
    """Wire JSON schema for ``/var/lib/hermes-consent/<id>.used``."""

    used_at: str


@dataclass(slots=True)
class AuditContext:
    """Typed context attached to audit log records."""

    config: str | None = None
    id: str | None = None
    sudo_user: str | None = None
    argv: list[str] | None = None
    argv_sha256: str | None = None
    approver_telegram_user_id: AuditScalar = None
    update_id: AuditScalar = None
    message_id: AuditScalar = None
    has_approval_metadata: bool = False

    def to_record(
        self, decision: Decision, reason: DenyCode | None, message: str
    ) -> AuditRecord:
        record: AuditRecord = {
            "ts": utc_now().isoformat(timespec="seconds"),
            "event": "consent_exec",
            "decision": decision.value,
            "reason": "ok" if reason is None else reason.value,
            "message": message,
        }
        if self.config is not None:
            record["config"] = self.config
        if self.id is not None:
            record["id"] = self.id
        if self.sudo_user is not None:
            record["sudo_user"] = self.sudo_user
        if self.argv is not None:
            record["argv"] = self.argv
        if self.argv_sha256 is not None:
            record["argv_sha256"] = self.argv_sha256
        if self.has_approval_metadata:
            record["approver_telegram_user_id"] = self.approver_telegram_user_id
            record["update_id"] = self.update_id
            record["message_id"] = self.message_id
        return record


@dataclass(frozen=True, slots=True)
class ConsentConfig:
    """Validated root-owned consent configuration."""

    agent_user: str
    telegram_user_id: int
    ttl_minutes: int | float


@dataclass(frozen=True, slots=True)
class _RawConfig:
    telegram_user_id: object
    ttl_minutes: object
    agent_user: object


@dataclass(frozen=True, slots=True)
class _RawRequest:
    argv: object
    argv_sha256: object


@dataclass(frozen=True, slots=True)
class _RawApproval:
    id: object
    approver_telegram_user_id: object
    update_id: object
    message_id: object
    approved_at: object
    argv_sha256: object


def argv_digest(argv: Sequence[str]) -> str:
    """Hash the exact argv list, unambiguously (NUL-separated)."""
    return hashlib.sha256(b"\0".join(arg.encode("utf-8") for arg in argv)).hexdigest()


def utc_now() -> datetime:
    return datetime.now(UTC)


def parse_instant(value: object) -> datetime | None:
    """Parse an ISO-8601 instant; naive values are taken as UTC. None if bad."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _read_regular_text(path: Path) -> str | None:
    """Read UTF-8 text from a regular file, refusing symlinks and odd types.

    The request and approval files live in a directory the agent can write, so
    a symlink there must never be followed by a root process.
    """
    try:
        info = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    if info.st_size > 64 * 1024:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def parse_config_file(path: Path) -> _RawConfig | None:
    """Parse raw config JSON at the filesystem edge."""
    raw = _read_regular_text(path)
    if raw is None:
        return None
    try:
        loaded: object = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(loaded, dict):
        return None
    return _RawConfig(
        telegram_user_id=loaded.get("telegram_user_id"),
        ttl_minutes=loaded.get("ttl_minutes"),
        agent_user=loaded.get("agent_user"),
    )


def parse_request_file(path: Path) -> _RawRequest | None:
    """Parse raw consent request JSON at the filesystem edge."""
    raw = _read_regular_text(path)
    if raw is None:
        return None
    try:
        loaded: object = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(loaded, dict):
        return None
    return _RawRequest(
        argv=loaded.get("argv"),
        argv_sha256=loaded.get("argv_sha256"),
    )


def parse_approval_file(path: Path) -> _RawApproval | None:
    """Parse raw approval JSON at the filesystem edge."""
    raw = _read_regular_text(path)
    if raw is None:
        return None
    try:
        loaded: object = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(loaded, dict):
        return None
    return _RawApproval(
        id=loaded.get("id"),
        approver_telegram_user_id=loaded.get("approver_telegram_user_id"),
        update_id=loaded.get("update_id"),
        message_id=loaded.get("message_id"),
        approved_at=loaded.get("approved_at"),
        argv_sha256=loaded.get("argv_sha256"),
    )


def append_log(record: AuditRecord) -> None:
    """Append one JSON line per attempt. Never raises into the decision path."""
    line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
    try:
        descriptor = os.open(
            LOG_PATH,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT,
            0o600,
        )
        try:
            os.write(descriptor, line.encode("utf-8"))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:  # a broken log must not become a privilege hole
        print(f"hermes-consent: could not write audit log: {error}", file=sys.stderr)


def format_deny_message(code: DenyCode, message: str) -> str:  # pyrighter: edge
    return f"hermes-consent: denied ({code.value}): {message}"


def deny(code: DenyCode, message: str, context: AuditContext) -> NoReturn:
    record = context.to_record(Decision.DENIED, code, message)
    append_log(record)
    print(format_deny_message(code, message), file=sys.stderr)
    raise SystemExit(1)


def allow(context: AuditContext) -> None:
    record = context.to_record(Decision.ALLOWED, None, "argv executed as root")
    append_log(record)


def load_config() -> ConsentConfig:
    raw = parse_config_file(CONFIG_PATH)
    if raw is None:
        deny(
            DenyCode.BAD_CONFIG,
            f"cannot read {CONFIG_PATH} (run the installer, or check its mode)",
            AuditContext(),
        )
    config_context = AuditContext(config=str(CONFIG_PATH))
    allowed_id = raw.telegram_user_id
    ttl = raw.ttl_minutes
    agent_user = raw.agent_user
    if not isinstance(allowed_id, int) or isinstance(allowed_id, bool):
        deny(
            DenyCode.BAD_CONFIG,
            "telegram_user_id is not an integer",
            config_context,
        )
    if (
        not isinstance(ttl, int | float)
        or isinstance(ttl, bool)
        or not 0 <= float(ttl) <= MAX_TTL_MINUTES
    ):
        deny(
            DenyCode.BAD_CONFIG,
            "ttl_minutes is missing or out of range",
            config_context,
        )
    if not isinstance(agent_user, str) or not agent_user:
        deny(DenyCode.BAD_CONFIG, "agent_user is missing", config_context)
    return ConsentConfig(
        agent_user=agent_user,
        telegram_user_id=allowed_id,
        ttl_minutes=ttl,
    )


def agent_home(agent_user: str) -> Path:
    try:
        return Path(pwd.getpwnam(agent_user).pw_dir)
    except KeyError:
        deny(
            DenyCode.BAD_CONFIG,
            f"agent_user {agent_user!r} does not exist",
            AuditContext(),
        )


def claim(state_dir: Path, approval_id: str) -> bool:
    """Atomically mark an approval used. False means it was already used."""
    marker = state_dir / f"{approval_id}.used"
    try:
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    payload: UsedMarker = {"used_at": utc_now().isoformat(timespec="seconds")}
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(payload) + "\n")
    return True


def safe_environment(agent_user: str, home: Path) -> dict[str, str]:  # pyrighter: edge
    """A root environment built from scratch, not inherited from the agent."""
    environment: dict[str, str] = {}
    for key in ENV_ALLOWLIST:
        inherited = _env_get_optional(key)
        if inherited is not None:
            environment[key.value] = inherited
    fixed_values: dict[_EnvKey, str] = {
        _EnvKey.PATH: SAFE_PATH,
        _EnvKey.HOME: str(home),
        _EnvKey.USER: "root",
        _EnvKey.LOGNAME: "root",
        _EnvKey.SHELL: "/bin/sh",
        _EnvKey.SUDO_USER: agent_user,
    }
    for key, value in fixed_values.items():
        environment[key.value] = value
    return environment


def check_invocation(argv: list[str]) -> str:
    if os.geteuid() != 0:
        deny(
            DenyCode.NOT_ROOT,
            "this helper must be run through sudo",
            AuditContext(),
        )
    if len(argv) != 3 or argv[1] != "run":
        deny(
            DenyCode.BAD_ARGS,
            "usage: hermes-consent-exec run <approval-id>",
            AuditContext(argv=argv),
        )
    approval_id = argv[2]
    if not ID_RE.match(approval_id):
        deny(
            DenyCode.BAD_ID,
            "approval id must be 32 lowercase hex characters",
            AuditContext(id=approval_id),
        )
    return approval_id


def main(argv: list[str]) -> int:
    os.chdir("/")
    approval_id = check_invocation(argv)

    sudo_user = _env_get(_EnvKey.SUDO_USER)
    context = AuditContext(id=approval_id, sudo_user=sudo_user)
    config = load_config()
    agent_user = config.agent_user
    ttl_minutes = float(config.ttl_minutes)
    allowed_telegram_id = config.telegram_user_id

    if sudo_user != agent_user:
        deny(
            DenyCode.WRONG_INVOKER,
            f"only {agent_user!r} may use this helper, not {sudo_user!r}",
            context,
        )

    home = agent_home(agent_user)
    consent_dir = home / ".hermes" / "consent"
    request = parse_request_file(consent_dir / f"{approval_id}.json")
    if request is None:
        deny(DenyCode.NO_REQUEST, "no readable request for this id", context)

    approval = parse_approval_file(consent_dir / f"{approval_id}.approved")
    if approval is None:
        deny(DenyCode.NO_APPROVAL, "this request has not been approved", context)

    raw_command = request.argv
    if (
        not isinstance(raw_command, list)
        or not raw_command
        or not all(isinstance(part, str) and part for part in raw_command)
    ):
        deny(DenyCode.BAD_REQUEST, "request argv is missing or malformed", context)
    command = [str(part) for part in raw_command]

    request_digest = argv_digest(command)
    context.argv = command
    context.argv_sha256 = request_digest
    context.approver_telegram_user_id = _to_audit_scalar(
        approval.approver_telegram_user_id
    )
    context.update_id = _to_audit_scalar(approval.update_id)
    context.message_id = _to_audit_scalar(approval.message_id)
    context.has_approval_metadata = True

    if request.argv_sha256 != request_digest:
        deny(
            DenyCode.REQUEST_TAMPERED,
            "request argv does not match its own digest",
            context,
        )

    approver = approval.approver_telegram_user_id
    if not isinstance(approver, int) or isinstance(approver, bool):
        deny(
            DenyCode.APPROVER_MISMATCH,
            "approval has no numeric approver id",
            context,
        )
    if approver != allowed_telegram_id:
        deny(
            DenyCode.APPROVER_MISMATCH,
            f"approver {approver} is not the configured "
            f"Telegram user {allowed_telegram_id}",
            context,
        )
    if not isinstance(approval.update_id, int) or isinstance(approval.update_id, bool):
        deny(DenyCode.BAD_APPROVAL, "approval has no numeric update_id", context)
    if not isinstance(approval.message_id, int) or isinstance(
        approval.message_id, bool
    ):
        deny(DenyCode.BAD_APPROVAL, "approval has no numeric message_id", context)

    approved_at = parse_instant(approval.approved_at)
    if approved_at is None:
        deny(
            DenyCode.BAD_APPROVAL,
            "approval has no parseable approved_at",
            context,
        )
    if utc_now() >= approved_at + timedelta(minutes=ttl_minutes):
        deny(
            DenyCode.EXPIRED,
            f"approval expired (ttl {config.ttl_minutes} minute(s))",
            context,
        )

    if approval.argv_sha256 != request_digest:
        deny(
            DenyCode.ARGV_HASH_MISMATCH,
            "approval covers different argv than the request",
            context,
        )
    if approval.id not in (None, approval_id):
        deny(DenyCode.BAD_APPROVAL, "approval belongs to a different id", context)

    try:
        STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(STATE_DIR, 0o700)
    except OSError as error:
        deny(DenyCode.STATE_ERROR, f"cannot prepare {STATE_DIR}: {error}", context)

    if not claim(STATE_DIR, approval_id):
        deny(DenyCode.REPLAY, "this approval has already been used", context)

    allow(context)
    try:
        os.execve(command[0], command, safe_environment(agent_user, home))
    except OSError as error:
        deny(DenyCode.EXEC_ERROR, f"cannot exec {command[0]!r}: {error}", context)
    return 1  # unreachable: execve replaces the process


if __name__ == "__main__":
    sys.exit(main(sys.argv))
