"""Shared native-path, signing, workspace CLI, and direct manager wire test support."""
from __future__ import annotations

import codecs
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
import errno
import hashlib
import json
import ntpath
import os
from pathlib import Path
from queue import Empty, Queue
import re
import stat
import subprocess
import sys
from tempfile import TemporaryFile
from threading import Thread
from time import monotonic
import uuid
from venv import EnvBuilder

import pytest

from aegis_core import pathlookup
from aegis_core.config import ENV_MANAGER_CONFIG, ENV_MANAGER_CONFIG_SHA256
from aegis_core.manager_policy import ACTIONS
from aegis_core.primitives import real_key, real_path, strict_loads

REPO = Path(__file__).resolve().parents[1]
CONTRACT_SNAPSHOT = REPO / "tests" / "contract" / "manager_mcp_tools.json"
CLIENT = "orchard-review-client"
SERVER = "aegis-manager"
TOOLS = frozenset({"aegis_list_rules", "aegis_scan", "aegis_report_outcome"})
CODEX_SELECTION = "AEGIS_TEST_MANAGER_CODEX"
ADAPTER_SELECTION = "AEGIS_TEST_MANAGER_ADAPTER"
MAX_FRAME = 1024 * 1024


class RegistrationRefused(ValueError):
    """The direct manager launch, filesystem identity, schema, or teardown failed qualification."""


def guard_direct_only(
    *,
    adapter: str = "direct-wire",
    requested: object = None,
    environ: Mapping[str, str] | None = None,
) -> None:
    """Registered-host qualification belongs to MANAGER-RULES-SERVING-d; HOLD before launching anything."""
    env_map = os.environ if environ is None else environ
    selected_adapter = env_map.get(ADAPTER_SELECTION)
    extra_manager_selection = any(
        isinstance(key, str)
        and key.upper().startswith("AEGIS_TEST_MANAGER_")
        and (key.upper() != ADAPTER_SELECTION or val != "direct-wire")
        for key, val in env_map.items()
    )
    if (
        requested is not None
        or adapter != "direct-wire"
        or CODEX_SELECTION in env_map
        or (selected_adapter is not None and selected_adapter != "direct-wire")
        or extra_manager_selection
    ):
        pytest.fail(
            "HOLD: registered-host qualification is deferred to MANAGER-RULES-SERVING-d; "
            "MANAGER-RULES-SERVING-c delivers direct-wire only",
            pytrace=False,
        )


def classify_observation(record: dict | None, *, status: str = "passed") -> str:
    """Classify local evidence; never credit direct wire, CLI history, or skips as registered."""
    if status == "skipped" or record is None:
        return "skipped"
    if type(record) is not dict:
        raise RegistrationRefused("invalid manager observation record")
    transport = record.get("observed_transport")
    if transport == "cli":
        if "adapter" in record or "registration_fingerprint" in record:
            raise RegistrationRefused("historical CLI audit cannot carry adapter credit")
        return "historical-cli"
    if transport != "stdio":
        raise RegistrationRefused("unexpected manager observation transport")
    if record.get("adapter") != "direct-wire" or "registration_fingerprint" not in record:
        raise RegistrationRefused("registered qualification is deferred to MANAGER-RULES-SERVING-d")
    if record["registration_fingerprint"] is not None:
        raise RegistrationRefused("direct-wire observation cannot carry a registration fingerprint")
    return "direct-wire"


def is_registered_observation(record: dict | None, *, status: str = "passed") -> bool:
    kind = classify_observation(record, status=status)
    assert kind in {"direct-wire", "historical-cli", "skipped"}
    return False


def _contains_surrogates(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


@dataclass(frozen=True)
class NativePath:
    """One parent-owned filesystem identity carried across process and text boundaries."""

    raw: bytes | None
    text: str

    @classmethod
    def from_parent(
        cls,
        value: Path | str | bytes | NativePath,
        *,
        mode: str | None = None,
    ) -> NativePath:
        if isinstance(value, NativePath):
            return value
        platform_mode = os.name if mode is None else mode
        if platform_mode == "nt":
            if isinstance(value, bytes):
                raise TypeError("Windows paths use native Unicode")
            spelled = os.fspath(value)
            if not isinstance(spelled, str) or not spelled or "\x00" in spelled:
                raise ValueError("invalid Windows path")
            if _contains_surrogates(spelled):
                raise ValueError("Windows native path contains lone surrogates")
            return cls(None, spelled)
        raw = value if isinstance(value, bytes) else os.fsencode(value)
        if not raw or b"\x00" in raw:
            raise ValueError("invalid POSIX path bytes")
        return cls(raw, os.fsdecode(raw))

    @property
    def is_windows(self) -> bool:
        return self.raw is None

    @property
    def path(self) -> Path:
        return Path(self.text if self.is_windows else os.fsdecode(self.raw))

    def fs_target(self) -> bytes | str:
        """Native bytes for POSIX filesystem syscalls and native Unicode on Windows."""
        return self.text if self.is_windows else self.raw

    def mkdir(self, mode: int = 0o700, *, exist_ok: bool = False) -> None:
        if self.is_windows or os.name == "nt":
            Path(self.text).mkdir(mode=mode, exist_ok=exist_ok)
            return
        try:
            os.mkdir(self.raw, mode)
        except FileExistsError:
            if not exist_ok or not stat.S_ISDIR(os.lstat(self.raw).st_mode):
                raise

    def child(self, name: str | bytes) -> NativePath:
        if self.is_windows:
            if not isinstance(name, str):
                raise TypeError("Windows child names must be str")
            if not name or "\x00" in name or _contains_surrogates(name) or "\\" in name or "/" in name:
                raise ValueError("invalid Windows child segment")
            sep = "" if self.text.endswith(("\\", "/")) else "\\"
            joined = str(Path(self.text) / name) if os.name == "nt" else self.text + sep + name
            return NativePath.from_parent(joined, mode="nt")
        part = name if isinstance(name, bytes) else os.fsencode(name)
        if not part or b"/" in part or b"\x00" in part:
            raise ValueError("invalid POSIX child segment")
        sep = b"" if self.raw.endswith(b"/") else b"/"
        return NativePath.from_parent(self.raw + sep + part, mode="posix")

    def process_text(self) -> str:
        """Exact OS argv/environ string preserving native bytes on POSIX and Unicode on Windows."""
        if self.is_windows:
            return self.text
        spelled = os.fsdecode(self.raw)
        assert os.fsencode(spelled) == self.raw
        return spelled

    def utf8(self) -> str:
        """Verified UTF-8 spelling for JSON boundaries; Windows keeps native Unicode."""
        if self.is_windows:
            return self.text
        try:
            decoded = self.raw.decode("utf-8")
        except UnicodeDecodeError:
            pytest.fail("disposable path must be representable as UTF-8", pytrace=False)
        if _contains_surrogates(decoded):
            pytest.fail("disposable path contains surrogate code points", pytrace=False)
        return decoded

    def cli_serialized(self, child_encoding: str | None = None) -> str:
        """Exact JSON string produced by Python CLI serialization under child_encoding."""
        if self.is_windows:
            return self.text
        encoding = codecs.lookup(child_encoding or sys.getfilesystemencoding()).name
        if encoding == "ascii":
            return self.raw.decode("ascii", "surrogateescape")
        return self.utf8()

    def resolve_existing(
        self,
        *,
        kind: str = "any",
        key_fn=real_key,
        path_fn=real_path,
        stat_fn=os.stat,
        samefile_fn=os.path.samefile,
        os_name: str | None = None,
    ) -> NativePath | None:
        """Resolve an existing filesystem object; return None when absent or unresolvable."""
        active_os = os.name if os_name is None else os_name
        if self.is_windows != (active_os == "nt"):
            return None
        if self.is_windows:
            try:
                key = key_fn(self.text)
                if key is None:
                    return None
                resolved = path_fn(self.text)
                if not isinstance(resolved, str) or not resolved or "\x00" in resolved or _contains_surrogates(resolved):
                    return None
                _ = stat_fn(self.text)
                st_real = stat_fn(resolved)
                if not samefile_fn(self.text, resolved):
                    return None
            except (OSError, RuntimeError, TypeError, ValueError):
                return None
            if not _matches_kind(st_real.st_mode, kind):
                return None
            return NativePath.from_parent(resolved, mode="nt")

        try:
            st = os.stat(self.raw)
            resolved_raw = os.path.realpath(self.raw)
            if not resolved_raw or b"\x00" in resolved_raw or os.path.islink(resolved_raw):
                return None
            st_real = os.stat(resolved_raw)
            if not os.path.samestat(st, st_real):
                return None
        except (OSError, RuntimeError, TypeError, ValueError):
            return None
        if not _matches_kind(st_real.st_mode, kind):
            return None
        return NativePath.from_parent(resolved_raw, mode="posix")

    def require_existing(self, label: str, *, kind: str = "any") -> NativePath:
        resolved = self.resolve_existing(kind=kind)
        if resolved is None:
            raise RegistrationRefused(f"direct manager {label} identity unavailable")
        return resolved

    def same_entry(self, other: Path | str | bytes | NativePath) -> bool:
        if self.is_windows != (os.name == "nt"):
            return False
        self_resolved = self.resolve_existing()
        if self_resolved is None:
            return False
        try:
            other_id = NativePath.from_parent(other, mode="nt" if self.is_windows else "posix")
        except (TypeError, ValueError):
            return False
        other_resolved = other_id.resolve_existing()
        if other_resolved is None:
            return False
        try:
            if self.is_windows:
                return (
                    os.path.samefile(self.text, other_id.text)
                    and real_key(self_resolved.text) == real_key(other_resolved.text)
                )
            return (
                os.path.samestat(os.stat(self.raw), os.stat(other_id.raw))
                and os.path.samestat(os.stat(self_resolved.raw), os.stat(other_resolved.raw))
            )
        except OSError:
            return False


def _matches_kind(mode: int, kind: str) -> bool:
    if kind == "dir":
        return stat.S_ISDIR(mode)
    if kind == "file":
        return stat.S_ISREG(mode)
    if kind == "any":
        return stat.S_ISREG(mode) or stat.S_ISDIR(mode)
    raise ValueError("unknown filesystem entry kind")


def verify_json_identity(expected: NativePath, claimed: object) -> bool:
    """Verify UTF-8/Unicode spelling at JSON boundary AND existing native same-file identity."""
    if type(claimed) is not str or not claimed or "\x00" in claimed or _contains_surrogates(claimed):
        return False
    if expected.is_windows:
        if ntpath.normcase(claimed) != ntpath.normcase(expected.utf8()):
            return False
        return expected.same_entry(claimed)
    if claimed != expected.utf8():
        return False
    try:
        claimed_raw = claimed.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return expected.same_entry(claimed_raw)


def read_json(raw: bytes | str):
    assert len(raw) <= MAX_FRAME, "response exceeds the test budget"
    try:
        return strict_loads(raw)
    except (ValueError, RecursionError):
        pytest.fail("invalid JSON response", pytrace=False)


def _is_link_or_reparse(info: object) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    mode = getattr(info, "st_mode", 0)
    attrs = getattr(info, "st_file_attributes", 0) or 0
    return stat.S_ISLNK(mode) or bool(attrs & reparse_flag)


class _FileOverBudget(ValueError):
    """The file exceeded the shared bound before or during reading."""


def _read_regular_bytes(path: Path | NativePath, *, filesystem, lstat_fn=None, fdopen_fn=None) -> bytes:
    """Admit one regular file and keep ownership of the descriptor until it is closed."""
    if isinstance(path, NativePath):
        if path.is_windows != (os.name == "nt"):
            raise RegistrationRefused("direct manager file identity unavailable")
        target = path.fs_target()
    else:
        target = path
    try:
        info = (filesystem.lstat if lstat_fn is None else lstat_fn)(target)
    except (OSError, ValueError):
        raise RegistrationRefused("direct manager file missing") from None
    if _is_link_or_reparse(info) or not stat.S_ISREG(info.st_mode):
        raise RegistrationRefused("direct manager file mismatch")
    if info.st_size > MAX_FRAME:
        raise _FileOverBudget
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = filesystem.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RegistrationRefused("direct manager file mismatch") from None
        raise RegistrationRefused("direct manager file missing") from None
    try:
        try:
            opened = filesystem.fstat(fd)
            if _is_link_or_reparse(opened) or not stat.S_ISREG(opened.st_mode):
                raise RegistrationRefused("direct manager file mismatch")
            if opened.st_size > MAX_FRAME:
                raise _FileOverBudget
            if os.name != "nt" and not os.path.samestat(info, opened):
                raise RegistrationRefused("direct manager file mismatch")
            wrap = filesystem.fdopen if fdopen_fn is None else fdopen_fn
            with wrap(fd, "rb", closefd=False) as handle:
                raw = handle.read(MAX_FRAME + 1)
        except OSError:
            raise RegistrationRefused("direct manager file unreadable") from None
    finally:
        os.close(fd)
    if len(raw) > MAX_FRAME:
        raise _FileOverBudget
    return raw


def read_regular_bytes(path: Path | NativePath, *, lstat_fn=None, fdopen_fn=None, filesystem=os) -> bytes:
    """Read required bytes or raise the direct manager refusal."""
    try:
        return _read_regular_bytes(path, filesystem=filesystem, lstat_fn=lstat_fn, fdopen_fn=fdopen_fn)
    except _FileOverBudget:
        raise RegistrationRefused("direct manager file exceeds the test budget") from None


def read_bounded_artifact(path: Path | NativePath, *, budget_message: str, filesystem=os) -> bytes:
    """Read optional bytes, with unavailable files empty and over-budget files fatal."""
    try:
        return _read_regular_bytes(path, filesystem=filesystem)
    except _FileOverBudget:
        pytest.fail(budget_message, pytrace=False)
    except RegistrationRefused:
        return b""


def capture_command(command, *, timeout, cwd=None, env=None, stdin=None):
    run_cwd = cwd.process_text() if isinstance(cwd, NativePath) else cwd
    run_args = [part.process_text() if isinstance(part, NativePath) else part for part in command]
    with TemporaryFile() as stdout, TemporaryFile() as stderr:
        try:
            result = subprocess.run(
                run_args,
                cwd=run_cwd,
                env=env,
                input=stdin,
                stdout=stdout,
                stderr=stderr,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            pytest.fail("disposable tool timed out", pytrace=False)
        except OSError:
            pytest.fail("disposable tool failed to start or complete", pytrace=False)
        stdout.seek(0)
        stderr.seek(0)
        result.stdout = stdout.read(MAX_FRAME + 1)
        result.stderr = stderr.read(MAX_FRAME + 1)
        return result


class CheckoutRuntime(EnvBuilder):
    """Build an isolated Python runtime bound to one verified checkout identity."""

    def __init__(self, checkout: Path | NativePath, *, flags=(), environment=None):
        super().__init__(symlinks=(os.name == "posix"), with_pip=False)
        self.checkout_id = NativePath.from_parent(checkout)
        self.checkout_id.require_existing("checkout", kind="dir")
        self.flags = tuple(flags)
        self.environment = environment
        self.root_id: NativePath | None = None
        self.command_id: NativePath | None = None
        self.command: str = ""

    def create(self, env_dir):
        guard_direct_only()
        self.root_id = NativePath.from_parent(env_dir)
        super().create(self.root_id.process_text())

    def post_setup(self, context):
        selected = getattr(context, "env_exec_cmd", context.env_exe)
        self.command_id = NativePath.from_parent(selected)
        self.command_id.require_existing("command", kind="file")
        self.command = self.command_id.process_text()
        purelib = self._query_purelib()
        literal = (
            ascii(self.checkout_id.text)
            if os.name == "nt"
            else "os.fsdecode(" + ascii(self.checkout_id.raw) + ")"
        )
        bootstrap = "import os, sys; sys.path.insert(0, " + literal + ")\n"
        purelib.child("checkout.pth").path.write_text(bootstrap, encoding="ascii")

    def _query_purelib(self) -> NativePath:
        code = (
            "import json, os, sysconfig; "
            "pure = sysconfig.get_path('purelib'); "
            "print(json.dumps(pure if os.name == 'nt' else os.fsencode(pure).hex()))"
        )
        result = capture_command(
            [self.command, "-I", *self.flags, "-c", code],
            env=self.environment,
            timeout=30,
        )
        assert result.returncode == 0, "isolated Python runtime metadata lookup failed"
        pure_val = read_json(result.stdout)
        resolved = NativePath.from_parent(
            pure_val if os.name == "nt" else bytes.fromhex(pure_val)
        )
        resolved.require_existing("purelib", kind="dir")
        return resolved

    def query_native_path(self, setup: str) -> NativePath:
        code = (
            "import json, os; " + setup + "; "
            "print(json.dumps(path if os.name == 'nt' else os.fsencode(path).hex()))"
        )
        result = capture_command(
            [self.command, "-I", *self.flags, "-c", code],
            env=self.environment,
            timeout=30,
        )
        assert result.returncode == 0, "isolated Python path lookup failed"
        value = read_json(result.stdout)
        return NativePath.from_parent(value if os.name == "nt" else bytes.fromhex(value))


def shipped_manager_schemas() -> dict[str, dict]:
    """Load the reviewed manager input schemas from the shipped contract snapshot."""
    raw = read_regular_bytes(CONTRACT_SNAPSHOT)
    try:
        document = strict_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RegistrationRefused("shipped manager contract unreadable") from exc
    tools = document.get("tools") if type(document) is dict else None
    if type(tools) is not list or len(tools) != len(TOOLS):
        raise RegistrationRefused("shipped manager contract invalid")
    schemas: dict[str, dict] = {}
    for item in tools:
        if type(item) is not dict:
            raise RegistrationRefused("shipped manager contract invalid")
        name = item.get("name")
        schema = item.get("inputSchema")
        if type(name) is not str or name in schemas or name not in TOOLS or type(schema) is not dict:
            raise RegistrationRefused("shipped manager contract invalid")
        schemas[name] = schema
    if set(schemas) != TOOLS:
        raise RegistrationRefused("shipped manager contract invalid")
    return schemas


def shipped_manager_actions(
    *,
    expected_schemas: Mapping[str, dict] | None = None,
    policy_actions: frozenset[str] | set[str] = ACTIONS,
) -> tuple[str, ...]:
    """Derive the canonical manager action order from the shipped MCP schema, verified against ACTIONS."""
    from aegis_mcp.manager import TOOL_DEFINITIONS

    schemas = shipped_manager_schemas() if expected_schemas is None else dict(expected_schemas)
    scan_schema = schemas.get("aegis_scan")
    props = scan_schema.get("properties") if type(scan_schema) is dict else None
    action_prop = props.get("action") if type(props) is dict else None
    contract_enum = action_prop.get("enum") if type(action_prop) is dict else None
    product_tools = [
        item for item in TOOL_DEFINITIONS if type(item) is dict and item.get("name") == "aegis_scan"
    ]
    product_schema = product_tools[0].get("inputSchema") if len(product_tools) == 1 else None
    product_props = product_schema.get("properties") if type(product_schema) is dict else None
    product_action = product_props.get("action") if type(product_props) is dict else None
    product_enum = product_action.get("enum") if type(product_action) is dict else None
    if (
        type(contract_enum) is not list
        or type(product_enum) is not list
        or not isinstance(policy_actions, (set, frozenset))
        or not all(type(name) is str and bool(name) for name in contract_enum)
        or contract_enum != product_enum
        or len(product_enum) != len(policy_actions)
        or len(set(product_enum)) != len(product_enum)
        or set(product_enum) != set(policy_actions)
    ):
        raise RegistrationRefused("shipped manager action contract invalid")
    return tuple(product_enum)


def verify_advertised_tool_schemas(
    advertised: object,
    expected_schemas: Mapping[str, dict] | None = None,
) -> dict[str, dict]:
    """Verify every advertised manager tool and its exact inputSchema against the shipped contract."""
    contract = shipped_manager_schemas() if expected_schemas is None else dict(expected_schemas)
    if type(advertised) is not list or len(advertised) != len(contract):
        raise RegistrationRefused("direct manager tool schema mismatch")
    verified: dict[str, dict] = {}
    for entry in advertised:
        if type(entry) is not dict:
            raise RegistrationRefused("direct manager tool schema mismatch")
        name = entry.get("name")
        schema = entry.get("inputSchema")
        if (
            type(name) is not str
            or name in verified
            or name not in contract
            or type(schema) is not dict
            or schema != contract[name]
        ):
            raise RegistrationRefused("direct manager tool schema mismatch")
        verified[name] = schema
    if set(verified) != set(contract):
        raise RegistrationRefused("direct manager tool schema mismatch")
    return verified


class StdioClient:
    def __init__(self, process):
        self.process = process
        self.responses: Queue[bytes | None] = Queue()
        self.reader = Thread(target=self.read_responses, daemon=True)
        self.reader.start()
        self.request_id = 0
        self.registration_fingerprint = None
        self.instructions: str | None = None
        self.schemas_verified = False

    def read_responses(self):
        for _ in range(4096):
            try:
                line = self.process.stdout.readline(MAX_FRAME + 1)
            except (OSError, ValueError):
                break
            if not line.endswith(b"\n") or len(line) > MAX_FRAME:
                break
            self.responses.put(line)
        self.responses.put(None)

    def send(self, frame: dict) -> None:
        try:
            self.process.stdin.write((json.dumps(frame) + "\n").encode("ascii"))
            self.process.stdin.flush()
        except OSError:
            if not self.schemas_verified:
                raise RegistrationRefused("direct manager handshake closed early") from None
            pytest.fail("stdio request write failed", pytrace=False)

    def request(self, method: str, **params):
        self.request_id += 1
        self.send({"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params})
        deadline = monotonic() + 30
        while monotonic() < deadline:
            try:
                line = self.responses.get(timeout=max(0, deadline - monotonic()))
            except Empty:
                if not self.schemas_verified:
                    raise RegistrationRefused("direct manager handshake timed out") from None
                pytest.fail("stdio response deadline elapsed", pytrace=False)
            if line is None:
                if not self.schemas_verified:
                    raise RegistrationRefused("direct manager handshake closed early")
                pytest.fail("stdio response unavailable or exceeds the test budget", pytrace=False)
            response = read_json(line)
            if type(response) is not dict:
                raise RegistrationRefused("direct manager response invalid")
            if "id" in response and "method" not in response:
                if response["id"] != self.request_id or "result" not in response:
                    if not self.schemas_verified:
                        raise RegistrationRefused("direct manager handshake failed")
                    pytest.fail("unexpected stdio response to " + method, pytrace=False)
                return response["result"]
        if not self.schemas_verified:
            raise RegistrationRefused("direct manager handshake timed out")
        pytest.fail("stdio response deadline elapsed", pytrace=False)

    def call(self, name: str, arguments: dict, *, refused: bool = False):
        guard_direct_only()
        if not self.schemas_verified:
            raise RegistrationRefused("direct manager tool schemas unverified")
        if self.registration_fingerprint is not None:
            raise RegistrationRefused("direct manager cannot carry a registration fingerprint")
        result = self.request("tools/call", name=name, arguments=arguments)
        assert bool(result.get("isError")) is refused, "unexpected manager tool error state"
        return read_json(result["content"][0]["text"])


def host_environment() -> dict[str, str]:
    return {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(("AEGIS_", "CODEX_", "OPENAI_", "ANTHROPIC_"))
    }


def matching_launcher_serialized(
    command_id: NativePath,
    claimed: str,
    child_encoding: str | None,
) -> bool:
    if claimed == command_id.cli_serialized(child_encoding):
        return True
    if sys.platform == "darwin" and not command_id.is_windows:
        try:
            raw = (
                claimed.encode("ascii", "surrogateescape")
                if codecs.lookup(child_encoding or sys.getfilesystemencoding()).name == "ascii"
                else claimed.encode("utf-8")
            )
        except UnicodeEncodeError:
            return False
        return command_id.same_entry(raw)
    return False


def bind_owned_config(
    config_path: Path | NativePath,
    command_path: Path | NativePath,
    entry: dict,
    *,
    child_encoding: str | None = None,
) -> tuple[dict, NativePath, NativePath]:
    """Verify CLI proposal serialization against existing parent-owned native identities."""
    config_id = NativePath.from_parent(config_path)
    command_id = NativePath.from_parent(command_path)
    command_id.require_existing("command", kind="file")
    config_id.require_existing("config", kind="file")
    if type(entry) is not dict or set(entry) != {"command", "args", "env"}:
        raise RegistrationRefused("CLI manager registration mismatch")
    claimed_command = entry.get("command")
    args = entry.get("args")
    env = entry.get("env")
    if (
        type(claimed_command) is not str
        or not matching_launcher_serialized(command_id, claimed_command, child_encoding)
        or type(args) is not list
        or args != ["-I", "-m", "aegis_mcp"]
        or type(env) is not dict
        or set(env) != {ENV_MANAGER_CONFIG, ENV_MANAGER_CONFIG_SHA256}
    ):
        raise RegistrationRefused("CLI manager registration mismatch")
    claimed_config = env.get(ENV_MANAGER_CONFIG)
    pinned = env.get(ENV_MANAGER_CONFIG_SHA256)
    if (
        type(claimed_config) is not str
        or claimed_config != config_id.cli_serialized(child_encoding)
        or type(pinned) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", pinned)
    ):
        raise RegistrationRefused("CLI manager registration mismatch")
    payload = read_regular_bytes(config_id)
    if hashlib.sha256(payload).hexdigest() != pinned or not config_id.same_entry(config_id.fs_target()):
        raise RegistrationRefused("CLI manager registration mismatch")
    bound_env = {ENV_MANAGER_CONFIG: config_id.process_text(), ENV_MANAGER_CONFIG_SHA256: pinned}
    bound = {"command": command_id.process_text(), "args": list(args), "env": bound_env}
    return bound, config_id, command_id


@dataclass(frozen=True)
class ManagerHost:
    home_id: NativePath
    sessions_id: NativePath
    entry: dict = field(repr=False)
    environment: dict = field(repr=False)
    config_id: NativePath | None = None
    command_id: NativePath | None = None
    expected_args: tuple[str, ...] = ("-I", "-m", "aegis_mcp")

    @property
    def home(self) -> Path:
        return self.home_id.path

    def json_entry(self) -> dict:
        command = self.command_id.utf8() if self.command_id is not None else self.entry["command"]
        config_utf8 = (
            self.config_id.utf8()
            if self.config_id is not None
            else self.entry["env"].get(ENV_MANAGER_CONFIG)
        )
        env = {
            key: (config_utf8 if key == ENV_MANAGER_CONFIG and config_utf8 is not None else value)
            for key, value in self.entry["env"].items()
        }
        return {"command": command, "args": list(self.entry["args"]), "env": env}


def build_direct_environment(
    parent_env: Mapping[str, str],
    entry_env: Mapping[str, str],
    *,
    is_windows: bool,
) -> dict[str, str]:
    """Validate and merge parent-owned base env with exact manager config bindings."""
    if not isinstance(parent_env, Mapping) or not isinstance(entry_env, Mapping):
        raise RegistrationRefused("direct manager environment invalid")
    if set(entry_env) != {ENV_MANAGER_CONFIG, ENV_MANAGER_CONFIG_SHA256}:
        raise RegistrationRefused("direct manager environment mismatch")
    merged: dict[str, str] = {}
    seen_upper: dict[str, str] = {}
    for key, value in parent_env.items():
        if type(key) is not str or type(value) is not str or not key or "\x00" in key or "\x00" in value:
            raise RegistrationRefused("direct manager environment invalid")
        if key.upper().startswith("AEGIS_"):
            raise RegistrationRefused("direct manager environment mismatch")
        if is_windows:
            prev = seen_upper.get(key.upper())
            if prev is not None and prev != key:
                merged.pop(prev, None)
            seen_upper[key.upper()] = key
        merged[key] = value
    for key, value in entry_env.items():
        if type(key) is not str or type(value) is not str or not value or "\x00" in key or "\x00" in value:
            raise RegistrationRefused("direct manager environment invalid")
        if is_windows:
            prev = seen_upper.get(key.upper())
            if prev is not None and prev != key:
                merged.pop(prev, None)
            seen_upper[key.upper()] = key
        merged[key] = value
    return merged


def prepare_direct_launch(
    host: ManagerHost,
    session_cwd: NativePath,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[list[str], dict[str, str], str]:
    """Verify exact command, args, env, cwd, and config digest before spawning direct stdio."""
    guard_direct_only(environ=environ)
    if host.command_id is None or host.config_id is None:
        raise RegistrationRefused("direct manager launch identity missing")
    host.command_id.require_existing("command", kind="file")
    host.config_id.require_existing("config", kind="file")
    if not isinstance(session_cwd, NativePath):
        raise RegistrationRefused("direct manager cwd identity unavailable")
    session_cwd.require_existing("cwd", kind="dir")

    entry = host.entry
    if type(entry) is not dict or set(entry) != {"command", "args", "env"}:
        raise RegistrationRefused("direct manager launch mismatch")
    command_text = host.command_id.process_text()
    if entry.get("command") != command_text or not host.command_id.same_entry(command_text):
        raise RegistrationRefused("direct manager command mismatch")

    args = entry.get("args")
    if (
        type(args) is not list
        or len(args) < 3
        or not all(type(part) is str and bool(part) and "\x00" not in part for part in args)
        or tuple(args) != tuple(host.expected_args)
        or args[0] != "-I"
        or args[-2:] != ["-m", "aegis_mcp"]
    ):
        raise RegistrationRefused("direct manager args mismatch")

    entry_env = entry.get("env")
    if type(entry_env) is not dict or set(entry_env) != {ENV_MANAGER_CONFIG, ENV_MANAGER_CONFIG_SHA256}:
        raise RegistrationRefused("direct manager environment mismatch")
    spelled = entry_env.get(ENV_MANAGER_CONFIG)
    pinned = entry_env.get(ENV_MANAGER_CONFIG_SHA256)
    if (
        type(spelled) is not str
        or spelled != host.config_id.process_text()
        or type(pinned) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", pinned)
    ):
        raise RegistrationRefused("direct manager config mismatch")
    payload = read_regular_bytes(host.config_id)
    if hashlib.sha256(payload).hexdigest() != pinned or not host.config_id.same_entry(spelled):
        raise RegistrationRefused("direct manager config digest mismatch")

    launch_env = build_direct_environment(
        host.environment,
        entry_env,
        is_windows=host.command_id.is_windows,
    )
    cwd_text = session_cwd.process_text()
    if not session_cwd.same_entry(cwd_text):
        raise RegistrationRefused("direct manager cwd identity unavailable")
    return [command_text, *args], launch_env, cwd_text


def discover_wire(
    client: StdioClient,
    *,
    expected_schemas: Mapping[str, dict] | None = None,
) -> str:
    """Confirm server identity, standing instructions, and each shipped tool inputSchema."""
    init = client.request(
        "initialize",
        protocolVersion="2024-11-05",
        clientInfo={"name": CLIENT, "version": "1"},
        capabilities={},
    )
    if (
        type(init) is not dict
        or type(init.get("serverInfo")) is not dict
        or init["serverInfo"].get("name") != "aegis-manager-mcp"
        or type(init.get("instructions")) is not str
        or not init["instructions"]
    ):
        raise RegistrationRefused("direct manager initialize mismatch")
    client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    listed_reply = client.request("tools/list")
    if type(listed_reply) is not dict:
        raise RegistrationRefused("direct manager tool schema mismatch")
    verify_advertised_tool_schemas(listed_reply.get("tools"), expected_schemas)
    client.schemas_verified = True
    return init["instructions"]


def finish_stdio_process(
    process,
    reader: Thread | None,
    *,
    had_error: bool,
    timeout: float = 5.0,
) -> None:
    """Bound process/reader cleanup, preserve the first refusal, and surface bad exit otherwise."""
    teardown_problem: str | None = None
    stdin = getattr(process, "stdin", None)
    if stdin is not None:
        try:
            stdin.close()
        except (OSError, BufferError, ValueError):
            teardown_problem = "direct manager stdin close failed"

    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        teardown_problem = teardown_problem or "direct manager process teardown timed out"
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            teardown_problem = "direct manager process did not terminate after kill"
        except OSError:
            teardown_problem = teardown_problem or "direct manager process wait failed"
    except OSError:
        teardown_problem = teardown_problem or "direct manager process wait failed"

    stdout = getattr(process, "stdout", None)
    if reader is not None:
        reader.join(timeout=timeout)
        if reader.is_alive():
            if stdout is not None:
                try:
                    stdout.close()
                except (OSError, BufferError, ValueError):
                    pass
            reader.join(timeout=min(1.0, timeout))
            if reader.is_alive():
                teardown_problem = teardown_problem or "direct manager reader teardown timed out"
    if stdout is not None:
        try:
            stdout.close()
        except (OSError, BufferError, ValueError):
            teardown_problem = teardown_problem or "direct manager stdout close failed"

    if teardown_problem is None and process.returncode != 0:
        teardown_problem = "direct manager process exited unsuccessfully"

    if not had_error and teardown_problem is not None:
        raise RegistrationRefused(teardown_problem)


@contextmanager
def connect(
    host: ManagerHost,
    *,
    session_cwd: NativePath | None = None,
    popen=subprocess.Popen,
    teardown_timeout: float = 5.0,
    expected_schemas: Mapping[str, dict] | None = None,
    environ: Mapping[str, str] | None = None,
):
    guard_direct_only(environ=environ)
    if session_cwd is None:
        host.sessions_id.require_existing("sessions", kind="dir")
        session_root = host.sessions_id.child("conn-" + uuid.uuid4().hex)
        session_root.mkdir(mode=0o700)
        active_cwd = session_root.child("cwd")
        active_cwd.mkdir(mode=0o700)
    else:
        active_cwd = session_cwd

    command, env, cwd_text = prepare_direct_launch(host, active_cwd, environ=environ)
    try:
        process = popen(
            command,
            env=env,
            cwd=cwd_text,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        raise RegistrationRefused("direct manager launch failed") from None
    client = StdioClient(process)
    had_error = False
    try:
        client.instructions = discover_wire(client, expected_schemas=expected_schemas)
        yield client
    except BaseException:
        had_error = True
        raise
    finally:
        finish_stdio_process(
            process,
            client.reader,
            had_error=had_error,
            timeout=teardown_timeout,
        )


def check_step_bounds(
    result: subprocess.CompletedProcess | None,
    operation: str,
) -> subprocess.CompletedProcess:
    if result is None or result.returncode is None:
        pytest.fail("disposable Git SSH capability failed: timeout (" + operation + ")", pytrace=False)
    if len(result.stdout or b"") > MAX_FRAME or len(result.stderr or b"") > MAX_FRAME:
        pytest.fail("disposable Git SSH capability response exceeds the test budget", pytrace=False)
    if result.returncode < 0:
        pytest.fail("disposable Git SSH capability failed: interrupted (" + operation + ")", pytrace=False)
    return result


def signing_result(result: subprocess.CompletedProcess | None, operation: str) -> None:
    checked = check_step_bounds(result, operation)
    if checked.returncode != 0:
        pytest.fail("disposable Git SSH capability failed: " + operation, pytrace=False)


def require_product_owner_verification(result: subprocess.CompletedProcess | None) -> None:
    """Require product Git log verification to report G and exact single owner principal."""
    checked = check_step_bounds(result, "verify commit")
    if checked.returncode != 0:
        pytest.fail("disposable Git SSH capability failed: verify commit", pytrace=False)
    if (checked.stdout or b"").splitlines() != [b"G", b"owner"]:
        pytest.fail("disposable Git SSH capability failed: product owner verification", pytrace=False)


@dataclass(frozen=True)
class SshEvidence:
    sign: subprocess.CompletedProcess | None
    principals: subprocess.CompletedProcess | None = None
    verify: subprocess.CompletedProcess | None = None
    signature_ready: bool = False
    signature_armor: bool = False


def require_ssh_capability(evidence: SshEvidence) -> None:
    """Require complete disposable signing, owner lookup, and independent verification."""
    sign = check_step_bounds(evidence.sign, "sign commit")
    if sign.returncode != 0 or not evidence.signature_ready or not evidence.signature_armor:
        pytest.fail("disposable Git SSH capability failed: sign commit", pytrace=False)
    principals = check_step_bounds(evidence.principals, "owner lookup")
    if principals.returncode != 0:
        pytest.fail("disposable Git SSH capability failed: owner lookup", pytrace=False)
    owners = (principals.stdout or b"").splitlines()
    if [line.strip() for line in owners if line.strip()] != [b"owner"] or len(owners) != 1:
        pytest.fail("disposable Git SSH capability failed: wrong owner", pytrace=False)
    verify = check_step_bounds(evidence.verify, "verify signature")
    if verify.returncode != 0:
        pytest.fail("disposable Git SSH capability failed: verify signature", pytrace=False)


def run_tool(command, args, cwd: Path | NativePath, environment: dict):
    return capture_command([command, *args], cwd=cwd, env={**environment, "LC_ALL": "C"}, timeout=15)


@dataclass(frozen=True)
class SigningTools:
    git: str
    ssh: str
    key_id: NativePath
    signers_id: NativePath
    environment: dict = field(repr=False)

    @property
    def key(self) -> Path:
        return self.key_id.path

    @property
    def signers(self) -> Path:
        return self.signers_id.path

    def git_result(self, root: Path | NativePath, *args):
        return run_tool(
            self.git,
            ("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", *args),
            root,
            self.environment,
        )

    def git_text(self, root: Path | NativePath, *args) -> str:
        result = self.git_result(root, *args)
        assert result.returncode == 0 and len(result.stdout) <= MAX_FRAME, "disposable Git command failed"
        return result.stdout.decode("ascii").strip()

    def sign(self, root: Path | NativePath, message: str):
        return self.git_result(
            root,
            "-c",
            "gpg.format=ssh",
            "-c",
            "gpg.ssh.program=" + self.ssh,
            "-c",
            "user.signingkey=" + self.key_id.process_text(),
            "commit",
            "--allow-empty",
            "--no-verify",
            "-S",
            "-qm",
            message,
        )


def signing_tools(
    root: Path | NativePath,
    environment: dict,
    *,
    release: bool = False,
) -> SigningTools:
    guard_direct_only()
    root_id = NativePath.from_parent(root)
    root_id.require_existing("signing root", kind="dir")
    search = environment.get("PATH", os.defpath)
    extensions = environment.get("PATHEXT")
    fence = root_id.path
    git = pathlookup.which("git", path=search, outside=fence, fence_program=True, pathext=extensions)
    ssh = pathlookup.which("ssh-keygen", path=search, outside=fence, pathext=extensions)
    if git is None or ssh is None:
        if release:
            pytest.fail("disposable Git SSH capability failed: git or ssh-keygen missing", pytrace=False)
        pytest.skip("disposable Git SSH capability unavailable: git or ssh-keygen missing")
    return SigningTools(git, ssh, root_id.child("owner-key"), root_id.child("trusted-signers"), environment)


def signing_environment(home: Path | NativePath, source: dict) -> dict:
    home_id = NativePath.from_parent(home)
    home_id.mkdir(mode=0o700)
    empty_config = home_id.child("gitconfig")
    empty_config.path.write_text("", encoding="ascii")
    inherited = {
        key: value
        for key, value in source.items()
        if not key.upper().startswith(("GIT_", "AEGIS_"))
        and key.upper() not in {"HOME", "USERPROFILE", "XDG_CONFIG_HOME"}
    }
    spelled = home_id.process_text()
    return {
        **inherited,
        "HOME": spelled,
        "USERPROFILE": spelled,
        "XDG_CONFIG_HOME": spelled,
        "GIT_CONFIG_GLOBAL": empty_config.process_text(),
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def verify_probe_commit(runtime: CheckoutRuntime, tools: SigningTools, control: NativePath):
    program = """\
import sys
from aegis_core import gitsafe, pathlookup

control, git, ssh, signers = sys.argv[1:]
if gitsafe.git_executable(cwd=control) != git or pathlookup.which("ssh-keygen", outside=control) != ssh:
    raise SystemExit("signing tools differ from product verification")
with gitsafe.scrubbed():
    result = gitsafe.run(
        [
            "-c", "gpg.format=ssh",
            "-c", "gpg.ssh.program=" + ssh,
            "-c", "gpg.ssh.allowedSignersFile=" + signers,
            "log", "-1", "--format=%G?%n%GS",
        ],
        control,
        timeout=5,
    )
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
raise SystemExit(result.returncode)
"""
    return capture_command(
        [
            runtime.command_id,
            "-I",
            *runtime.flags,
            "-c",
            program,
            control,
            tools.git,
            tools.ssh,
            tools.signers_id,
        ],
        cwd=control,
        env=tools.environment,
        timeout=15,
    )


def read_signature(path: NativePath) -> bytes:
    return read_bounded_artifact(
        path,
        budget_message="disposable Git SSH capability response exceeds the test budget",
    )


def probe_git_ssh(tools: SigningTools, control: Path | NativePath, runtime: CheckoutRuntime) -> None:
    control_id = NativePath.from_parent(control)
    control_id.require_existing("control repository", kind="dir")
    signing_result(tools.git_result(control_id, "--version"), "read Git version")
    generated = run_tool(
        tools.ssh,
        ("-q", "-t", "ed25519", "-N", "", "-f", tools.key_id.process_text()),
        control_id,
        tools.environment,
    )
    signing_result(generated, "generate ed25519 key")
    private_path = tools.key_id.path
    pub_path = Path(tools.key_id.process_text() + ".pub")
    if not private_path.is_file() or not pub_path.is_file():
        pytest.fail("disposable Git SSH capability failed: generate ed25519 key", pytrace=False)
    public = read_bounded_artifact(
        pub_path,
        budget_message="disposable Git SSH capability response exceeds the test budget",
    )
    if not public.strip():
        pytest.fail("disposable Git SSH capability failed: generate ed25519 key", pytrace=False)
    tools.signers_id.path.write_bytes(b"owner " + public)
    if os.name == "posix":
        tools.signers_id.path.chmod(0o600)

    message = b"signing capability probe\n"
    message_id = control_id.child("capability-message")
    signature_id = control_id.child("capability-message.sig")
    message_id.path.write_bytes(message)
    signed = run_tool(
        tools.ssh,
        ("-Y", "sign", "-f", tools.key_id.process_text(), "-n", "git", message_id.process_text()),
        control_id,
        tools.environment,
    )
    signature = read_signature(signature_id)
    principals = None
    verified = None
    if signed.returncode == 0 and signature:
        principals = run_tool(
            tools.ssh,
            ("-Y", "find-principals", "-s", signature_id.process_text(), "-f", tools.signers_id.process_text()),
            control_id,
            tools.environment,
        )
        verified = capture_command(
            [
                tools.ssh,
                "-Y",
                "verify",
                "-f",
                tools.signers_id.process_text(),
                "-I",
                "owner",
                "-n",
                "git",
                "-s",
                signature_id.process_text(),
            ],
            cwd=control_id,
            env={**tools.environment, "LC_ALL": "C"},
            timeout=15,
            stdin=message,
        )
    require_ssh_capability(
        SshEvidence(
            sign=signed,
            principals=principals,
            verify=verified,
            signature_ready=bool(signature),
            signature_armor=b"-----BEGIN SSH SIGNATURE-----" in signature,
        )
    )
    signing_result(tools.sign(control_id, "signing capability probe"), "sign commit")
    verified_product = verify_probe_commit(runtime, tools, control_id)
    require_product_owner_verification(verified_product)


@pytest.fixture(scope="session")
def checkout_runtime(tmp_path_factory):
    guard_direct_only()
    runtime = CheckoutRuntime(REPO)
    runtime.create(tmp_path_factory.mktemp("manager-runtime").resolve())
    return runtime


def disposable_host(
    root: Path | NativePath,
    registration: dict,
    runtime: CheckoutRuntime,
    environment: dict,
    config_path: Path | NativePath,
    *,
    child_encoding: str | None = None,
    adapter: str = "direct-wire",
    requested: object = None,
    environ: Mapping[str, str] | None = None,
) -> ManagerHost:
    guard_direct_only(adapter=adapter, requested=requested, environ=environ)
    root_id = NativePath.from_parent(root)
    root_id.require_existing("host root", kind="dir")
    if type(registration) is not dict or set(registration) != {SERVER}:
        raise RegistrationRefused("CLI manager registration mismatch")
    bound_raw, config_id, command_id = bind_owned_config(
        config_path,
        runtime.command_id,
        registration[SERVER],
        child_encoding=child_encoding,
    )
    expected_args = (bound_raw["args"][0], *runtime.flags, *bound_raw["args"][1:])
    entry = dict(bound_raw, args=list(expected_args))
    host_home = root_id.child("disposable-host")
    host_home.mkdir(mode=0o700)
    sessions = root_id.child("disposable-sessions")
    sessions.mkdir(mode=0o700)
    return ManagerHost(
        host_home,
        sessions,
        entry,
        dict(environment),
        config_id=config_id,
        command_id=command_id,
        expected_args=expected_args,
    )


class WorkspaceCLI:
    """Disposable workspace CLI bound to one runtime and one native config path."""

    def __init__(self, runtime: CheckoutRuntime, config: Path | NativePath, environment: dict):
        self.runtime = runtime
        self.config_id = NativePath.from_parent(config)
        self.environment = dict(environment)

    @property
    def config(self) -> Path:
        return self.config_id.path

    @property
    def parent_id(self) -> NativePath:
        if self.config_id.is_windows:
            return NativePath.from_parent(self.config_id.path.parent, mode="nt")
        parent_raw = os.path.dirname(self.config_id.raw)
        return NativePath.from_parent(parent_raw, mode="posix")

    def call(self, operation: str, *arguments):
        guard_direct_only()
        self.runtime.command_id.require_existing("command", kind="file")
        self.parent_id.require_existing("cwd", kind="dir")
        result = capture_command(
            [
                self.runtime.command_id,
                "-I",
                *self.runtime.flags,
                "-m",
                "aegis_cli",
                "workspace",
                operation,
                "--config",
                self.config_id,
                "--json",
                *arguments,
            ],
            cwd=self.parent_id,
            env=self.environment,
            timeout=30,
        )
        assert result.returncode == 0, "disposable workspace CLI exited unsuccessfully"
        return read_json(result.stdout)

    def status(self):
        return self.call("status")


def assert_direct_connection(client: StdioClient) -> None:
    assert client.schemas_verified is True
    assert client.registration_fingerprint is None


def make_non_ascii_child(parent: NativePath, label: str, *, release: bool = False) -> NativePath:
    """Create a valid non-ASCII directory under the host's observed native encoding."""
    try:
        target = parent.child(label)
        target.mkdir(mode=0o700)
    except (UnicodeEncodeError, OSError, ValueError):
        if release:
            pytest.fail("release host cannot create valid non-ASCII path under native encoding", pytrace=False)
        pytest.skip("host native encoding or filesystem cannot create non-ASCII filenames")
    return target
