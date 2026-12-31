# SPDX-License-Identifier: Apache-2.0
"""Shared stdio transport of the owner-launched team connections, one configured endpoint per process."""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
from datetime import datetime, timezone
import json
import os
import sys

from aegis_core import team_profile
from aegis_core._version import __version__
from aegis_core.primitives import strict_loads
from aegis_core.team_mailbox_primitives import MailboxRefusal, fields, render_mailbox_refusal, require

from . import server
from .stdio_reader import FrameError, input_stream, read_frame

__all__ = ["answer", "launch_parser", "run", "serve", "tool_line"]

MAX_FRAME_BYTES = 262144


def _line(message):
    return (json.dumps(message, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _error(identifier, code, message):
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


def _tool_result(identifier, value, failed=False):
    text = value if type(value) is str else json.dumps(value, sort_keys=True, allow_nan=False)
    result = {"content": [{"type": "text", "text": text}]}
    if failed:
        result["isError"] = True
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def tool_line(identifier, value):
    """The exact response bytes, for services that size a page before it is sent."""
    return _line(_tool_result(identifier, value))


def _refused(error):
    """A typed refusal's own fixed fields; anything else gets a fixed answer without its text."""
    if callable(getattr(error, "as_dict", None)):
        return error.as_dict()
    return MailboxRefusal("io" if isinstance(error, OSError) else "invalid_record").as_dict()


def _call(connection, identifier, params):
    name = params.get("name") if type(params) is dict else None
    if type(name) is not str or name not in connection.tools:
        # One answer for an unknown tool and for another role's tool.
        return _error(identifier, -32602, "Unknown tool.")
    (_reads, _text, properties, required), run_tool = connection.tools[name]
    arguments = params.get("arguments", {})
    try:
        fields(arguments, set(required), set(properties))
        with redirect_stdout(sys.stderr):
            return _tool_result(identifier, run_tool(arguments, lambda page: tool_line(identifier, page)))
    except MailboxRefusal as error:
        return _tool_result(identifier, render_mailbox_refusal(error, record=True), True)
    except (ValueError, OSError, RecursionError) as error:
        return _tool_result(identifier, _refused(error), True)
    except Exception as error:
        # A defect. The session keeps its other tools, and the peer gets no detail of it.
        print("internal error in " + name + ": " + type(error).__name__, file=sys.stderr, flush=True)
        return _error(identifier, -32603, "Internal error")


def _definitions(tools):
    return [{"name": name, "description": text, "annotations": {"readOnlyHint": reads},
             "inputSchema": {"type": "object", "properties": properties, "required": required,
                             "additionalProperties": False}}
            for name, ((reads, text, properties, required), _run) in tools.items()]


def answer(connection, request):
    """One response, or None for a notification, which never runs a tool."""
    identifier = request.get("id") if type(request) is dict else None
    if (type(request) is not dict or request.get("jsonrpc") != "2.0" or type(request.get("method")) is not str
            or type(identifier) not in (str, int, type(None))):
        return _error(identifier if type(identifier) in (str, int) else None, -32600, "Invalid Request")
    if "id" not in request:
        return None
    method, params = request["method"], request.get("params", {})
    if method == "tools/call":
        return _call(connection, identifier, params)
    if method == "initialize":
        version = params.get("protocolVersion") if type(params) is dict else None
        result = {"protocolVersion": server.negotiate_protocol(version), "capabilities": {"tools": {}},
                  "serverInfo": {"name": "aegis-mcp-team", "version": __version__},
                  "instructions": connection.instructions}
    elif method == "tools/list":
        result = {"tools": _definitions(connection.tools)}
    elif method == "ping":
        result = {}
    else:
        return _error(identifier, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def _write(stream, message):
    """Unbuffered, so nothing is left for Python's final flush after the peer has gone."""
    view = memoryview(_line(message))
    while view:
        view = view[stream.write(view):]


def serve(connection, stdin, stdout):
    """Answer frames until the input ends. ``delivered`` runs only after the whole response was written."""
    stream = input_stream(stdin)
    while True:
        try:
            line = read_frame(stream, MAX_FRAME_BYTES)
        except FrameError as error:
            _write(stdout, _error(None, -32700, "Parse error"))
            if error.terminal:
                return
            continue
        if line is None:
            return
        if not line.strip():
            continue
        connection.begin()
        try:
            request = strict_loads(line)
        except (ValueError, RecursionError):
            response = _error(None, -32700, "Parse error")
        else:
            response = answer(connection, request)
        if response is not None:
            _write(stdout, response)
            connection.delivered()


def _hosts(workspace):
    """Host labels are settings of the team profile. A call that needs an observation port is refused."""
    try:
        names = team_profile.load(workspace)["profile"]["model_settings"]["hosts"]
    except (team_profile.ProfileError, OSError):
        raise MailboxRefusal("invalid_profile") from None
    require(bool(names), reason="unknown_host")
    # MAILBOX-HOST-PORTS-CLI-ENABLE wires the observation ports.
    return {name: object() for name in names}


def launch_parser(prog, description):
    parser = argparse.ArgumentParser(prog=prog, description=description, allow_abbrev=False)
    for flag, text in (("--root", "Absolute path of the mailbox"),
                       ("--workspace", "Absolute path of the repository with the team profile"),
                       ("--endpoint", "Endpoint in the mailbox manifest"), ("--host", "Host label of its binding"),
                       ("--session", "Session of its binding")):
        parser.add_argument(flag, required=True, help=text)
    parser.add_argument("--generation", required=True, type=int, help="Generation of its binding")
    return parser


def run(parser, open_connection, argv=None):
    """Open one connection from its launch arguments and serve it; a refused launch prints one line."""
    args = parser.parse_args(argv)
    if not os.path.isdir(args.workspace):
        # Without this check the built-in profile would answer for a folder that is not there.
        parser.error("--workspace must name an existing folder")
    server.harden_process()
    connection = None
    try:
        binding = (args.root, args.endpoint, args.host, args.session, args.generation)
        connection = open_connection(args, binding, clock=lambda: datetime.now(timezone.utc),
                                     hosts=_hosts(args.workspace))
        # Under "python -u" the buffer is already the unbuffered stream.
        serve(connection, sys.stdin, getattr(sys.stdout.buffer, "raw", sys.stdout.buffer))
        return 0
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    except (ValueError, OSError) as error:
        print(parser.prog + ": " + json.dumps(_refused(error), sort_keys=True), file=sys.stderr)
        return 1
    finally:
        if connection is not None:
            connection.close()
