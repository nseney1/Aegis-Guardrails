# Manager registration

The `aegis_cli.manager_registration` module prepares an offline candidate for the
separate `aegis-manager` MCP entry. A candidate describes where the supplied entry
would go and carries the state `unverified` and the label
`aegis-manager: proposed (unverified)`.

## Host and placement

Pass `HostScope(host, scope, home, project)` with absolute paths for the supplied
host home and project. Preview computes the target from those paths. The
directories and configuration files can be absent.

| Host ID | Scope | Candidate path and entry |
| --- | --- | --- |
| `claude-code` | `project` | `<project>/.mcp.json`, `mcpServers.aegis-manager` |
| `claude-code` | `local` | `<home>/.claude.json`, `projects[<project>].mcpServers.aegis-manager` |
| `claude-code` | `user` | `<home>/.claude.json`, `mcpServers.aegis-manager` |
| `codex-cli` | `project` | `<project>/.codex/config.toml`, `mcp_servers.aegis-manager` |
| `codex-cli` | `user` | `<home>/config.toml`, `mcp_servers.aegis-manager` |

Supply the host environment explicitly. Preview checks `CLAUDE_CONFIG_DIR` or
`CODEX_HOME`, falling back to `HOME` for Claude Code and `HOME/.codex` for Codex.
An unknown or different home, or `AEGIS_WORKSPACE` in either supplied
environment, causes refusal. Codex refuses identical candidate path spellings
for user and project placement with `ambiguous_scope`.

## Candidate flow

Call `preview(scope, registration=..., executable=..., config_path=...,
config_digest=..., manager=..., environment=...)`. Pass the init result's
`registration` object, an absolute Python executable and manager config path,
and the config's lowercase SHA-256 digest. Preview checks that the entry uses
`-I -m aegis_mcp` and the supplied config path and digest. This check uses only
the supplied values. The `manager` argument is accepted for call compatibility.

Use `candidate.render()` to display the redacted target and fixed label.
`candidate.target` holds the exact lexical path for programmatic use. The
candidate carries no receipt. The offline call leaves host configuration,
manager config and audit data, and existing backups untouched.

## Live operations

`inspect`, `apply`, and `rollback` retain their callable signatures. They
refuse before accessing live state with
`RegistrationError("registration_verification_unavailable")` and fixed recovery
text.

> Use host-native registration controls after reviewing the current host configuration.

`apply` and `rollback` require explicit `owner_approved=True` before reaching
that refusal. All four operations retain the `unsupported_platform` guard.

`MANAGER-REGISTRATION-ENFORCED-HOST-BOUNDARY` owns physical scope and live host
state verification, current ManagerService approval within registration,
receipt validation and replay, publication, and mutating rollback. Live host
launch, MCP transport, and audit qualification remain part of that follow-up.
