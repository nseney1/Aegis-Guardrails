# Optional Teams container isolation

## Prerequisites

Continue only when all four conditions are met.

- Keep credentials out of every mounted tree, including read-only mounts and any live checkouts.
- Use absolute paths with symlink-free directory components, including every operator and capture
  directory component. Use regular, non-symlink files for `team-run.json` and the saved inspection.
- Use run, project, runtime source and Python prefix paths owned by root or the effective user.
  Require the same ownership for their ancestors and protect those ancestors from foreign writes,
  including writes granted through access ACLs.
- Use Linux with descriptor-relative observation and filesystems that allow queries for POSIX access
  ACL metadata.

Use the following owner-approved installation layout. Stop if any required path is unavailable or
fails the custody requirements.

- Use `/usr/bin/podman` as an executable regular file. Require real directories from `/` through
  `/usr/bin`, with the executable and its ancestor directories owned by root or the effective user
  and free of group or other write permissions. Keep `/usr/bin` and the executable outside the
  workspace and every child-writable mount.
  [Engine custody check](../tests/unit/cli/test_cli_team_isolation.py#L421)
- Use the approved `/usr/bin/mktemp` and the installed `/opt/aegis-cli/bin/aegis`. Keep them, the Aegis
  interpreter and their resolved paths under trusted ownership outside the workspace and every
  child-writable mount.
- Use the initialized workspace at `/srv/aegis-workspaces/demo`. If you use an `AEGIS_WORKSPACE`
  pin, set it to the same workspace.
  [Explicit target and matching pin](../tests/unit/core/test_workspace_binding.py#L464)

Set `PATH` in the shell where you run the walkthrough. An earlier child-writable `PATH` directory
could supply a different `podman` for the check's image inspection.
[Search path from the environment](../tests/unit/core/test_pathlookup.py#L1325) ·
[First matching program](../tests/unit/core/test_pathlookup.py#L1302)

```sh
export PATH=/usr/bin
```

Run `/usr/bin/podman info --format '{{.Host.Security.Rootless}}'` and confirm the result is `true`
before continuing. Choose a locally available image that contains `/bin/sleep` and the tools your
run needs. Run `/usr/bin/podman image inspect IMAGE` with your local image name. Use a repository
digest reference from `RepoDigests` in the configuration.

## Plan the container

Prepare separate run, project, runtime source and Python prefix directories. Use real absolute paths
and keep the runtime source and Python prefix separate from the writable run and project. Prepare
`/srv/aegis-operator/demo` as an owner-only directory (mode `0700`) under trusted ancestors outside
every child-writable mount. Save this v2 configuration there as `team-run.json`, replacing the
example digest with your image reference.

```json
{
  "schema": "aegis.team-run/v2",
  "run": "/srv/aegis-runs/demo",
  "project": "/srv/aegis-projects/demo",
  "source": "/opt/aegis-runtime",
  "recipes": {"python": "/opt/aegis-python/bin/python"},
  "python_prefix": "/opt/aegis-python",
  "isolation": {
    "mode": "container",
    "engine": "podman",
    "image": "localhost/aegis-teams@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "cpus": 1,
    "memory": "1g",
    "pids": 4096
  }
}
```

```sh
/opt/aegis-cli/bin/aegis team isolation check --workspace /srv/aegis-workspaces/demo --config /srv/aegis-operator/demo/team-run.json --json
```

Run `/opt/aegis-cli/bin/aegis team isolation check --help` for the available options.
[CLI contract](../tests/contract/test_cli_contract.py#L138)

Review `mounts` and `create_argv` in the container plan. Treat `create_argv` as display output
when `create_argv_display_only` is true.
[Plan mount and argv](../tests/unit/cli/test_cli_team_isolation.py#L388) ·
[Display-only flag](../tests/unit/cli/test_cli_team_isolation.py#L232)

## Capture and verify the inspection

After creating the container, copy the value after `--name` in the plan's `create_argv` into
`container_name`. Keep the capture private.
[Name in the creation argv](../tests/integration/test_hierarchy_container.py#L697) ·
[Podman container inspection argv](../tests/integration/test_hierarchy_container.py#L808)

```sh
container_name='aegis-team-aaaaaaaaaaaa'
(
  umask 077 &&
  capture_dir=$(/usr/bin/mktemp -d /srv/aegis-operator/demo/inspect.XXXXXXXXXX) &&
  /usr/bin/podman container inspect "$container_name" > "$capture_dir/container.json" &&
  /opt/aegis-cli/bin/aegis team isolation check --workspace /srv/aegis-workspaces/demo --config /srv/aegis-operator/demo/team-run.json --inspect "$capture_dir/container.json" --json
)
```

Pass the absolute path to the saved container inspection after a successful capture. For the
comparison, the check asks Podman for image metadata using the repository digest reference in
`isolation.image`. A match establishes agreement of that snapshot with the expected metadata.
[Digest-qualified image inspection](../aegis_cli/team_isolation.py#L300-L302) ·
[Digest-qualified CLI regression](../tests/unit/cli/test_cli_team_isolation.py#L199) ·
[Matching saved snapshot](../tests/unit/cli/test_cli_team_isolation.py#L219-L220)

## Interpret the check result

The table covers results from the isolation check handler and errors raised by the `isolation`
or `check` parser under ordinary argument handling. Command-specific policies can also emit a
refusal before the handler runs.

| Outcome | Exit | JSON with `--json` | Text without `--json` |
| --- | --- | --- | --- |
| Plan | `0` | On stdout, `status` is `ok` and `mode` is `host` or `container`. | `Isolation plan (host)` or `Isolation plan (container)` on stdout. The container plan also prints its JSON. |
| Inspection matches | `0` | On stdout, `status` is `ok` with `mismatches: []`. | `Isolation verified` on stdout. |
| Inspection differs | `1` | On stdout, `status` is `mismatch` and `mismatches` lists the differences. | `Isolation mismatches:` followed by the differences on stdout. |
| Operational refusal | `1` | On stdout, `status` is `refused` with `code`, `reason` and `next_action`. Document refusals may include `stage`. | The refusal code and reason on stderr, with the stage when present. |
| Usage error | `2` | Fixed JSON on stderr with `status` set to `refused` and `code` set to `invalid_arguments`. | The same fixed JSON on stderr. |

For a mismatch, review the named differences, correct the container as needed, and capture a fresh
inspection before retrying. For an operational refusal, follow the recovery instruction in
`next_action.command` or the reason in the text output. For a usage error, consult `check --help`.

Workspace resolution can stop the command before the check runs. A workspace hold occurs when
`AEGIS_WORKSPACE` pins an initialized workspace and the resolved `--workspace` target disagrees
with it. Without `--workspace`, a conflicting workspace or Git repository found from the current
directory can also cause a hold. The command exits `1`. With `--json`, read the hold record's
`message` field (`status` is `hold`) on stdout. In text mode, read the `Hold (...)` line on stderr.
[Workspace hold regression](../tests/unit/cli/test_cli_team_isolation.py#L1143)

An unusable pin or a target that cannot be resolved exits `1`. Without a pin, targeting the
home directory or a filesystem root, either with `--workspace` or as the current directory,
also exits `1`. These workspace errors write an `Error:` line to stderr and leave stdout empty,
even with `--json`.
[Unusable pin regression](../tests/unit/cli/test_cli_team_isolation.py#L1174) ·
[Denied root regression](../tests/unit/cli/test_cli_team_isolation.py#L1701)

Argument errors before `isolation`, at the top level or after `team`, exit `2`. For example,
`--workspace --json` before `team` is missing the workspace value. The parser prints argparse
usage and an error on stderr by default.
[Top-level and team parser regressions](../tests/unit/cli/test_cli_team_isolation.py#L1190)

The CLI selects command-specific policies from raw argument tokens before parsing. A standalone
`model` token after `team` and before `--` can select the model policy, even as an option value.
A standalone `queue` token after `team` can select the queue policy, whose scan also looks past
`--`. The following outcomes apply when the invocation selects only the named policy, with or
without `--json`.

- With the model policy, a syntactically valid check such as one with `--workspace model`
  exits `2` before workspace resolution. Stdout contains `{"error":"invalid_model_arguments"}`
  as JSON and stderr is empty. If the `isolation` or `check` parser raises a usage error,
  stdout contains the same model refusal and stderr contains the fixed isolation usage JSON from
  the table.
  [Model policy regression](../tests/unit/cli/test_cli_team_isolation.py#L1612) ·
  [Valid syntax regression](../tests/unit/cli/test_cli_team_isolation.py#L1619)
- With the queue policy, a syntactically valid check can exit `2` before workspace resolution if
  its `--workspace` spelling fails queue validation. For example, `--config queue` selects
  the policy and `--workspace ..` fails validation. Stdout contains queue usage JSON with
  schema `aegis.team.queue.usage/v1` and reason `invalid_arguments`, and stderr is empty. If the
  `isolation` or `check` parser raises a usage error, stdout contains the queue refusal and
  stderr contains the fixed isolation usage JSON from the table.
  [Queue policy regression](../tests/unit/cli/test_cli_team_isolation.py#L1630)

### Retry with absolute paths

Run the same `team isolation check` with the absolute path of the intended workspace directory
and the absolute path of the config file. For a workspace named `model` and a config file named
`queue`, use their full paths as shown here. Quote each path if it contains spaces.

```sh
/opt/aegis-cli/bin/aegis team isolation check --workspace /srv/aegis-workspaces/model --config /srv/aegis-operator/demo/queue
```

Keep `--inspect` and its absolute path if you were checking a saved inspection. Add `--json` for
the JSON outcome in the table above. The absolute operands avoid the standalone policy tokens,
so the check uses the normal workspace resolution and isolation output rules.
[Absolute-path retry regression](../tests/unit/cli/test_cli_team_isolation.py#L1655)

## Owner declarations for capability reports

The core reader for the planned Teams MCP isolation report uses
`~/.config/aegis/team-isolation.json` in the server account's home. Keep the file
outside model-role write roots. Use a regular file, symlink-free directory
components, and owner-controlled permissions on the home, `.config`, `aegis`
and the file. Remove group and other write permissions from all four. The
server's canonical workspace pin selects the record by exact spelling.

Create an object with integer `version` set to `1` and a `workspaces` object
keyed by canonical workspace root. Each workspace record has two fields.

- `hosts` maps canonical installed Teams host IDs such as `codex-cli` to their
  configured capability facts. For each host, set `file_tools` to the complete
  map `{"Read":"read","Glob":"read","Grep":"read","Edit":"write-scope","Write":"write-scope"}`.
  Set `reader_shell`, `writer_shell` and `session_helpers` to explicit Booleans
  reflecting the host configuration you administer.
- `profiles` maps installed session role IDs such as `reviewer` and
  `implementer` to objects keyed by their qualified host IDs. For each
  role-host pair, set `mcp_tools` to the configured public MCP tool IDs,
  `prohibited_call_tools` to the capability map covering every call the role
  denies, and `file_tools` to the approved ordered list of file tools. Use
  `null` for the role's default ordered list, or `[]` for an explicitly empty
  inventory. Set `mcp_tools` to `[]` if the pair has no MCP tools.

Use normalized public MCP labels such as `mcp:board/status`. They have the
`mcp:` prefix and a nonempty suffix of ASCII letters, digits, underscores, dots,
slashes, colons or hyphens. Each prohibited call maps to a nonempty list of
public capability labels from `read`, `write-scope`, `shell`, `subagent` or
normalized MCP labels. Keep credentials, command arguments and private
diagnostics out of the declaration. The file limit is 128 KiB. Duplicate
keys, undeclared pairs, denied-call coverage gaps, and declarations that would
grant capabilities associated with a denied call are refused.

### Example owner declaration

Copy the complete JSON object into `~/.config/aegis/team-isolation.json` in
the server account's home. Replace `/srv/aegis-workspaces/demo` with the exact
canonical workspace pin. The host settings and MCP labels below are synthetic.
Set them to the settings and public tool labels for your installation, including
the tools that implement each prohibited call.

```json
{
  "version": 1,
  "workspaces": {
    "/srv/aegis-workspaces/demo": {
      "hosts": {
        "codex-cli": {
          "file_tools": {
            "Read": "read",
            "Glob": "read",
            "Grep": "read",
            "Edit": "write-scope",
            "Write": "write-scope"
          },
          "reader_shell": true,
          "writer_shell": true,
          "session_helpers": false
        }
      },
      "profiles": {
        "reviewer": {
          "codex-cli": {
            "mcp_tools": ["mcp:board/status"],
            "prohibited_call_tools": {
              "mailbox:dispatch": ["mcp:denied/mailbox:dispatch"],
              "job:run": ["mcp:denied/job:run"],
              "merge": ["mcp:denied/merge"],
              "publish_release": ["mcp:denied/publish_release"]
            },
            "file_tools": null
          }
        },
        "implementer": {
          "codex-cli": {
            "mcp_tools": [],
            "prohibited_call_tools": {
              "mailbox:dispatch": ["mcp:denied/mailbox:dispatch"],
              "job:run": ["mcp:denied/job:run"],
              "merge": ["mcp:denied/merge"],
              "publish_release": ["mcp:denied/publish_release"]
            },
            "file_tools": ["Grep", "Edit"]
          }
        }
      }
    }
  }
}
```

The reviewer resolves to the default file tools `Read`, `Glob` and `Grep`.
Changing the reviewer's `file_tools` from `null` to `[]` empties the file-tool
inventory. The implementer resolves to `Grep` and `Edit` in that order. Removing
the `merge` mapping from either profile yields `uncovered_prohibited_calls` for
that pair. Selecting `decider` with `codex-cli` yields `pair_not_configured`
until that pair is declared.

The core reader returns fixed refusal codes and operator actions. Common
codes include `missing_config`, `unsafe_config`, `unsupported_platform`,
`invalid_document`, `ambiguous`, `oversized`, `workspace_not_configured`,
`pair_not_configured` and `uncovered_prohibited_calls`.

Confirm the real reader and writer records against their actual host settings
and served tool inventories before enabling the MCP report. A capability
report describes what the installed policy and owner declaration imply for
one role-host pair. The container check above compares captured Podman metadata
with a container plan for a particular inspection.
