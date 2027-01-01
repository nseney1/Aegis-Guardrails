"""Literal mailbox refusal reasons must have fixed recovery advice.

This guard targets honest direct calls in team_mailbox*.py. Dynamic reasons,
aliases, reflective access, receiver identities and callback flows are outside
its scope. Runtime rendering at public mailbox boundaries validates known-family
state without calling instance methods; class-creation checks are defence in depth.
Custom-subclass serializers called directly in process outside those boundaries
are outside that runtime guarantee.
The two reviewed forwarding implementations retain their own advice check.
A separate structural guard inventories explicit MailboxRefusal catches across
core, CLI and MCP. Renderer boundaries must come first in their try statements.
The inventory recognizes names, attributes, tuples and direct import aliases.
Inferred exception types and dynamic rebinding are outside its scope.
Only bounded reads of the repository's own sources are used; no Git history
or platform-specific filesystem capability is required.
"""
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


REPO = Path(__file__).resolve().parents[2]
PRIMITIVES = "aegis_core/team_mailbox_primitives.py"
REFUSALS = "aegis_core/team_mailbox_refusals.py"
STORE = "aegis_core/team_mailbox_store.py"
MAX_SOURCE_BYTES = 1024 * 1024
MAX_MODULES = 128
MAX_BOUNDARY_MODULES = 512
MAX_TOTAL_SOURCE = 16 * MAX_SOURCE_BYTES
BOUNDARY_PACKAGES = ("aegis_core", "aegis_cli", "aegis_mcp", "tools")
TRY_TYPES = (ast.Try, getattr(ast, "TryStar", ast.Try))


def mailbox_trees():
    return source_trees((REPO / "aegis_core").glob("team_mailbox*.py"))


def source_trees(paths):
    sources = source_bytes(paths, REPO, MAX_MODULES)
    assert sources and PRIMITIVES in sources and REFUSALS in sources and STORE in sources, "mailbox sources are incomplete"
    return {filename: parse_source(filename, raw) for filename, raw in sorted(sources.items())}


def source_bytes(paths, repo, module_limit):
    sources = {}
    total = 0
    for path in paths:
        assert len(sources) < module_limit, "mailbox module inventory exceeds the limit"
        limit = min(MAX_SOURCE_BYTES, MAX_TOTAL_SOURCE - total)
        try:
            with path.open("rb") as stream:
                raw = stream.read(limit + 1)
        except OSError:
            raise AssertionError("mailbox source is unavailable") from None
        assert len(raw) <= limit, "mailbox source inventory exceeds the byte limit"
        total += len(raw)
        sources[path.relative_to(repo).as_posix()] = raw
    return sources


def parse_source(filename, raw):
    try:
        return ast.parse(raw, filename=filename)
    except (SyntaxError, ValueError, UnicodeError, RecursionError):
        raise AssertionError("mailbox source cannot be parsed") from None


def advice_keys(tree):
    tables = [node.value for node in tree.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == "_NEXT"
                      for target in node.targets)]
    assert len(tables) == 1, "mailbox advice table must be declared once"
    table = ast.literal_eval(tables[0])
    assert type(table) is dict and table, "mailbox advice must be a nonempty literal dictionary"
    assert all(type(key) is str and type(value) is str and value
               for key, value in table.items()), "mailbox advice must contain fixed text"
    return set(table)


def literal_reason_sites(tree):
    """Read spellings only; do not infer aliases, receivers or callback identity."""
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        name = (call.func.id if isinstance(call.func, ast.Name)
                else call.func.attr if isinstance(call.func, ast.Attribute) else None)
        if name == "BusyError":
            # Its public argument is a path; the constructor's reason is busy.
            yield call.lineno, name, "busy"
            continue
        if name not in {"MailboxRefusal", "require"}:
            continue
        reason = next((keyword.value for keyword in call.keywords if keyword.arg == "reason"), None)
        if name == "MailboxRefusal" and call.args:
            reason = call.args[0]
        if isinstance(reason, ast.Constant):
            yield call.lineno, name, reason.value
    # BusyError's inline parent initializer supplies the fixed reason above.
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef) or cls.name != "BusyError":
            continue
        for call in ast.walk(cls):
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "__init__" and isinstance(call.func.value, ast.Call)
                    and isinstance(call.func.value.func, ast.Name) and call.func.value.func.id == "super"
                    and call.args and isinstance(call.args[0], ast.Constant)):
                yield call.lineno, "BusyError initializer", call.args[0].value


def forwarding_errors(tree, filename, advice):
    if filename == REFUSALS:
        source = '''def require(condition, message="", *, reason="invalid_record"):
    if not condition:
        raise MailboxRefusal(reason)
'''
    else:
        source = '''@contextmanager
def refusals():
    try:
        yield
    except OSError as error:
        reason = {errno.ENOENT: "missing", errno.EEXIST: "exists", errno.ELOOP: "unsafe_path",
                  errno.ENOTDIR: "unsafe_path"}.get(error.errno, "io")
        raise MailboxRefusal(reason) from None
'''
    expected = ast.parse(source).body[0]
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name == expected.name]
    if len(functions) != 1 or ast.dump(functions[0]) != ast.dump(expected):
        line = functions[0].lineno if functions else 1
        return [f"{filename}:{line}: reviewed forwarding implementation changed"]
    function = functions[0]
    if filename == REFUSALS:
        outcomes = function.args.kw_defaults
    else:
        selection = function.body[0].handlers[0].body[0].value
        outcomes = [*selection.func.value.values, selection.args[1]]
    return [f"{filename}:{value.lineno}: forwarded reason has no advice"
            for value in outcomes if value.value not in advice]


@pytest.fixture(scope="module")
def mailbox_sources():
    trees = mailbox_trees()
    return trees, advice_keys(trees[REFUSALS])


def test_mailbox_literal_refusal_reasons_have_advice(mailbox_sources):
    trees, advice = mailbox_sources
    errors = [f"{filename}:{line}: refusal reason has no advice"
              for filename, tree in trees.items()
              for line, _name, reason in literal_reason_sites(tree)
              if type(reason) is not str or reason not in advice]
    assert errors == [], "\n".join(errors)


def test_reviewed_mailbox_forwarders_have_advice(mailbox_sources):
    trees, advice = mailbox_sources
    errors = [error for filename in (REFUSALS, STORE)
              for error in forwarding_errors(trees[filename], filename, advice)]
    assert errors == [], "\n".join(errors)


SERVICE_BOUNDARIES = {
    "aegis_core/team_board.py": "board_operation.decorate.call",
    "aegis_core/team_mailbox_pager.py": "_boundary.call",
    "aegis_core/team_mailbox_service.py": "operation.decorate.call",
    "aegis_core/team_roles.py": "_operation.decorate.call",
}


def service_call(tree, scope):
    for name in scope.split("."):
        matches = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
        if len(matches) != 1:
            return None
        tree, = matches
    return tree


def service_boundary_errors(filename, tree):
    scope = SERVICE_BOUNDARIES[filename]
    function = service_call(tree, scope)
    if function is None:
        return [f"{filename}: missing or duplicate {scope}"]
    name = "refusal_boundary"
    imports = [alias for node in tree.body if isinstance(node, ast.ImportFrom)
               and not node.level and node.module == "aegis_core.team_mailbox_refusals"
               for alias in node.names if alias.name == name and alias.asname is None]
    errors = []
    # Require a single direct binding. An alias, local definition or reassignment
    # cannot stand in for the shared context manager.
    bindings = [node for node in ast.walk(tree) if (
        isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) in {name, "*"}
        or isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load)
        or isinstance(node, ast.arg) and node.arg == name
        or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler))
        and node.name == name)]
    if len(imports) != 1 or bindings != imports:
        errors.append(f"{filename}: unresolved refusal_boundary binding")
    uses = [node for node in ast.walk(function) if isinstance(node, ast.Name) and node.id == name]
    # Check only the boundary's own with for an early diagnostic. Nested managers
    # such as locks are legitimate. The runtime probe checks all seven modes for
    # extra mappings, including those inside the boundary.
    boundaries = [node for node in function.body if isinstance(node, ast.With) and len(node.items) == 1
                  and isinstance(call := node.items[0].context_expr, ast.Call)
                  and call.func in uses and not call.args and all(keyword.arg for keyword in call.keywords)]
    if len(uses) != 1 or len(boundaries) != 1:
        errors.append(f"{filename}: {scope} requires one with refusal_boundary")
    if any(isinstance(node, ast.ExceptHandler) for node in ast.walk(function)):
        errors.append(f"{filename}: {scope} has local exception handlers")
    return errors


# A wrapper can map an error in more ways than a guard can list: another manager, a wrapped function, a changed
# decorator. So each whole wrapper is reviewed. After a change, check that only refusal_boundary maps errors there
# and that its siblings still give the same answer; then enter the new SHA-256 of the function's source lines.
# Those lines begin at def. So a wrapper has no decorator, and its name is bound only once.
REVIEWED_WRAPPERS = {
    "aegis_core/team_board.py": ("board_operation", "f6e0ab39fc8e18d7628b6219a4486de9eb498e822d1ec1fd517e783417368f87"),
    "aegis_core/team_mailbox_pager.py": ("_boundary", "827752c23e63ca02cf010095ca029eec9775b68d1343da45ed9bd9ed9eaf3502"),
    "aegis_core/team_mailbox_service.py": ("operation", "d87eeaa306e8d1d55418ed77f8ff873b01e1ebfe611fcce4b78bdeaa24c0ff94"),
    "aegis_core/team_roles.py": ("_operation", "e87530a364e639fbe324823958ac9a3274c66cab760bf6183da8e93e1a80e815"),
}


def wrapper_errors(filename, text):
    name, reviewed = REVIEWED_WRAPPERS[filename]
    tree = ast.parse(text)
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    lines = [ast.get_source_segment(text, node).splitlines() for node in functions]
    if [sha256("\n".join(part).encode()).hexdigest() for part in lines] != [reviewed]:
        return [f"{filename}: the reviewed wrapper {name} changed"]
    rebound = any(isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load)
                  for node in ast.walk(tree))
    if rebound or functions[0].decorator_list:
        return [f"{filename}: the reviewed wrapper {name} is wrapped again"]
    return []


def service_sources():
    sources = source_bytes((REPO / path for path in SERVICE_BOUNDARIES), REPO, MAX_MODULES)
    return {path: parse_source(path, raw) for path, raw in sources.items()}


def test_services_share_one_refusal_boundary():
    errors = [error for path, tree in service_sources().items() for error in service_boundary_errors(path, tree)]
    assert errors == [], "\n".join(errors)


def test_service_wrappers_are_the_reviewed_ones():
    assert REVIEWED_WRAPPERS.keys() == SERVICE_BOUNDARIES.keys()
    sources = source_bytes((REPO / path for path in REVIEWED_WRAPPERS), REPO, MAX_MODULES)
    errors = [error for path, raw in sources.items() for error in wrapper_errors(path, raw.decode("utf-8"))]
    assert errors == [], "\n".join(errors)


@pytest.mark.parametrize("filename", REVIEWED_WRAPPERS, ids=lambda path: Path(path).stem)
@pytest.mark.parametrize("old, new", [
    ("with refusal_boundary(", "with map_new_error(), refusal_boundary("),
    ("function(", "map_new_error(function)("),
    ("        @wraps(function)\n", "        function = map_new_error(function)\n        @wraps(function)\n"),
], ids=["manager", "call", "decorator"])
def test_a_new_error_mapping_in_a_wrapper_is_seen(filename, old, new):
    raw, = source_bytes([REPO / filename], REPO, MAX_MODULES).values()
    text = raw.decode("utf-8").replace("\r\n", "\n")
    if filename.endswith("pager.py"):
        old, new = old.replace("        ", "    "), new.replace("        ", "    ")
    head, start, body = text.partition(f"def {REVIEWED_WRAPPERS[filename][0]}(")
    assert old in body
    changed = head + start + body.replace(old, new, 1)
    ast.parse(changed)
    assert wrapper_errors(filename, text) == []
    assert wrapper_errors(filename, changed) != []


@pytest.mark.parametrize("filename", REVIEWED_WRAPPERS, ids=lambda path: Path(path).stem)
def test_a_wrapper_that_is_wrapped_again_is_seen(filename):
    raw, = source_bytes([REPO / filename], REPO, MAX_MODULES).values()
    text = raw.decode("utf-8").replace("\r\n", "\n")
    name = REVIEWED_WRAPPERS[filename][0]
    head, start, body = text.partition(f"def {name}(")
    for changed in (f"{head}@map_new_error\n{start}{body}", f"{text}\n{name} = map_new_error({name})\n"):
        assert wrapper_errors(filename, changed) == [f"{filename}: the reviewed wrapper {name} is wrapped again"]


def test_service_guard_requires_direct_binding_around_the_call():
    filename = "aegis_core/team_mailbox_pager.py"
    direct = "from aegis_core.team_mailbox_refusals import refusal_boundary"
    for binding, expression in [
        ("", "refusal_boundary()"),
        (direct + " as alias", "alias()"),
        ("from adapter import refusal_boundary", "refusal_boundary()"),
        (direct + "\nrefusal_boundary = alternate", "refusal_boundary()"),
        (direct + "\nclass Child(Base): pass", "Child.refusal_boundary()"),
        (direct, "refusal_boundary(*args)"),
        (direct, "refusal_boundary(), refusal_boundary()"),
        (direct, "refusal_boundary(), map_type_error()"),
        (direct, "map_type_error(), refusal_boundary()"),
    ]:
        tree = ast.parse(f"{binding}\ndef _boundary(function):\n def call():\n  with {expression}:\n   return function()")
        assert service_boundary_errors(filename, tree), (binding, expression)


@pytest.mark.parametrize("filename", SERVICE_BOUNDARIES, ids=lambda path: Path(path).stem)
@pytest.mark.parametrize("position", ["front", "behind"])
def test_service_guard_rejects_a_second_boundary_item(filename, position):
    tree = service_sources()[filename]
    scope = SERVICE_BOUNDARIES[filename]
    function = service_call(tree, scope)
    boundary, = [node for node in function.body if isinstance(node, ast.With)]
    extra = ast.parse("with map_type_error(): pass").body[0].items[0]
    boundary.items.insert(0 if position == "front" else 1, extra)
    assert service_boundary_errors(filename, tree) == [f"{filename}: {scope} requires one with refusal_boundary"]
    boundary.items.remove(extra)
    assert service_boundary_errors(filename, tree) == []


@pytest.mark.parametrize("filename,scope", SERVICE_BOUNDARIES.items())
def test_service_guard_rejects_local_handlers_and_missing_boundary(filename, scope):
    tree = service_sources()[filename]
    function = service_call(tree, scope)
    boundary, = [node for node in function.body if isinstance(node, ast.With)]
    original = boundary.body
    copied = ast.parse("try:\n pass\nexcept OSError:\n raise\nexcept (ValueError, KeyError):\n raise").body[0]
    copied.body = original
    boundary.body = [copied]
    assert service_boundary_errors(filename, tree) == [f"{filename}: {scope} has local exception handlers"]
    boundary.body = original
    assert service_boundary_errors(filename, tree) == []
    index = function.body.index(boundary)
    function.body[index:index + 1] = original
    assert service_boundary_errors(filename, tree) == [f"{filename}: {scope} requires one with refusal_boundary"]


BOUNDARY_HANDLERS = (
 ('aegis_core/team_host_plan.py', '_read_json'),
 ('aegis_core/team_host_registry.py', 'guarded.call'),
 ('aegis_core/team_lifecycle.py', 'boundary.call'),
 ('aegis_core/team_mailbox.py', 'Mailbox.host_call'),
 ('aegis_core/team_mailbox.py', 'Mailbox.messages'),
 ('aegis_core/team_mailbox_delivery.py', 'MailboxDelivery.delivery_receipts'),
 (REFUSALS, 'manifest_field'),
 (REFUSALS, 'refusal_boundary'),
 ('aegis_core/team_mailbox_primitives.py', 'strict_json'),
 ('aegis_core/team_mailbox_primitives.py', 'validation.call'),
 ('aegis_core/team_mailbox_records.py', 'Records.call'),
 ('aegis_core/team_mailbox_records.py', 'digest.probe'),
 ('aegis_core/team_mailbox_store.py', 'Store.entries'),
 ('aegis_core/team_mailbox_store.py', 'Store.exists'),
 ('aegis_core/team_mailbox_store.py', 'Store.lock'),
 ('aegis_core/team_mailbox_store.py', 'Store.publication_lock'),
 ('aegis_core/team_mailbox_store.py', '_account_home'),
 ('aegis_core/team_roles.py', '_endpoint_key'))

# Additional renderer boundaries found by the package census.
BOUNDARY_HANDLERS += (
    ("aegis_cli/team_board.py", "run_board"),
    ("aegis_cli/team_mail.py", "run_mail"),
    ("aegis_core/team_lifecycle_writers.py", "_refusals"),
    ("aegis_core/team_mailbox_doctor.py", "inspect_mailbox"),
    ("aegis_mcp/mail_server.py", "_call"),
)

# These catches translate to their own domain, recover locally, or propagate to
# a renderer. Each entry accounts for one clause, including repeated scopes.
OTHER_REVIEWED_HANDLERS = {
    "aegis_core/team_jobs_recipes.py": ("Recipes._json", "Recipes._packet_checkout", "guard.decorate.call"),
    "aegis_core/team_mailbox_doctor.py": (
        "DiagnosticStore.listing", "DiagnosticStore.probe", "DiagnosticStore.read", "DiagnosticStore.verify_admission",
        "briefs", "briefs", "checked_path", "index_report", "inspect_store", "lock_report", "messages", "messages",
    ),
    "aegis_core/team_native_bridge.py": (
        "ProcessBridge._execute", "ProcessBridge._existing_evidence", "_anchor", "_boundary", "_directory_check",
        "_evidence_child",
    ),
    "aegis_core/team_native_rollout.py": ("_boundary.call", "_embedded_json", "rollout_records"),
    "aegis_core/team_native_codemode.py": ("_js_string", "_js_tokens", "_json_object"),
    "aegis_core/team_session_wake.py": ("_failed_start", "_refusals", "_wake", "background_entry", "transcript_mark"),
    "aegis_core/team_workspace_display.py": ("refusals.checked",),
    "aegis_core/team_workspace_store.py": ("_stale", "refusal_context"),
}


# A projection is still required at the sites that translate or recover.
RAISE_ONLY = {
    ("aegis_core/team_mailbox.py", "Mailbox.host_call"),
    ("aegis_core/team_mailbox.py", "Mailbox.messages"),
    ("aegis_core/team_mailbox_delivery.py", "MailboxDelivery.delivery_receipts"),
    (PRIMITIVES, "strict_json"), (PRIMITIVES, "validation.call"),
}
RENDER_AND_RAISE = {
    (REFUSALS, "manifest_field"), (REFUSALS, "refusal_boundary"),
    ("aegis_core/team_mailbox_records.py", "Records.call"),
    (STORE, "Store.entries"), (STORE, "Store.exists"),
    (STORE, "Store.lock"), (STORE, "Store.publication_lock"),
}
# Only the mail server returns the codec's nested error envelope to tool callers.
RECORD_ENVELOPE_SITE = ("aegis_mcp/mail_server.py", "_call")


def catches_mailbox(handler, names):
    return handler.type is not None and any(
        isinstance(node, ast.Name) and node.id in names
        or isinstance(node, ast.Attribute) and node.attr == "MailboxRefusal"
        for node in ast.walk(handler.type))


def mailbox_tries(tree):
    names = {"MailboxRefusal"}
    statements = []

    def scan(node, scope):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = scope + "." + node.name if scope else node.name
        if isinstance(node, ast.ImportFrom):
            names.update(alias.asname for alias in node.names if alias.name == "MailboxRefusal" and alias.asname)
        if isinstance(node, TRY_TYPES):
            statements.append((scope, node))
        for child in ast.iter_child_nodes(node):
            # Imports and try statements cannot be nested inside expressions.
            if not isinstance(child, ast.expr):
                scan(child, scope)

    scan(tree, "")
    for scope, statement in statements:
        indices = [index for index, handler in enumerate(statement.handlers) if catches_mailbox(handler, names)]
        if indices:
            yield scope, statement, indices


def handler_nodes(body):
    """Visit executable expressions in this handler, excluding other scopes and catches."""
    pending = list(body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
                             ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.ExceptHandler)):
            continue
        yield node
        pending.extend(ast.iter_child_nodes(node))


def named_call(node, name):
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name


def reviewed_raise(site, handler):
    """Pin the fallthrough or conditional branch independently of any projection."""
    argument = "refusal" if site == (REFUSALS, "manifest_field") else handler.name
    source = f"raise rebuild_mailbox_refusal({argument}) from None"
    if site == (REFUSALS, "refusal_boundary"):
        expected = ast.parse(f"if translate is None: {source}").body[0]
        return ast.dump(handler.body[0]) == ast.dump(expected)
    if site in {(STORE, "Store.lock"), (STORE, "Store.publication_lock")}:
        condition = "not completed"
        if site == (STORE, "Store.publication_lock"):
            condition += ' or not transaction["committed"]'
        expected = ast.parse(f"""if isinstance({argument}, MailboxRefusal):
    if {condition}:
        {source}
    render_mailbox_refusal({argument})
elif {condition}:
    raise
""").body[0]
        return ast.dump(handler.body[-1]) == ast.dump(expected)
    return ast.dump(handler.body[-1]) == ast.dump(ast.parse(source).body[0])


def reviewed_handler(site, handler):
    if not handler.name or not handler.body:
        return False
    if site == ("aegis_cli/team_mail.py", "run_mail"):
        expected = ast.parse(f"result, code = render_mailbox_refusal({handler.name}), 1").body[0]
        return len(handler.body) == 1 and ast.dump(handler.body[0]) == ast.dump(expected)
    renders = False
    rebuilds = 0
    for node in handler_nodes(handler.body):
        if named_call(node, "render_mailbox_refusal"):
            if (len(node.args) != 1 or not isinstance(node.args[0], ast.Name)
                    or node.args[0].id != handler.name):
                return False
            if site == RECORD_ENVELOPE_SITE:
                if (len(node.keywords) != 1 or node.keywords[0].arg != "record"
                        or not isinstance(node.keywords[0].value, ast.Constant)
                        or node.keywords[0].value.value is not True):
                    return False
            elif node.keywords:
                return False
            renders = True
        if named_call(node, "rebuild_mailbox_refusal"):
            rebuilds += 1
    if site not in RAISE_ONLY and not renders:
        return False
    if site in RAISE_ONLY or site in RENDER_AND_RAISE:
        return rebuilds == 1 and reviewed_raise(site, handler)
    return rebuilds == 0


def module_boundary_errors(filename, tree):
    """Any earlier exception family can overlap MailboxRefusal by inheritance."""
    ordered = {scope for module, scope in BOUNDARY_HANDLERS if module == filename}
    remaining = Counter(OTHER_REVIEWED_HANDLERS.get(filename, ()))
    remaining.update(ordered)
    errors = []
    for scope, statement, indices in mailbox_tries(tree) if tree is not None else ():
        for index in indices:
            if remaining[scope] == 0:
                handler = statement.handlers[index]
                errors.append(f"{filename}:{handler.lineno}: unlisted mailbox handler {scope or '<module>'}")
            else:
                remaining[scope] -= 1
        if scope not in ordered:
            continue
        if len(indices) != 1:
            errors.append(f"{filename}:{statement.lineno}: duplicate mailbox boundary clauses")
            continue
        index = indices[0]
        for earlier in statement.handlers[:index]:
            reraises = any(isinstance(node, ast.Raise) for node in ast.walk(earlier))
            effect = "re-raise" if reraises else "serialize or return"
            errors.append(f"{filename}:{earlier.lineno}: earlier handler can {effect} before mailbox rendering")
        handler = statement.handlers[index]
        if not reviewed_handler((filename, scope), handler):
            errors.append(f"{filename}:{handler.lineno}: mailbox boundary has no renderer")
    for scope, count in sorted(remaining.items()):
        if count:
            kind = "boundary" if scope in ordered else "handler"
            errors.append(f"{filename}:1: missing mailbox {kind} {scope}")
    return errors


def boundary_order_errors(trees):
    filenames = trees.keys() | OTHER_REVIEWED_HANDLERS.keys() | {filename for filename, _scope in BOUNDARY_HANDLERS}
    return [error for filename in sorted(filenames) for error in module_boundary_errors(filename, trees.get(filename))]


def boundary_trees(repo):
    packages = [repo / name for name in BOUNDARY_PACKAGES]
    assert all(package.is_dir() for package in packages), "mailbox source packages are incomplete"
    paths = (path for package in packages for path in package.rglob("*.py"))
    sources = source_bytes(paths, repo, MAX_BOUNDARY_MODULES)
    trees = {}
    for filename, raw in sources.items():
        tree = parse_source(filename, raw)
        if next(mailbox_tries(tree), None) is not None:
            trees[filename] = tree
    return trees


@pytest.fixture(scope="module")
def boundary_sources():
    return boundary_trees(REPO)


def changed_boundary(trees, filename, scope):
    changed = deepcopy(trees[filename])
    statements = [(statement, indices) for current, statement, indices in mailbox_tries(changed)
                  if current == scope]
    assert len(statements) == 1
    statement, indices = statements[0]
    index, = indices
    return changed, statement, statement.handlers[index]


def test_mailbox_boundary_renderer_precedes_every_overlapping_handler(boundary_sources):
    assert boundary_order_errors(boundary_sources) == []


def test_rebuild_inventory_and_renderer_signature():
    paths = (path for package in (*BOUNDARY_PACKAGES, "aegis_sdk")
             for path in (REPO / package).rglob("*.py"))
    sites = Counter()
    for filename, raw in source_bytes(paths, REPO, MAX_BOUNDARY_MODULES).items():
        if b"reraise" not in raw and b"rebuild_mailbox_refusal" not in raw and filename != REFUSALS:
            continue
        tree = parse_source(filename, raw)
        if filename == REFUSALS:
            for name, args in (("render_mailbox_refusal", "error, *, record=False"),
                               ("rebuild_mailbox_refusal", "error")):
                expected = ast.parse(f"def f({args}): pass").body[0].args
                assert ast.dump(service_call(tree, name).args) == ast.dump(expected)
        for node in ast.walk(tree):
            assert not isinstance(node, ast.keyword) or node.arg != "reraise", filename
            if named_call(node, "rebuild_mailbox_refusal"):
                sites[filename] += 1
    assert sites == Counter(filename for filename, _ in RAISE_ONLY | RENDER_AND_RAISE)


def hidden_renderers():
    call = "render_mailbox_refusal(error)"
    return (
        f"def unused(): return {call}", f"async def unused(): return {call}",
        f"class Unused: result = {call}", f"unused = lambda: {call}",
        f"[{call} for x in ()]", f"{{{call} for x in ()}}",
        f"{{x: {call} for x in ()}}", f"({call} for x in ())",
        f"try: pass\nexcept ValueError as error: {call}",
    )


def test_only_local_renderer_assignment_counts_for_mail(boundary_sources):
    filename = "aegis_cli/team_mail.py"
    changed, _, handler = changed_boundary(boundary_sources, filename, "run_mail")
    original = handler.body
    for source in (
        *hidden_renderers(),
        "result, code = render_mailbox_refusal(error), 0", "result, code = render_mailbox_refusal(other), 1",
        "result, code = render_mailbox_refusal(error, reraise=True), 1",
        "result, code = render_mailbox_refusal(error, unknown=True), 1",
        "rebuild_mailbox_refusal(error)", "raise rebuild_mailbox_refusal(error) from None",
    ):
        handler.body = ast.parse(source).body
        assert module_boundary_errors(filename, changed) == [
            f"{filename}:{handler.lineno}: mailbox boundary has no renderer"
        ], source
    handler.body = original
    assert module_boundary_errors(filename, changed) == []
    mcp = "aegis_mcp/mail_server.py"
    assert module_boundary_errors(mcp, boundary_sources[mcp]) == []
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(module_boundary_errors, filename, changed) for _ in range(2)]
        assert [task.result(timeout=10) for task in pending] == [[], []]


def test_every_rebuild_is_a_direct_guarded_raise(boundary_sources):
    for filename, scope in sorted(RAISE_ONLY | RENDER_AND_RAISE):
        changed, _, handler = changed_boundary(boundary_sources, filename, scope)
        expected = [f"{filename}:{handler.lineno}: mailbox boundary has no renderer"]
        original = handler.body
        raises = [node for node in handler_nodes(handler.body) if isinstance(node, ast.Raise)
                  and named_call(node.exc, "rebuild_mailbox_refusal")]
        assert len(raises) == 1, scope
        site, = raises
        parent, = [node for node in ast.walk(handler)
                   if isinstance(node, (ast.ExceptHandler, ast.If)) and site in node.body]
        index = parent.body.index(site)
        wrong = "error" if scope == "manifest_field" else "refusal"
        for replacement in (ast.Expr(value=site.exc), ast.Raise(exc=site.exc, cause=None),
                            ast.parse(f"raise rebuild_mailbox_refusal({wrong}) from None").body[0],
                            ast.parse("raise rebuild_mailbox_refusal(error, record=True) from None").body[0]):
            parent.body[index] = replacement
            assert module_boundary_errors(filename, changed) == expected, scope
        parent.body[index] = site
        if scope in ("Store.lock", "Store.publication_lock"):
            handler.body = [site, ast.parse("render_mailbox_refusal(error)").body[0]]
            assert module_boundary_errors(filename, changed) == expected
            handler.body = original
        if (filename, scope) in RENDER_AND_RAISE:
            render, = [node for node in handler_nodes(handler.body) if named_call(node, "render_mailbox_refusal")]
            render.func.id = "other"
            assert module_boundary_errors(filename, changed) == expected, scope
            render.func.id = "render_mailbox_refusal"
        assert module_boundary_errors(filename, changed) == []


def test_render_only_adapter_requires_its_own_caught_error(boundary_sources):
    filename = "aegis_mcp/mail_server.py"
    changed, _, handler = changed_boundary(boundary_sources, filename, "_call")
    original = handler.body
    assert module_boundary_errors(filename, changed) == []
    for source in (*hidden_renderers(),
                   "def unused(): return render_mailbox_refusal(error, record=True)",
                   "return render_mailbox_refusal(error, record=False)",
                   "return render_mailbox_refusal(error, record=1)",
                   "return render_mailbox_refusal(error, record=flag)",
                   "return render_mailbox_refusal(error, record=not False)",
                   "return render_mailbox_refusal(error)",
                   "return render_mailbox_refusal(error, **options)",
                   "return render_mailbox_refusal(error, record=True, extra=True)",
                   "render_mailbox_refusal(error, record=True)\nreturn render_mailbox_refusal(error, record=False)",
                   "render_mailbox_refusal(error, record=False)\nreturn render_mailbox_refusal(error, record=True)",
                   "return render_mailbox_refusal(other, record=True)",
                   "return render_mailbox_refusal(other)", "return render_mailbox_refusal(error, extra=True)",
                   "return render_mailbox_refusal(error, reraise=True)", "return rebuild_mailbox_refusal(error)"):
        handler.body = ast.parse(source).body
        assert module_boundary_errors(filename, changed) == [
            f"{filename}:{handler.lineno}: mailbox boundary has no renderer"
        ], source
    handler.body = original
    assert module_boundary_errors(filename, changed) == []

    filename = "aegis_cli/team_board.py"
    changed, _, handler = changed_boundary(boundary_sources, filename, "run_board")
    original = handler.body
    assert module_boundary_errors(filename, changed) == []
    for keyword in ("record=True", "record=False", "record=flag", "**options"):
        handler.body = ast.parse(f"value, code = render_mailbox_refusal(error, {keyword}), 1").body
        assert module_boundary_errors(filename, changed) == [
            f"{filename}:{handler.lineno}: mailbox boundary has no renderer"
        ], keyword
    handler.body = original
    assert module_boundary_errors(filename, changed) == []


def test_mail_server_preserves_record_and_mailbox_refusals():
    from aegis_core.message_codec import CodecError
    from aegis_core.team_mailbox_refusals import MailboxRefusal, RecordRefusal
    from aegis_mcp import mail_server

    def refuse(arguments, render):
        raise error

    name = "mailbox_read_record"
    connection = SimpleNamespace(tools={name: ((True, "Read a record", {}, ()), refuse)})
    record = RecordRefusal(CodecError("E_FORMAT"), name)
    plain = MailboxRefusal("missing")
    assert record.record_error["error"]["code"] == "E_FORMAT"
    for error, expected in ((record, record.record_error), (plain, plain.as_dict())):
        for identifier in (1, 2):
            result = mail_server._call(connection, identifier, {"name": name})["result"]
            assert result["isError"] is True
            content, = result["content"]
            assert content["type"] == "text"
            assert json.loads(content["text"]) == expected


@pytest.mark.parametrize("package,import_line,exception", [
    ("aegis_core", "from aegis_core.team_mailbox_primitives import MailboxRefusal", "MailboxRefusal"),
    ("aegis_cli", "from aegis_core import team_mailbox_primitives", "(OSError, team_mailbox_primitives.MailboxRefusal)"),
    ("aegis_mcp", "from aegis_core.team_mailbox_primitives import MailboxRefusal as Refused", "Refused"),
    ("tools", "from aegis_core.team_mailbox_primitives import MailboxRefusal", "MailboxRefusal"),
])
def test_mailbox_boundary_contract_refuses_an_unlisted_adapter(
    boundary_sources, tmp_path, package, import_line, exception,
):
    for name in BOUNDARY_PACKAGES:
        (tmp_path / name / "nested").mkdir(parents=True)
    filename = f"{package}/nested/new_adapter.py"
    path = tmp_path / filename
    path.write_text(f"{import_line}\ntry:\n pass\nexcept {exception}:\n pass\n", encoding="utf-8")
    def check():
        return boundary_order_errors({**boundary_sources, **boundary_trees(tmp_path)})

    expected = [f"{filename}:4: unlisted mailbox handler <module>"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(check) for _ in range(2)]
        assert [future.result(timeout=10) for future in pending] == [expected, expected]
    path.write_text(import_line + "\n", encoding="utf-8")
    assert check() == []


def test_mailbox_boundary_contract_refuses_a_second_catch_in_a_listed_scope(boundary_sources):
    filename, scope = "aegis_cli/team_mail.py", "run_mail"
    changed, statement, handler = changed_boundary(boundary_sources, filename, scope)
    statement.handlers.append(deepcopy(handler))
    assert module_boundary_errors(filename, changed) == [
        f"{filename}:{handler.lineno}: unlisted mailbox handler {scope}",
        f"{filename}:{statement.lineno}: duplicate mailbox boundary clauses",
    ]
    assert module_boundary_errors(filename, boundary_sources[filename]) == []


@pytest.mark.parametrize("filename,scope", BOUNDARY_HANDLERS)
@pytest.mark.parametrize("kind", ["domain_reraise", "ancestor_reraise", "serialization"])
def test_mailbox_boundary_contract_refuses_an_earlier_overlapping_handler(boundary_sources, filename, scope, kind):
    changed, statement, _handler = changed_boundary(boundary_sources, filename, scope)
    source = ("try:\n pass\nexcept HostRefusal:\n raise\n" if kind == "domain_reraise" else
              "try:\n pass\nexcept ValueError:\n raise\n" if kind == "ancestor_reraise" else
              "try:\n pass\nexcept Exception as error:\n return error.as_dict()\n")
    handler = ast.parse(source).body[0].handlers[0]
    ast.copy_location(handler, statement.handlers[0])
    statement.handlers.insert(0, handler)
    errors = module_boundary_errors(filename, changed)
    assert any(error.startswith(filename + ":") and "before mailbox rendering" in error for error in errors)


@pytest.mark.parametrize("filename,scope", BOUNDARY_HANDLERS)
def test_mailbox_boundary_contract_refuses_a_removed_mailbox_clause(boundary_sources, filename, scope):
    changed, statement, handler = changed_boundary(boundary_sources, filename, scope)
    statement.handlers.remove(handler)
    assert f"{filename}:1: missing mailbox boundary {scope}" in module_boundary_errors(filename, changed)


@pytest.mark.parametrize("filename,scope", BOUNDARY_HANDLERS)
def test_mailbox_boundary_contract_refuses_a_removed_renderer(boundary_sources, filename, scope):
    changed, _statement, handler = changed_boundary(boundary_sources, filename, scope)
    handler.body = [ast.Raise(exc=None, cause=None)]
    assert f"{filename}:{handler.lineno}: mailbox boundary has no renderer" in module_boundary_errors(filename, changed)


@pytest.mark.parametrize("filename,scope", BOUNDARY_HANDLERS)
def test_mailbox_boundary_contract_allows_later_domain_handlers(boundary_sources, filename, scope):
    changed, statement, _handler = changed_boundary(boundary_sources, filename, scope)
    handler = ast.parse("try:\n pass\nexcept Exception:\n raise\n").body[0].handlers[0]
    ast.copy_location(handler, statement.handlers[-1])
    statement.handlers.append(handler)
    assert module_boundary_errors(filename, changed) == []


def test_mailbox_boundary_contract_checks_retry_and_run_concurrently(boundary_sources):
    def check(index):
        filename, scope = BOUNDARY_HANDLERS[index % len(BOUNDARY_HANDLERS)]
        changed, statement, _handler = changed_boundary(boundary_sources, filename, scope)
        if index % 2:
            handler = ast.parse("try:\n pass\nexcept ValueError:\n raise\n").body[0].handlers[0]
            ast.copy_location(handler, statement.handlers[0])
            statement.handlers.insert(0, handler)
            assert module_boundary_errors(filename, changed)
        else:
            assert module_boundary_errors(filename, changed) == []
        return module_boundary_errors(filename, boundary_sources[filename])
    with ThreadPoolExecutor(max_workers=3) as pool:
        pending = [pool.submit(check, index) for index in range(18)]
        assert all(future.result(timeout=10) == [] for future in pending)
