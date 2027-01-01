# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One landed person, one exact review obligation, no ledger changes."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe, manager_policy, team_profile, team_review, team_review_waiver as waiver
from tests.helpers_humangate import keygen, signing_ok
from tests.helpers_manager import git, manager_root, prepare

REASON = 'I checked the "replacement" myself.'
PERSON = "person_must_decide"
MISMATCH = "waiver_mismatch"
APPROVAL = "a" * 40
TARGET = dict(repository="library", item="issue", lane="west", claim="ticket", review_object="book",
              review_owner="reader", formal_round_id="round", role="proof", attempt="vote", replacement="notes",
              head="b" * 40, tree="c" * 40, reservation="1" * 64, version="2" * 64, policy="3" * 64,
              replacement_sha256="4" * 64, kind="dispute", report_sha256="5" * 64, finding=None,
              cause=None, cross_family=True)
ENTRY = "policy.owner_waiver"


def _refused(call, *args, trust, code=MISMATCH):
    with pytest.raises(waiver.WaiverRefusal) as caught:
        call(*args, trust=trust)
    advice = ("A person must decide. Name exactly one person for the approval key in " + ENTRY +
              " of the landed project profile." if code == PERSON else "Supply the exact owner decision.")
    assert (caught.value.code, caught.value.next_action, str(caught.value)) == (code, advice, code)
    # A traceback would print an attached helper error together with its private path.
    assert caught.value.__context__ is None and caught.value.__cause__ is None


def _both(trust, target=TARGET, code=MISMATCH):
    _refused(waiver.preview, target, REASON, trust=trust, code=code)
    _refused(waiver.verify, APPROVAL, target, trust=trust, code=code)


def _profile(pin, person="Tess"):
    return {"version": 1, "policy": {"owner_waiver": {"person": person, "signers_sha256": pin}}}


def _land(repo, document):
    path = repo.joinpath(*team_profile.REPO_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(document).encode())
    git(repo, "add", "/".join(team_profile.REPO_PATH))
    git(repo, "commit", "-qm", "settings")
    return git(repo, "rev-parse", "HEAD")


def _commit(env, message, key):
    options = ["-c", "gpg.format=ssh", "-c", "gpg.ssh.program=" + env["signer"]]
    if key:
        options += ["-c", "user.signingkey=" + str(key)]
    git(env["control"], *options, "commit", "--allow-empty", *(["-S"] if key else []),
        "--cleanup=verbatim", "-F", str(message), environment=env["environment"])
    return git(env["control"], "rev-parse", "HEAD")


def _rejection(target):
    ledger = team_review.ReviewLedger()
    launch = dict(family="north", model="blue", host="one", fallback=None, lens="gating",
                  state="completed", brief_seen=True)
    identity = dict(review_object=target["review_object"], round_id=target["attempt"],
                    owner=target["review_owner"], number=1, expected_generation=0)
    bound = team_review.bind_report(ledger, launch, target["tree"], b"VERDICT: REQUEST CHANGES\n", identity,
                                    verified={"tree": target["tree"], "verified": True}, expected_sites=("api",))
    row = bound["round"]
    target.update(version=row["evidence_version"], report_sha256=row["report_sha256"])
    vote = team_review.authorize_vote(ledger, row["review_object"], row["round_id"], row["owner"],
                                      target["version"], bound["record"]["generation"], ("api",))
    assert vote["record"]["votes"][0]["verdict"] == "request_changes"
    return ledger


@pytest.mark.skipif(not signing_ok(), reason="real owner waiver requires Git SSH signing and ssh-keygen")
def test_landed_owner_signature(manager_root):
    env = prepare(manager_root)
    repo = env["member"]
    pin = sha256(env["signers"].read_bytes()).hexdigest()
    landed = _land(repo, _profile(pin))
    candidate = _land(repo, _profile(pin, "Candidate"))
    target = dict(TARGET, head=candidate, tree=git(repo, "rev-parse", "HEAD^{tree}"))
    trust = dict(project=repo, settings_commit=landed, config_path=env["config"],
                 config_sha256=sha256(env["config"].read_bytes()).hexdigest(), timeout=10, max_commit_bytes=65536)
    message = manager_root / "decision"
    message.write_bytes(waiver.preview(target, REASON, trust=trust))
    approval = _commit(env, message, env["key"])
    record = waiver.verify(approval, target, trust=trust)
    assert record["statement"]["person"] == "Tess"
    assert record["outcome"] == "excused_by_owner"
    _refused(waiver.verify, approval, dict(target, item="other"), trust=trust)
    _refused(waiver.verify, approval, target, trust=dict(trust, config_sha256="0" * 64))
    _refused(waiver.verify, git(env["control"], "rev-parse", "HEAD^{tree}"), target, trust=trust)
    _refused(waiver.verify, "0" * 40, target, trust=trust)
    for key in (None, keygen(manager_root, "other")[0]):
        _refused(waiver.verify, _commit(env, message, key), target, trust=trust)
    message.write_bytes(message.read_bytes() + b"Signed-off-by: editor\n")
    _refused(waiver.verify, _commit(env, message, env["key"]), target, trust=trust)
    _refused(waiver.verify, approval, target, trust=dict(trust, settings_commit=_land(repo, _profile(pin, "Mo"))))
    removed = _land(repo, {"version": 1})
    _refused(waiver.verify, approval, target, trust=dict(trust, settings_commit=removed), code=PERSON)
    assert waiver.verify(approval, target, trust=trust) == record


@pytest.fixture
def source(tmp_path, monkeypatch):
    signers = b"# one owner\n\nowner ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    pin = sha256(signers).hexdigest()
    trust = dict(project=str(tmp_path), settings_commit="d" * 40, config_path=str(tmp_path / "config"),
                 config_sha256="6" * 64, timeout=4.5, max_commit_bytes=100000)
    config = dict(workspace_id="books", trusted_signers_digest=pin, trusted_signers=str(tmp_path / "signers"),
                  control_root=str(tmp_path / "control"))
    data = SimpleNamespace(trust=trust, config=config, signers=signers, entry=_profile(pin), calls=[], reads=[],
                           raw=b"", delta=0, fault=None, missing=False, result={})

    def entries(root, revision, *, paths, timeout):
        assert (root, revision, list(paths), timeout) == (trust["project"], trust["settings_commit"],
                                                          ["/".join(team_profile.REPO_PATH)], 4.5)
        data.reads.append("tree")
        return {} if data.missing else {paths[0]: ("100644", "7" * 40)}

    def profile(root, oid, max_bytes):
        assert (root, oid, max_bytes) == (trust["project"], "7" * 40, team_profile.MAX_BYTES)
        if data.fault_at == "profile":
            raise gitsafe.GitError("private path")
        return data.entry if type(data.entry) is bytes else json.dumps(data.entry).encode()

    def configuration(path, *, expected_digest):
        assert path == trust["config_path"]
        if data.fault_at == "config":
            raise manager_policy.ManagerError("private config")
        return config, expected_digest

    def public(path, *, repository_code):
        assert (path, repository_code) == (config["trusted_signers"], "trust_root_in_repository")
        if data.fault_at == "signers":
            raise OSError("private path")
        return data.signers

    def sizes(root, ids, *, kind, timeout):
        assert (root, list(ids), kind, timeout) == (config["control_root"], [APPROVAL], "commit", 4.5)
        if data.fault:
            raise data.fault
        return {APPROVAL: len(data.raw) + data.delta}

    def read(root, ids, *, kind, timeout):
        assert (root, list(ids), kind, timeout) == (config["control_root"], [APPROVAL], "commit", 4.5)
        data.reads.append("commit")
        return {APPROVAL: data.raw}

    def signature(current, statement, approval):
        assert current == config and approval == {"statement": statement, "commit": APPROVAL}
        data.calls.append(approval)
        if data.fault_at == "signature":
            raise manager_policy.ManagerError("private message")
        return dict(state="owner_signature_verified", approval_commit=APPROVAL, signers_digest=pin,
                    statement_digest=manager_policy.digest(statement)) | data.result

    data.fault_at = None
    monkeypatch.setattr(waiver, "tree_blobs", entries)
    monkeypatch.setattr(waiver, "read_object", profile)
    monkeypatch.setattr(waiver, "load_config", configuration)
    monkeypatch.setattr(waiver, "public_file", public)
    monkeypatch.setattr(waiver, "blob_sizes", sizes)
    monkeypatch.setattr(waiver, "read_blobs", read)
    monkeypatch.setattr(waiver, "verify_owner", signature)
    return data


def _expected(source, target=TARGET, reason=REASON):
    statement = dict(schema="aegis.team.review-waiver/v1", workspace="books", config_sha256=source.trust["config_sha256"],
                     signers_sha256=source.config["trusted_signers_digest"], person="Tess", reason=reason, target=target)
    body = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    digest = sha256(body).hexdigest()
    message = body + b"\n\nAegis-Manager-Approve: " + digest.encode() + b"\n"
    source.raw = b"tree ignored\n\n" + message
    return message, dict(outcome="excused_by_owner", statement=statement, state="owner_signature_verified",
                         approval_commit=APPROVAL, statement_digest=digest, signers_digest=statement["signers_sha256"])


def test_review_record_stays_rejected(source):
    target = TARGET.copy()
    ledger = _rejection(target)
    before = manager_policy.canonical(team_review.review_record(ledger, target["review_object"])["record"])
    message, expected = _expected(source, target)
    assert waiver.preview(target, REASON, trust=source.trust) == message
    record = waiver.verify(APPROVAL, target, trust=source.trust)
    assert record == expected
    assert not {"pass", "accept", "accepted"}.intersection(manager_policy.canonical(record).decode().split('"'))
    after = team_review.review_record(ledger, target["review_object"])
    assert after["record"]["votes"][0]["verdict"] == "request_changes"
    assert after["round"]["effective_gate"] == "refuse"
    assert manager_policy.canonical(after["record"]) == before


def test_exact_message_and_independent_records(source):
    expected, record = _expected(source)

    def check(_):
        assert waiver.preview(TARGET, REASON, trust=source.trust) == expected
        return waiver.verify(APPROVAL, TARGET, trust=source.trust)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(check, range(2), timeout=10)
    assert type(first) is dict and first == second == record
    first["statement"]["target"]["item"] = "other"
    assert second == check(0) == record
    assert len(source.calls) == 3


def test_each_bound_field_and_signature_receipt(source):
    for target in (TARGET, dict(TARGET, kind="finding", finding="8" * 64),
                   dict(TARGET, kind="missing", report_sha256=None, cause="deadline")):
        _, expected = _expected(source, target)
        assert waiver.verify(APPROVAL, target, trust=source.trust) == expected
        for field, value in target.items():
            if value is None or field == "kind" and target is not TARGET:
                continue
            change = {"kind": "independence", "cross_family": False, "cause": "killed"}.get(field)
            if change is None:
                change = "9" * len(value) if len(value) in (40, 64) else "other"
            _refused(waiver.verify, APPROVAL, dict(target, **{field: change}), trust=source.trust)
    _expected(source)
    _refused(waiver.verify, APPROVAL, TARGET, trust=dict(source.trust, config_sha256="0" * 64))
    source.entry["policy"]["owner_waiver"]["person"] = "Mo"
    _refused(waiver.verify, APPROVAL, TARGET, trust=source.trust)
    assert len(source.calls) == 3
    source.entry["policy"]["owner_waiver"]["person"] = "Tess"
    for key in ("state", "approval_commit", "statement_digest", "signers_digest"):
        source.result = {key: "different"}
        _refused(waiver.verify, APPROVAL, TARGET, trust=source.trust)


def test_one_person_one_key_or_no_signature(source):
    _expected(source)
    pin = source.config["trusted_signers_digest"]
    source.missing = True
    _both(source.trust, code=PERSON)
    source.missing = False
    for entry in ({"version": 1}, _profile("0" * 64), _profile(pin, ["Tess", "Mo"]), b"{",
                  {"version": 1, "policy": {"owner_waiver": {"person": "Tess"}}},
                  b'{"version":1,"version":1}', _profile(pin, "9")):
        source.entry = entry
        _both(source.trust, code=PERSON)
    source.entry = _profile(pin)
    valid = source.signers
    source.signers = valid + b"\n"
    _both(source.trust, code=PERSON)
    for signers in (valid * 2, b"", b"# nobody", b"owner", b"owner ssh-ed25519",
                    valid.replace(b"owner ", b"reader "), valid.replace(b"owner ", b"owner CeRt-AuThority ")):
        source.signers = signers
        source.config["trusted_signers_digest"] = sha256(signers).hexdigest()
        source.entry = _profile(source.config["trusted_signers_digest"])
        _both(source.trust, code=PERSON)
    assert source.calls == []


def test_read_failures_do_not_survive_retry(source):
    _, expected = _expected(source)
    for stage in ("profile", "config", "signers", "signature"):
        source.fault_at = stage
        if stage != "signature":
            _refused(waiver.preview, TARGET, REASON, trust=source.trust)
        _refused(waiver.verify, APPROVAL, TARGET, trust=source.trust)
        source.fault_at = None
        assert waiver.verify(APPROVAL, TARGET, trust=source.trust) == expected


def test_inputs_checked_before_reads(source):
    for change in (dict(extra=True), dict(head="A" * 40), dict(tree="c" * 64), dict(item=True), dict(policy="a"),
                   dict(attempt="round"), dict(cross_family=1), dict(kind=[])):
        _both(source.trust, dict(TARGET, **change))
    _both(source.trust, {k: v for k, v in TARGET.items() if k != "finding"})
    for change in (dict(extra=1), dict(project="."), dict(config_path="relative"), dict(config_sha256="a"),
                   dict(settings_commit=TARGET["head"]), dict(settings_commit="HEAD"), dict(timeout=False),
                   dict(timeout=0), dict(timeout=float("nan")), dict(timeout=float("inf")), dict(timeout=-1),
                   dict(max_commit_bytes=True), dict(max_commit_bytes=1.0), dict(max_commit_bytes=0)):
        _both(dict(source.trust, **change))
    for oid in ([], True, "HEAD", "A" * 40, "a" * 39):
        _refused(waiver.verify, oid, TARGET, trust=source.trust)
    assert source.reads == []


def test_exact_reason_and_every_message_byte(source):
    for reason in ("", "  ", "one\ntwo", "x\u2028y", "x\x00y", "a" * 201, "gh" + "p_" + "a" * 36, True, None):
        _refused(waiver.preview, TARGET, reason, trust=source.trust)
        _expected(source, reason=reason)
        _refused(waiver.verify, APPROVAL, TARGET, trust=source.trust)
    _expected(source)
    raw = source.raw
    for changed in (raw[:-1], raw + b"another sentence", raw + b"Signed-off-by: editor\n", b"no message",
                    raw.replace(b"myself", b"Myself"), raw.replace(b'{"config', b'{"reason":"x","config'),
                    b"x\n\n[]", b"x\n\n{}", b"x\n\n\xff", b"x\n\n" + b"x" * 65537):
        source.raw = changed
        _refused(waiver.verify, APPROVAL, TARGET, trust=source.trust)
    assert not source.calls


def test_failure_and_read_budget(source):
    _, expected = _expected(source)
    for failure in (gitsafe.GitError("missing"), gitsafe.GitError("wrong kind"),
                    FileNotFoundError("/private/git"), TimeoutError("private")):
        source.fault = failure
        _refused(waiver.verify, APPROVAL, TARGET, trust=source.trust)
    source.fault = None
    trust = dict(source.trust, max_commit_bytes=len(source.raw) - 1)
    _refused(waiver.verify, APPROVAL, TARGET, trust=trust)
    assert "commit" not in source.reads
    source.delta = 1
    _refused(waiver.verify, APPROVAL, TARGET, trust=source.trust)
    assert not source.calls
    source.delta = 0
    assert waiver.verify(APPROVAL, TARGET, trust=dict(trust, max_commit_bytes=len(source.raw))) == expected


def test_obligation_kinds(source):
    causes = ("no_verdict window_exceeded program_failed report_too_large result_unreadable unavailable killed "
              "family_mismatch family_unproven input_too_large start_failed deadline launcher_lost owner_stop")
    missing = dict(TARGET, kind="missing", report_sha256=None, cause="deadline")
    finding = dict(TARGET, kind="finding", finding="8" * 64)
    independent = dict(TARGET, kind="independence")
    for target in (TARGET, independent, finding, dict(TARGET, cross_family=False),
                   *(dict(missing, cause=name) for name in causes.split())):
        message, expected = _expected(source, target)
        assert waiver.preview(target, REASON, trust=source.trust) == message
        assert waiver.verify(APPROVAL, target, trust=source.trust) == expected
    for bad in (dict(missing, report_sha256=TARGET["report_sha256"]), dict(TARGET, report_sha256=None),
                dict(TARGET, report_sha256="short"), dict(finding, finding=None), dict(finding, finding="short"),
                dict(TARGET, finding=finding["finding"]), dict(independent, cross_family=False),
                dict(TARGET, cause="deadline"), dict(TARGET, kind="unknown"),
                *(dict(missing, cause=name) for name in ("verdict", "content_filter", "other", None))):
        _both(source.trust, bad)
