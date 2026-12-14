"""Public policy regressions for redacted and bounded ambient Git names."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from aegis_core import gitsafe, gitsafe_policy, gitsafe_run


class InterruptedEnvironment(dict):
    def items(self):
        yield from super().items()
        raise RuntimeError("never-display-inspection-details")


def _named(labels, omitted=0):
    label = ", ".join(labels)
    if omitted:
        label += f" (+{omitted} more)"
    return ("ambient_git_environment", f"Ambient Git environment refused: {label}.",
            f"Unset {label} in the environment, then retry.")


def _observe(source, entries, root):
    values = dict(entries)
    clean = {"LANG": "C"}
    if source == "ordinary":
        frozen, refusal = gitsafe_policy.classify_ambient(values)
        assert frozen == {}
        assert gitsafe_policy.classify_ambient(clean) == (clean, None)
        return refusal

    request = gitsafe_run.request_environment
    options = dict(profile="strict/effect", root=root, allowed=gitsafe_run.AMBIENT_ENV)
    if source == "inherited":
        baseline = gitsafe_run.request_environment(clean, **options)
        # Revalidate synthetic inherited provenance through the public constructor.
        proof = dict(kind="git", roots=baseline.roots, repository=baseline.repository,
                     origin=baseline.origin, values=baseline, source=values, bindings={})
        retry = baseline
        values = gitsafe_run.Environment(values, proof)
    else:
        options["repository"] = {"dirs": (str(root),)}
        retry = clean
        if source == "interrupted":
            values = InterruptedEnvironment(values)
            options["environ_type"] = InterruptedEnvironment
            request = gitsafe_policy.request_environment
    with pytest.raises(gitsafe.GitError) as caught:
        request(values, **options)
    error = caught.value
    assert error.process_started is False and error.effect_process_started is False
    assert request(retry, **options)["LANG"] == "C"
    return error.code, str(error), error.next_action


def test_ambient_name_diagnostics(tmp_path):
    pieces = ("A1b2C3d4", "E5f6G7h8I9", "j0K1l2M3")
    value = "never-display-selector-value"
    trace = [("GIT_TRACE_" + "ghp_" + "\u200b".join(pieces), "<GIT_TRACE* name>"),
             ("GIT_TRACE_\u2028fixture", "<GIT_TRACE* name>"),
             ("GIT_TRACE_fixture", "GIT_TRACE* (GIT_TRACE_fixture)")]
    effect = trace + [("BASH_FUNC_\u2060fixture%%", "<BASH_FUNC_* name>"),
                      ("DYLD_\udcfffixture", "<DYLD_* name>"),
                      ("GIT_CONFIG_\u200dfixture", "<GIT_CONFIG_* name>"),
                      ("GIT_DIR", "GIT_DIR"),
                      ("LD_" + "ghp_" + "\u200b".join(pieces), "<LD_* name>"),
                      ("LD_\u00a0fixture", "<LD_* name>"),
                      ("LD_PRELOAD", "LD_PRELOAD")]
    ordinary_limit = ("ambient_environment_too_large", "Ambient environment has too many variables.",
                      "Reduce the environment to at most 512 variables, then retry.")
    inherited_limit = ("effect_environment_limit", "Git operation effect environment exceeds supported limits.",
                       "Reduce the supplied environment to bounded string entries; no effect process started.")

    cases = {}
    for source, pairs in (("ordinary", trace), ("fresh", effect), ("inherited", effect)):
        pairs = sorted(pairs)
        cases[source, "families"] = ([(key, value if index % 2 else "")
                                      for index, (key, _) in enumerate(pairs)],
                                     _named([label for _, label in pairs]))
        prefix = "GIT_TRACE_" if source == "ordinary" else "GIT_CONFIG_KEY_"
        safe = [f"{prefix}{index:03d}" for index in range(510)]
        keys = safe + [prefix + "Z\u200bfixture", prefix + "Z\u2060other"]
        family = "GIT_TRACE" if source == "ordinary" else "GIT_CONFIG_"
        labels = ([f"GIT_TRACE* ({key})" for key in safe] if source == "ordinary" else safe)
        labels += [f"<{family}* name>"] * 2
        extra = [prefix + "z\u200bfixture", prefix + "zzfixture", prefix + "zzzfixture"]
        if source == "fresh":
            keys.insert(1, "UNRELATED")
        cases[source, "at capacity"] = ([(key, "") for key in keys], _named(labels))
        overflow = {"ordinary": ordinary_limit, "fresh": _named(labels, 3), "inherited": inherited_limit}
        cases[source, "over capacity"] = ([(key, "") for key in keys + extra], overflow[source])
    cases["interrupted", "over capacity"] = cases["fresh", "over capacity"]

    start = Barrier(2, timeout=10)

    def check_order(reverse):
        start.wait()
        failures = []
        for (source, case), (entries, expected) in cases.items():
            observed = _observe(source, entries[::-1] if reverse else entries, tmp_path)
            if observed != expected or any(fragment in field for field in observed[1:]
                                           for fragment in (*pieces, value)):
                failures.append((source, case))
        return failures

    with ThreadPoolExecutor(max_workers=2) as pool:
        forward = pool.submit(check_order, False)
        reverse = pool.submit(check_order, True)
        assert (forward.result(timeout=20), reverse.result(timeout=20)) == ([], [])


@pytest.mark.parametrize("separator", ["\u034f", "\ufe0f", "\U000e0100"],
                         ids=["grapheme-joiner", "variation-selector", "supplementary-selector"])
def test_printable_ignorable_names_use_family_labels(tmp_path, separator):
    pieces = ("A1b2C3d4", "E5f6G7h8I9", "j0K1l2M3")
    split = "ghp_" + separator.join(pieces)
    trace = ("GIT_TRACE_" + split, "")
    loader = ("LD_" + split, "never-display-selector-value")
    assert _observe("ordinary", [trace], tmp_path) == _named(["<GIT_TRACE* name>"])
    for source in ("fresh", "inherited"):
        assert _observe(source, [loader, trace], tmp_path) == _named(["<GIT_TRACE* name>", "<LD_* name>"])


def test_literal_selector_punctuation_cannot_spoof_a_remainder(tmp_path):
    keys = [f"LD_FIXTURE_{index:03d}" for index in range(520)]
    literal = keys[511] + " (+8 more)"
    for reverse in (False, True):
        real = [(key, "") for key in keys]
        spoof = [(key, "") for key in keys[:511] + [literal]]
        if reverse:
            real.reverse()
            spoof.reverse()
        real_diagnostic = _observe("fresh", real, tmp_path)
        literal_diagnostic = _observe("fresh", spoof, tmp_path)
        assert real_diagnostic == _named(keys[:512], omitted=8)
        assert literal_diagnostic == _named(keys[:511] + ['"' + literal + '"'])

    names = [("GIT_TRACE_comma,fixture", 'GIT_TRACE* ("GIT_TRACE_comma,fixture")'),
             ("GIT_TRACE_paren)fixture", 'GIT_TRACE* ("GIT_TRACE_paren)fixture")'),
             ("GIT_TRACE_plus+fixture", 'GIT_TRACE* ("GIT_TRACE_plus+fixture")')]
    for source in ("ordinary", "fresh", "inherited"):
        assert _observe(source, [(key, "") for key, _ in names], tmp_path) == _named(
            [label for _, label in names])


def test_overlong_names_keep_family_labels_and_order(tmp_path):
    entries = [("LD_PRELOAD", ""), ("LD_" + "x" * 65536, ""),
               ("DYLD_" + "x" * 65536, ""), ("LD_" + "y" * 65536, "")]
    expected = _named(["<overlong DYLD_* name>", "<overlong LD_* name>",
                       "<overlong LD_* name>", "LD_PRELOAD"])
    assert _observe("fresh", entries, tmp_path) == expected
    assert _observe("fresh", entries[::-1], tmp_path) == expected
