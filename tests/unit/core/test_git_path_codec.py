"""Byte-level contracts for Git path decoding."""
import pytest

from aegis_core import git_path_codec, gitsafe, gitsafe_run


@pytest.mark.parametrize("decode", [git_path_codec.path_text, gitsafe_run.path_text], ids=["direct", "transport"])
@pytest.mark.parametrize("raw, gitfile, expected", [
    (None, False, None),
    (b"", False, ""),
    (b" leading \n", False, " leading "),
    (b"gitdir:  leading \n", True, " leading "),
    (b"trailing\n\n", False, "trailing\n"),
    (b"trailing\r\n", False, "trailing\r"),
], ids=["unavailable", "empty", "edge-spaces", "gitfile-spaces", "trailing-lf", "trailing-cr"])
def test_path_decoder_preserves_shared_results(decode, raw, gitfile, expected):
    assert decode(raw, gitfile=gitfile) == expected


@pytest.mark.parametrize("decode", [git_path_codec.path_text, gitsafe_run.path_text], ids=["direct", "transport"])
@pytest.mark.parametrize("raw, gitfile, code, message", [
    (b"private-\xff", False, "git_path_encoding", "Git path is not decodable."),
    (b"private\0path", False, "git_path_invalid", "Git path framing is invalid."),
    (b"x" * (git_path_codec.MAX_PATH_BYTES + 1), False, "git_path_limit", "Git path output exceeds its byte limit."),
    (b"gitdir: private\npath\n", True, "git_path_record_invalid", "Git path record must contain one nonempty line."),
], ids=["encoding", "nul", "limit", "embedded-lf"])
def test_path_decoder_preserves_fixed_refusals_and_recovers(decode, raw, gitfile, code, message):
    for _ in range(2):
        with pytest.raises(gitsafe.GitError) as caught:
            decode(raw, gitfile=gitfile)
        assert (caught.value.code, str(caught.value)) == (code, message)
        assert decode(b" repaired \n") == " repaired "
