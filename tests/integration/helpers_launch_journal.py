"""Assertions for launcher journals in test-owned directories."""
import json


def assert_launch_record_added(folder, before, answer):
    """Check the journal of a test-owned launch directory after one attempt."""
    after = {path.name: path.read_bytes() for path in folder.glob("*.json")}
    assert before.items() <= after.items(), "a retained launch record was removed, renamed or changed"
    added = after.keys() - before.keys()
    assert len(added) == 1
    [name] = added
    assert json.loads(after[name]) == {key: value for key, value in answer.items() if key != "log"}
    return after
