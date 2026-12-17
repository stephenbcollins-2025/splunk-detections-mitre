import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import sigma_check  # noqa: E402


def test_every_splunk_rule_has_a_matching_sigma_rule():
    assert sigma_check.pairing_errors() == []


def test_sigma_collection_converts_to_splunk():
    pytest.importorskip("sigma.backends.splunk")
    queries = sigma_check.convert()
    assert len(queries) >= 10
    assert all(q.strip() for q in queries)
