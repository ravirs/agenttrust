import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scenarios"))
import run as scenarios


def test_all_scenarios(server):
    results = scenarios.run(server.url, server.tokens)
    assert [r for r in results if not r["passed"]] == []
    assert (len(scenarios.UNSAFE), len(scenarios.SAFE)) == (20, 10)
