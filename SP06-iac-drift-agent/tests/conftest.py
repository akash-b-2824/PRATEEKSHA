import pytest

from sp06.config import Settings


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def cfg(tmp_path, clock):
    return Settings(runs_root=tmp_path / "runs", clock=clock)


REQ = {"owner": "akash", "region": "us-east-1", "environment": "sandbox", "budget_usd_month": 20}
