import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import pytest
from soc import store, confidence

@pytest.fixture(autouse=True)
def fresh():
    """테스트마다 상태를 초기값으로 되돌린다."""
    store.reset(); confidence.VOTER = None
    yield
    confidence.VOTER = None
