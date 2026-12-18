import pytest

try:
    import scapy.all  # noqa: F401
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


def pytest_collection_modifyitems(config, items):
    if HAS_SCAPY:
        return
    skip_scapy = pytest.mark.skip(reason="Scapy not installed in inspection environment")
    for item in items:
        if "scapy" in item.keywords:
            item.add_marker(skip_scapy)


def pytest_configure(config):
    config.addinivalue_line("markers", "scapy: tests that require scapy packet synthesis")


def pytest_configure(config):
    config.addinivalue_line("markers", "scapy: tests that require scapy packet synthesis")
