import os

import pytest


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.getoption("-m", default=None) and os.getenv("RUN_LIVE_TESTS") == "1":
        return
    skip_integration = pytest.mark.skip(reason="use RUN_LIVE_TESTS=1 and -m integration to run")
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip_integration)
