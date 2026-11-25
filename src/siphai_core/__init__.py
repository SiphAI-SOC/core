"""SiphAI Core — AI-Managed SOC Triage Alert System.

Usage: ``import siphai_core as sc``. Top-level exports stay light
(config + logging); import subpackages for services and integrations::

    from siphai_core.core.services.aggregator import AggregatorService
    from siphai_core.integrations.elasticsearch import ElasticsearchService
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

try:
    __version__ = _pkg_version("siphai-core")
except PackageNotFoundError:  # running from a source checkout, not installed
    __version__ = "0.0.0.dev0"

from siphai_core.core.config.settings import Settings, get_settings
from siphai_core.core.logging_config import setup_logging

__all__ = ["Settings", "get_settings", "setup_logging"]
