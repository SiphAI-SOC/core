"""Paket kökü: ``import siphai_core as sc`` çalışmalı ve temel API'yi sunmalı."""

import siphai_core as sc


def test_top_level_package_api():
    assert callable(sc.get_settings)
    assert callable(sc.setup_logging)
    assert sc.Settings is not None
    assert sc.__version__
