import pytest

from vulnproof.cli import (
    ComparisonUnavailable,
    _arch_compare,
    _debian_compare,
    _evaluate_range,
    _pep440_compare,
    _rpm_compare,
    _semver_compare,
    compare_versions,
    evaluate,
)


def test_legacy_exact_match_is_not_exploitability_claim():
    result = evaluate(
        {
            "assets": [
                {
                    "asset_id": "a",
                    "components": [{"name": "libx", "version": "1.0", "ecosystem": "pypi"}],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "CVE-X",
                    "package": "libx",
                    "ecosystem": "pypi",
                    "affected_versions": ["1.0"],
                }
            ]
        },
    )
    assert result["results"][0]["status"] == "potential_match"
    assert "not proof of runtime reachability or exploitability" in " ".join(
        result["results"][0]["limitations"]
    )


def test_non_match_is_empty():
    result = evaluate(
        {
            "assets": [
                {
                    "asset_id": "asset-1",
                    "components": [{"name": "x", "version": "2", "ecosystem": "npm"}],
                }
            ]
        },
        {"advisories": []},
    )
    assert result["results"] == []


def test_reject_malformed_component():
    with pytest.raises(ValueError):
        evaluate(
            {"assets": [{"asset_id": "asset-1", "components": [{"name": "x"}]}]},
            {"advisories": []},
        )


def test_rejects_duplicate_advisory_ids():
    advisory = {
        "id": "CVE-X",
        "package": "x",
        "ecosystem": "pypi",
        "affected_versions": ["1"],
    }
    with pytest.raises(ValueError, match="duplicate advisory id"):
        evaluate({"assets": []}, {"advisories": [advisory, advisory]})


def test_rejects_invalid_asset_identity():
    with pytest.raises(ValueError):
        evaluate({"assets": [{"asset_id": [], "components": []}]}, {"advisories": []})


def test_rejects_missing_asset_identity():
    with pytest.raises(ValueError, match="requires a non-empty asset_id"):
        evaluate({"assets": [{"components": []}]}, {"advisories": []})


def test_rejects_duplicate_asset_identity():
    asset = {"asset_id": "same", "components": []}
    with pytest.raises(ValueError, match="duplicate asset_id"):
        evaluate({"assets": [asset, asset]}, {"advisories": []})


def test_semver_prerelease_precedes_final_release():
    assert _semver_compare("2.0.0-rc.1", "2.0.0") < 0
    assert _semver_compare("2.0.0+build.1", "2.0.0+build.2") == 0


def test_semver_rejects_non_semver_and_numeric_leading_zero():
    with pytest.raises(ComparisonUnavailable):
        _semver_compare("1.0", "1.0.0")
    with pytest.raises(ComparisonUnavailable):
        _semver_compare("1.0.0-01", "1.0.0")


def test_pep440_prerelease_and_postrelease_ordering():
    assert _pep440_compare("1.0rc1", "1.0") < 0
    assert _pep440_compare("1.0.post1", "1.0") > 0


def test_debian_epoch_tilde_and_revision_ordering():
    assert _debian_compare("1.0~rc1-1", "1.0-1") < 0
    assert _debian_compare("1:0.1-1", "99.0-1") > 0
    assert _debian_compare("1.0-2", "1.0-10") < 0


def test_rpm_evr_epoch_tilde_and_caret_ordering():
    assert _rpm_compare("1.0~rc1-1.el9", "1.0-1.el9") < 0
    assert _rpm_compare("1:0.1-1.el9", "99.0-1.el9") > 0
    assert _rpm_compare("1.0-1.el9", "1.0^git1-1.el9") < 0
    assert _rpm_compare("1.0^git1-1.el9", "1.0.1-1.el9") < 0


def test_arch_pkgrel_and_epoch_ordering():
    assert _arch_compare("1.0-1", "1.0-2") < 0
    assert _arch_compare("1:0.1-1", "99.0-1") > 0
    # libalpm compares pkgrel only when it is available on both sides.
    assert _arch_compare("1.0", "1.0-9") == 0


def test_ecosystem_dispatch_is_release_scoped_and_distro_aware():
    assert compare_versions("1.0~rc1-1", "1.0-1", "ECOSYSTEM", "Debian:12") < 0
    assert compare_versions("1.0-1.el9", "1.0-2.el9", "ECOSYSTEM", "Rocky Linux:9") < 0
    assert compare_versions("1.0-1", "1.0-2", "ECOSYSTEM", "Arch Linux") < 0
    with pytest.raises(ComparisonUnavailable):
        compare_versions("1.0", "2.0", "ECOSYSTEM", "Maven")


def test_osv_pypi_ecosystem_range_is_half_open_at_fixed_version():
    inventory = {
        "assets": [
            {
                "asset_id": "host-1",
                "components": [{"name": "requests", "version": "2.28.0", "ecosystem": "PyPI"}],
            }
        ]
    }
    feed = {
        "advisories": [
            {
                "id": "PYSEC-2026-1",
                "affected": [
                    {
                        "package": {"name": "requests", "ecosystem": "PyPI"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "2.20"}, {"fixed": "2.29"}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    result = evaluate(inventory, feed)
    assert result["summary"]["potential_matches"] == 1
    assert result["results"][0]["match"] == "ECOSYSTEM_range"

    inventory["assets"][0]["components"][0]["version"] = "2.29"
    result = evaluate(inventory, feed)
    assert result["results"] == []


def test_osv_semver_range_supports_multiple_affected_windows():
    range_record = {
        "type": "SEMVER",
        "events": [
            {"introduced": "1.0.0"},
            {"fixed": "1.0.3"},
            {"introduced": "2.0.0"},
            {"fixed": "2.1.0"},
        ],
    }
    assert _evaluate_range("1.0.2", range_record, "npm") is True
    assert _evaluate_range("1.0.3", range_record, "npm") is False
    assert _evaluate_range("2.0.5", range_record, "npm") is True
    assert _evaluate_range("2.1.0", range_record, "npm") is False


def test_osv_debian_ecosystem_range_uses_dpkg_semantics():
    inventory = {
        "assets": [
            {
                "asset_id": "debian-12",
                "components": [
                    {"name": "openssl", "version": "3.0.14-1~deb12u1", "ecosystem": "Debian:12"}
                ],
            }
        ]
    }
    feed = {
        "advisories": [
            {
                "id": "DSA-EXAMPLE",
                "affected": [
                    {
                        "package": {"name": "openssl", "ecosystem": "Debian:12"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "3.0.14-1~deb12u2"},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    assert evaluate(inventory, feed)["summary"]["potential_matches"] == 1


def test_osv_rpm_ecosystem_range_uses_evr_semantics():
    inventory = {
        "assets": [
            {
                "asset_id": "rocky-9",
                "components": [
                    {"name": "openssl", "version": "1:3.0.7-27.el9", "ecosystem": "Rocky Linux:9"}
                ],
            }
        ]
    }
    feed = {
        "advisories": [
            {
                "id": "RLSA-EXAMPLE",
                "affected": [
                    {
                        "package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "1:3.0.7-28.el9"},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    assert evaluate(inventory, feed)["summary"]["potential_matches"] == 1


def test_osv_arch_ecosystem_range_uses_alpm_version_semantics():
    inventory = {
        "assets": [
            {
                "asset_id": "arch-1",
                "components": [{"name": "openssl", "version": "3.4.0-1", "ecosystem": "Arch Linux"}],
            }
        ]
    }
    feed = {
        "advisories": [
            {
                "id": "ARCH-EXAMPLE",
                "affected": [
                    {
                        "package": {"name": "openssl", "ecosystem": "Arch Linux"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "0"}, {"fixed": "3.4.0-2"}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    assert evaluate(inventory, feed)["summary"]["potential_matches"] == 1


def test_unsupported_ecosystem_range_is_inconclusive_not_safe():
    result = evaluate(
        {
            "assets": [
                {
                    "asset_id": "maven-host",
                    "components": [{"name": "org.example:lib", "version": "1.2.0", "ecosystem": "Maven"}],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "GHSA-EXAMPLE",
                    "affected": [
                        {
                            "package": {"name": "org.example:lib", "ecosystem": "Maven"},
                            "ranges": [
                                {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}
                            ],
                        }
                    ],
                }
            ]
        },
    )
    assert result["summary"]["inconclusive"] == 1
    assert result["results"][0]["status"] == "inconclusive"


def test_last_affected_boundary_is_inclusive():
    range_record = {
        "type": "SEMVER",
        "events": [{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}],
    }
    assert _evaluate_range("1.2.0", range_record, "npm") is True
    assert _evaluate_range("1.2.1", range_record, "npm") is False


def test_limit_is_exclusive_and_unbounded_star_is_allowed():
    finite = {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"limit": "2.0.0"}]}
    unbounded = {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"limit": "*"}]}
    assert _evaluate_range("1.9.0", finite, "npm") is True
    assert _evaluate_range("2.0.0", finite, "npm") is False
    assert _evaluate_range("9.0.0", unbounded, "npm") is True


def test_pypi_name_normalization_is_applied():
    result = evaluate(
        {
            "assets": [
                {
                    "asset_id": "a",
                    "components": [{"name": "My_Package", "version": "1.0", "ecosystem": "PyPI"}],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "PYSEC-EXAMPLE",
                    "affected": [
                        {
                            "package": {"name": "my.package", "ecosystem": "PyPI"},
                            "versions": ["1.0"],
                        }
                    ],
                }
            ]
        },
    )
    assert result["summary"]["potential_matches"] == 1


def test_osv_wildcard_package_name_matches_ecosystem():
    result = evaluate(
        {
            "assets": [
                {
                    "asset_id": "a",
                    "components": [{"name": "anything", "version": "1.0.0", "ecosystem": "npm"}],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "OSV-ALL-NPM",
                    "affected": [
                        {
                            "package": {"name": "*", "ecosystem": "npm"},
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            ]
        },
    )
    assert result["summary"]["potential_matches"] == 1


def test_osv_package_url_mismatch_prevents_identity_match():
    result = evaluate(
        {
            "assets": [
                {
                    "asset_id": "a",
                    "components": [
                        {
                            "name": "leftpad",
                            "version": "1.0.0",
                            "ecosystem": "npm",
                            "purl": "pkg:npm/leftpad",
                        }
                    ],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "GHSA-PURL",
                    "affected": [
                        {
                            "package": {
                                "name": "leftpad",
                                "ecosystem": "npm",
                                "purl": "pkg:npm/other-package",
                            },
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            ]
        },
    )
    assert result["results"] == []


def test_duplicate_component_records_do_not_duplicate_results():
    component = {"name": "x", "version": "1", "ecosystem": "pypi"}
    result = evaluate(
        {"assets": [{"asset_id": "a", "components": [component, component]}]},
        {"advisories": [{"id": "CVE-X", "package": "x", "ecosystem": "pypi", "affected_versions": ["1"]}]},
    )
    assert len(result["results"]) == 1


def test_range_requires_introduced_event_and_single_key_events():
    with pytest.raises(ValueError, match="introduced"):
        _evaluate_range("1.0.0", {"type": "SEMVER", "events": [{"fixed": "2.0.0"}]}, "npm")
    with pytest.raises(ValueError, match="exactly one"):
        _evaluate_range(
            "1.0.0",
            {"type": "SEMVER", "events": [{"introduced": "0", "fixed": "2.0.0"}]},
            "npm",
        )


def test_git_ranges_are_inconclusive_without_repository_ancestry():
    result = evaluate(
        {
            "assets": [
                {
                    "asset_id": "a",
                    "components": [{"name": "x", "version": "abc", "ecosystem": "PyPI"}],
                }
            ]
        },
        {
            "advisories": [
                {
                    "id": "GIT-EXAMPLE",
                    "affected": [
                        {
                            "package": {"name": "x", "ecosystem": "PyPI"},
                            "ranges": [
                                {
                                    "type": "GIT",
                                    "repo": "https://example.invalid/repo",
                                    "events": [
                                        {"introduced": "0123456789012345678901234567890123456789"},
                                        {"fixed": "1123456789012345678901234567890123456789"},
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        },
    )
    assert result["summary"]["inconclusive"] == 1
