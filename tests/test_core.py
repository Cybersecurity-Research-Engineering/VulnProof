import pytest

from vulnproof.cli import evaluate


def test_exact_match_is_not_exploitability_claim():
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
    assert "No reachability or exploitability claim." in result["results"][0]["limitations"]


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


def test_rejects_non_string_affected_versions():
    with pytest.raises(ValueError):
        evaluate(
            {"assets": []},
            {
                "advisories": [
                    {
                        "id": "CVE-X",
                        "package": "x",
                        "ecosystem": "pypi",
                        "affected_versions": [1],
                    }
                ]
            },
        )


def test_rejects_duplicate_advisory_ids():
    advisory = {
        "id": "CVE-X",
        "package": "x",
        "ecosystem": "pypi",
        "affected_versions": ["1"],
    }
    with pytest.raises(ValueError):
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
