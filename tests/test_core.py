import pytest
from vulnproof.cli import evaluate

def test_exact_match_is_not_exploitability_claim():
 r=evaluate({"assets":[{"asset_id":"a","components":[{"name":"libx","version":"1.0","ecosystem":"pypi"}]}]},{"advisories":[{"id":"CVE-X","package":"libx","ecosystem":"pypi","affected_versions":["1.0"]}]})
 assert r["results"][0]["status"]=="potential_match"
 assert "No reachability or exploitability claim." in r["results"][0]["limitations"]

def test_non_match_is_empty():
 assert evaluate({"assets":[{"components":[{"name":"x","version":"2","ecosystem":"npm"}]}]},{"advisories":[]})["results"]==[]

def test_reject_malformed_component():
 with pytest.raises(ValueError): evaluate({"assets":[{"components":[{"name":"x"}]}]},{"advisories":[]})
