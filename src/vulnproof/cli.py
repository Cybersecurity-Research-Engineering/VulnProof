from __future__ import annotations
import argparse, json, sys
from pathlib import Path

MAX_BYTES = 10_000_000


def reject_json_constant(token):
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def load(path):
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path}: exceeds 10 MB")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    obj = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=reject_json_constant,
    )
    if not isinstance(obj, dict):
        raise ValueError(f"{path}: expected object")
    return obj


def evaluate(inventory, feed):
    assets, advisories = inventory.get("assets"), feed.get("advisories")
    if not isinstance(assets, list) or not isinstance(advisories, list):
        raise ValueError("assets and advisories must be arrays")

    validated_advisories = []
    seen_advisory_ids = set()
    for index, advisory in enumerate(advisories):
        if not isinstance(advisory, dict) or not all(
            isinstance(advisory.get(key), str) and advisory[key]
            for key in ("id", "package", "ecosystem")
        ):
            raise ValueError(f"advisories[{index}] requires id/package/ecosystem")
        versions = advisory.get("affected_versions")
        if not isinstance(versions, list) or any(
            not isinstance(version, str) or not version for version in versions
        ):
            raise ValueError(f"advisories[{index}].affected_versions must contain non-empty strings")
        if advisory["id"] in seen_advisory_ids:
            raise ValueError(f"duplicate advisory id: {advisory['id']}")
        seen_advisory_ids.add(advisory["id"])
        validated_advisories.append(advisory)

    results = []
    seen_asset_ids = set()
    for asset_index, asset in enumerate(assets):
        if not isinstance(asset, dict) or not isinstance(asset.get("components"), list):
            raise ValueError(f"assets[{asset_index}].components must be an array")
        asset_id = asset.get("asset_id")
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise ValueError(f"assets[{asset_index}] requires a non-empty asset_id")
        if asset_id in seen_asset_ids:
            raise ValueError(f"duplicate asset_id: {asset_id}")
        seen_asset_ids.add(asset_id)

        for component_index, component in enumerate(asset["components"]):
            if not isinstance(component, dict) or not all(
                isinstance(component.get(key), str) and component[key]
                for key in ("name", "version", "ecosystem")
            ):
                raise ValueError(f"component {asset_index}:{component_index} requires name/version/ecosystem")
            for advisory in validated_advisories:
                if (
                    advisory["package"] == component["name"]
                    and advisory["ecosystem"] == component["ecosystem"]
                    and component["version"] in advisory["affected_versions"]
                ):
                    results.append({
                        "asset_id": asset_id,
                        "package": component["name"],
                        "version": component["version"],
                        "ecosystem": component["ecosystem"],
                        "advisory_id": advisory["id"],
                        "status": "potential_match",
                        "confidence": "limited_exact_version",
                        "evidence": {"match": "exact_version_string"},
                        "limitations": [
                            "No version-range or vendor-backport evaluation.",
                            "No reachability or exploitability claim.",
                        ],
                    })

    results.sort(key=lambda item: (
        item["asset_id"], item["ecosystem"], item["package"], item["version"], item["advisory_id"]
    ))
    return {
        "schema_version": "1.0",
        "mode": "offline_only",
        "network_activity": False,
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--advisories", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        output = json.dumps(
            evaluate(load(args.inventory), load(args.advisories)),
            indent=2,
            sort_keys=True,
        ) + "\n"
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"vuln-proof: refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
