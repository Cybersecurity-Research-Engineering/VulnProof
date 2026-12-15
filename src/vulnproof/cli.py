from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

MAX_BYTES = 10_000_000
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
RPM_ECOSYSTEMS = {
    "almalinux",
    "alpaquita",
    "azure linux",
    "mageia",
    "opensuse",
    "photon os",
    "red hat",
    "rocky linux",
    "suse",
}
DEBIAN_ECOSYSTEMS = {"debian", "ubuntu", "raspberry pi os"}
SEMVER_ECOSYSTEMS = {"npm", "go", "crates.io", "swifturl", "kubernetes"}


class ComparisonUnavailable(ValueError):
    """The input cannot be compared safely with a known version scheme."""


def reject_json_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def load(path: str | Path) -> dict[str, Any]:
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


def _cmp(left: Any, right: Any) -> int:
    return (left > right) - (left < right)


def _parse_semver(value: str) -> tuple[int, int, int, tuple[str, ...] | None]:
    match = SEMVER_RE.fullmatch(value)
    if not match:
        raise ComparisonUnavailable(f"not a strict SemVer 2.0 version: {value!r}")
    major, minor, patch = (int(match.group(i)) for i in (1, 2, 3))
    prerelease = tuple(match.group(4).split(".")) if match.group(4) else None
    if prerelease:
        for identifier in prerelease:
            if identifier.isdigit() and len(identifier) > 1 and identifier.startswith("0"):
                raise ComparisonUnavailable(f"numeric SemVer prerelease identifier has a leading zero: {value!r}")
    return major, minor, patch, prerelease


def _semver_compare(left: str, right: str) -> int:
    if left == "0":
        return -1 if right != "0" else 0
    if right == "0":
        return 1
    lver = _parse_semver(left)
    rver = _parse_semver(right)
    core = _cmp(lver[:3], rver[:3])
    if core:
        return core
    lp, rp = lver[3], rver[3]
    if lp is None and rp is None:
        return 0
    if lp is None:
        return 1
    if rp is None:
        return -1
    for lpart, rpart in zip(lp, rp):
        if lpart == rpart:
            continue
        lnum, rnum = lpart.isdigit(), rpart.isdigit()
        if lnum and rnum:
            return _cmp(int(lpart), int(rpart))
        if lnum != rnum:
            return -1 if lnum else 1
        return _cmp(lpart, rpart)
    return _cmp(len(lp), len(rp))


def _pep440_compare(left: str, right: str) -> int:
    try:
        return _cmp(Version(left), Version(right))
    except InvalidVersion as exc:
        raise ComparisonUnavailable(f"invalid PEP 440 version: {exc}") from exc


def _debian_order_char(char: str) -> int:
    if char == "~":
        return -1
    if not char:
        return 0
    code = ord(char)
    return code if char.isalpha() else code + 256


def _debian_part_compare(left: str, right: str) -> int:
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            lc = left[i] if i < len(left) and not left[i].isdigit() else ""
            rc = right[j] if j < len(right) and not right[j].isdigit() else ""
            result = _cmp(_debian_order_char(lc), _debian_order_char(rc))
            if result:
                return result
            if lc:
                i += 1
            if rc:
                j += 1
        while i < len(left) and left[i] == "0":
            i += 1
        while j < len(right) and right[j] == "0":
            j += 1
        i_end, j_end = i, j
        while i_end < len(left) and left[i_end].isdigit():
            i_end += 1
        while j_end < len(right) and right[j_end].isdigit():
            j_end += 1
        ldigits, rdigits = left[i:i_end], right[j:j_end]
        result = _cmp(len(ldigits), len(rdigits))
        if not result:
            result = _cmp(ldigits, rdigits)
        if result:
            return result
        i, j = i_end, j_end
    return 0


def _split_epoch(value: str) -> tuple[int, str]:
    if ":" in value:
        epoch, rest = value.split(":", 1)
        if not epoch.isdigit():
            raise ComparisonUnavailable(f"invalid numeric epoch in version: {value!r}")
        return int(epoch), rest
    return 0, value


def _debian_compare(left: str, right: str) -> int:
    lepoch, lrest = _split_epoch(left)
    repoch, rrest = _split_epoch(right)
    result = _cmp(lepoch, repoch)
    if result:
        return result
    if "-" in lrest:
        lupstream, lrevision = lrest.rsplit("-", 1)
    else:
        lupstream, lrevision = lrest, "0"
    if "-" in rrest:
        rupstream, rrevision = rrest.rsplit("-", 1)
    else:
        rupstream, rrevision = rrest, "0"
    if not lupstream or not rupstream:
        raise ComparisonUnavailable("Debian versions require a non-empty upstream version")
    result = _debian_part_compare(lupstream, rupstream)
    return result or _debian_part_compare(lrevision, rrevision)


def _rpm_segment_compare(left: str, right: str) -> int:
    i = j = 0
    while i < len(left) or j < len(right):
        while i < len(left) and not left[i].isalnum() and left[i] not in "~^":
            i += 1
        while j < len(right) and not right[j].isalnum() and right[j] not in "~^":
            j += 1

        if (i < len(left) and left[i] == "~") or (j < len(right) and right[j] == "~"):
            if i >= len(left) or left[i] != "~":
                return 1
            if j >= len(right) or right[j] != "~":
                return -1
            i += 1
            j += 1
            continue

        if (i < len(left) and left[i] == "^") or (j < len(right) and right[j] == "^"):
            if i >= len(left):
                return -1
            if j >= len(right):
                return 1
            if left[i] != "^":
                return 1
            if right[j] != "^":
                return -1
            i += 1
            j += 1
            continue

        if i >= len(left) or j >= len(right):
            break

        is_num_left, is_num_right = left[i].isdigit(), right[j].isdigit()
        if is_num_left and not is_num_right:
            return 1
        if is_num_right and not is_num_left:
            return -1

        i_end, j_end = i, j
        if is_num_left:
            while i_end < len(left) and left[i_end].isdigit():
                i_end += 1
            while j_end < len(right) and right[j_end].isdigit():
                j_end += 1
            lseg = left[i:i_end].lstrip("0") or "0"
            rseg = right[j:j_end].lstrip("0") or "0"
            result = _cmp(len(lseg), len(rseg)) or _cmp(lseg, rseg)
        else:
            while i_end < len(left) and left[i_end].isalpha():
                i_end += 1
            while j_end < len(right) and right[j_end].isalpha():
                j_end += 1
            result = _cmp(left[i:i_end], right[j:j_end])
        if result:
            return result
        i, j = i_end, j_end

    if i >= len(left) and j >= len(right):
        return 0
    return -1 if i >= len(left) else 1


def _split_evr(value: str) -> tuple[int, str, str | None]:
    epoch, rest = _split_epoch(value)
    if "-" in rest:
        version, release = rest.rsplit("-", 1)
        if not version or not release:
            raise ComparisonUnavailable(f"invalid RPM EVR version: {value!r}")
        return epoch, version, release
    if not rest:
        raise ComparisonUnavailable("RPM version component must not be empty")
    return epoch, rest, None


def _rpm_compare(left: str, right: str) -> int:
    lepoch, lversion, lrelease = _split_evr(left)
    repoch, rversion, rrelease = _split_evr(right)
    result = _cmp(lepoch, repoch) or _rpm_segment_compare(lversion, rversion)
    if result:
        return result
    if lrelease is None and rrelease is None:
        return 0
    if lrelease is None or rrelease is None:
        raise ComparisonUnavailable("RPM comparison requires release on both versions or neither")
    return _rpm_segment_compare(lrelease, rrelease)


def _arch_compare(left: str, right: str) -> int:
    lepoch, lversion, lrelease = _split_evr(left)
    repoch, rversion, rrelease = _split_evr(right)
    result = _cmp(lepoch, repoch) or _rpm_segment_compare(lversion, rversion)
    if result:
        return result
    # libalpm compares pkgrel only when it is present on both values.
    if lrelease is None or rrelease is None:
        return 0
    return _rpm_segment_compare(lrelease, rrelease)


def _ecosystem_family(ecosystem: str) -> str | None:
    base = ecosystem.split(":", 1)[0].strip().casefold()
    if base == "pypi":
        return "pep440"
    if base in SEMVER_ECOSYSTEMS:
        return "semver"
    if base in DEBIAN_ECOSYSTEMS:
        return "debian"
    if base == "arch linux":
        return "arch"
    if base in RPM_ECOSYSTEMS:
        return "rpm"
    return None


def compare_versions(left: str, right: str, range_type: str, ecosystem: str) -> int:
    if not isinstance(left, str) or not isinstance(right, str):
        raise ComparisonUnavailable("version boundaries must be strings")
    if left == "0":
        return -1 if right != "0" else 0
    if right == "0":
        return 1
    if range_type == "SEMVER":
        return _semver_compare(left, right)
    if range_type != "ECOSYSTEM":
        raise ComparisonUnavailable(f"unsupported range type: {range_type}")
    family = _ecosystem_family(ecosystem)
    comparators = {
        "pep440": _pep440_compare,
        "semver": _semver_compare,
        "debian": _debian_compare,
        "rpm": _rpm_compare,
        "arch": _arch_compare,
    }
    comparator = comparators.get(family)
    if comparator is None:
        raise ComparisonUnavailable(f"no version comparator for ecosystem {ecosystem!r}")
    return comparator(left, right)


def _evaluate_range(candidate: str, range_record: dict[str, Any], ecosystem: str) -> bool | None:
    range_type = range_record.get("type")
    events = range_record.get("events")
    if range_type not in {"SEMVER", "ECOSYSTEM", "GIT"} or not isinstance(events, list):
        raise ValueError("range requires a supported type and events array")
    if range_type == "GIT":
        raise ComparisonUnavailable("GIT ranges require repository ancestry; use enumerated versions")

    parsed_events: list[tuple[str, str]] = []
    for index, event in enumerate(events):
        if not isinstance(event, dict) or len(event) != 1:
            raise ValueError(f"range event {index} must contain exactly one event key")
        event_type, event_version = next(iter(event.items()))
        if event_type not in {"introduced", "fixed", "last_affected", "limit"}:
            raise ValueError(f"unsupported range event: {event_type}")
        if not isinstance(event_version, str) or not event_version:
            raise ValueError(f"range event {event_type} requires a non-empty version")
        parsed_events.append((event_type, event_version))

    if not any(kind == "introduced" for kind, _ in parsed_events):
        raise ValueError("OSV ranges require at least one introduced event")
    if any(kind == "fixed" for kind, _ in parsed_events) and any(
        kind == "last_affected" for kind, _ in parsed_events
    ):
        raise ValueError("a range cannot mix fixed and last_affected events")

    limits = [value for kind, value in parsed_events if kind == "limit"]
    finite_limits = [limit for limit in limits if limit != "*"]
    if finite_limits and not any(
        compare_versions(candidate, limit, range_type, ecosystem) < 0
        for limit in finite_limits
    ):
        return False

    timeline = [(kind, value) for kind, value in parsed_events if kind != "limit"]
    try:
        timeline.sort(
            key=lambda item: _VersionSortKey(item[1], range_type, ecosystem)
        )
        state = False
        for event_type, event_version in timeline:
            relation = compare_versions(candidate, event_version, range_type, ecosystem)
            if event_type == "introduced" and relation >= 0:
                state = True
            elif event_type == "fixed" and relation >= 0:
                state = False
            elif event_type == "last_affected" and relation > 0:
                state = False
        return state
    except ComparisonUnavailable:
        return None


class _VersionSortKey:
    def __init__(self, version: str, range_type: str, ecosystem: str):
        self.version = version
        self.range_type = range_type
        self.ecosystem = ecosystem

    def __lt__(self, other: "_VersionSortKey") -> bool:
        return compare_versions(
            self.version, other.version, self.range_type, self.ecosystem
        ) < 0


def _normalize_pypi_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _package_identity_matches(component: dict[str, Any], package: dict[str, Any]) -> bool:
    component_ecosystem = component.get("ecosystem")
    advisory_ecosystem = package.get("ecosystem")
    component_name = component.get("name")
    advisory_name = package.get("name")
    if not all(isinstance(x, str) and x for x in (
        component_ecosystem, advisory_ecosystem, component_name, advisory_name
    )):
        return False
    if component_ecosystem.casefold() != advisory_ecosystem.casefold():
        return False
    if advisory_name == "*":
        names_match = True
    elif component_ecosystem.casefold() == "pypi":
        names_match = _normalize_pypi_name(component_name) == _normalize_pypi_name(advisory_name)
    else:
        names_match = component_name == advisory_name
    if not names_match:
        return False
    advisory_purl = package.get("purl")
    component_purl = component.get("purl")
    if advisory_purl and component_purl and advisory_purl != component_purl:
        return False
    return True


def _legacy_advisory_to_affected(advisory: dict[str, Any]) -> list[dict[str, Any]]:
    if "affected" in advisory:
        affected = advisory["affected"]
        if not isinstance(affected, list):
            raise ValueError("advisory.affected must be an array")
        return affected
    package = {
        "name": advisory.get("package"),
        "ecosystem": advisory.get("ecosystem"),
    }
    affected_entry: dict[str, Any] = {"package": package}
    versions = advisory.get("affected_versions", [])
    if versions:
        affected_entry["versions"] = versions
    ranges = advisory.get("ranges", [])
    if ranges:
        affected_entry["ranges"] = ranges
    return [affected_entry]


def _evaluate_affected_entry(
    component: dict[str, Any], affected: dict[str, Any]
) -> tuple[str, str | None]:
    package = affected.get("package")
    if not isinstance(package, dict):
        raise ValueError("affected entry requires package object")
    if not _package_identity_matches(component, package):
        return "not_affected", None

    candidate = component["version"]
    if not isinstance(candidate, str) or not candidate:
        raise ValueError("component version must be non-empty text")

    versions = affected.get("versions", [])
    if not isinstance(versions, list) or any(
        not isinstance(version, str) or not version for version in versions
    ):
        raise ValueError("affected.versions must contain non-empty strings")
    if candidate in versions:
        return "affected", "enumerated_version"

    ranges = affected.get("ranges", [])
    if not isinstance(ranges, list):
        raise ValueError("affected.ranges must be an array")
    if not ranges:
        return "not_affected", None

    unresolved = []
    for range_record in ranges:
        if not isinstance(range_record, dict):
            raise ValueError("each affected range must be an object")
        try:
            result = _evaluate_range(candidate, range_record, package["ecosystem"])
        except ComparisonUnavailable as exc:
            unresolved.append(str(exc))
            continue
        if result is True:
            return "affected", f"{range_record.get('type', 'unknown')}_range"
        if result is None:
            unresolved.append("version comparison unavailable")
    if unresolved:
        return "inconclusive", "; ".join(sorted(set(unresolved)))
    return "not_affected", None


def _validate_advisory(advisory: Any, index: int) -> tuple[str, list[dict[str, Any]]]:
    if not isinstance(advisory, dict):
        raise ValueError(f"advisories[{index}] must be an object")
    advisory_id = advisory.get("id")
    if not isinstance(advisory_id, str) or not advisory_id.strip():
        raise ValueError(f"advisories[{index}] requires a non-empty id")
    affected_entries = _legacy_advisory_to_affected(advisory)
    if not affected_entries:
        raise ValueError(f"advisories[{index}] must include affected package data")
    for entry_index, entry in enumerate(affected_entries):
        if not isinstance(entry, dict):
            raise ValueError(f"advisories[{index}].affected[{entry_index}] must be an object")
        package = entry.get("package")
        if not isinstance(package, dict) or not all(
            isinstance(package.get(key), str) and package[key]
            for key in ("name", "ecosystem")
        ):
            raise ValueError(
                f"advisories[{index}].affected[{entry_index}] requires package name and ecosystem"
            )
        versions = entry.get("versions", [])
        if not isinstance(versions, list) or any(
            not isinstance(version, str) or not version for version in versions
        ):
            raise ValueError(f"advisories[{index}].affected[{entry_index}].versions is invalid")
        ranges = entry.get("ranges", [])
        if not isinstance(ranges, list):
            raise ValueError(f"advisories[{index}].affected[{entry_index}].ranges must be an array")
    return advisory_id, affected_entries


def evaluate(inventory: dict[str, Any], feed: dict[str, Any]) -> dict[str, Any]:
    assets, advisories = inventory.get("assets"), feed.get("advisories")
    if not isinstance(assets, list) or not isinstance(advisories, list):
        raise ValueError("assets and advisories must be arrays")

    validated_advisories = []
    seen_advisory_ids = set()
    for index, advisory in enumerate(advisories):
        advisory_id, affected_entries = _validate_advisory(advisory, index)
        if advisory_id in seen_advisory_ids:
            raise ValueError(f"duplicate advisory id: {advisory_id}")
        seen_advisory_ids.add(advisory_id)
        validated_advisories.append((advisory, advisory_id, affected_entries))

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

        seen_component_keys = set()
        for component_index, component in enumerate(asset["components"]):
            if not isinstance(component, dict) or not all(
                isinstance(component.get(key), str) and component[key]
                for key in ("name", "version", "ecosystem")
            ):
                raise ValueError(
                    f"component {asset_index}:{component_index} requires name/version/ecosystem"
                )
            component_key = (
                component["ecosystem"].casefold(),
                component["name"],
                component["version"],
                component.get("purl"),
            )
            if component_key in seen_component_keys:
                continue
            seen_component_keys.add(component_key)

            for advisory, advisory_id, affected_entries in validated_advisories:
                evaluations = []
                for affected_entry in affected_entries:
                    status, match_type = _evaluate_affected_entry(component, affected_entry)
                    evaluations.append((status, match_type))
                if any(status == "affected" for status, _ in evaluations):
                    match_type = next(
                        match for status, match in evaluations if status == "affected"
                    )
                    results.append({
                        "asset_id": asset_id,
                        "package": component["name"],
                        "version": component["version"],
                        "ecosystem": component["ecosystem"],
                        "advisory_id": advisory_id,
                        "status": "potential_match",
                        "evaluation": "affected_by_advisory_range",
                        "match": match_type,
                        "evidence": {
                            "package_identity": "ecosystem_and_name",
                            "candidate_version": component["version"],
                        },
                        "limitations": [
                            "This is advisory-range matching, not proof of runtime reachability or exploitability.",
                            "Vendor-specific package backports require matching distro-scoped advisory data.",
                        ],
                    })
                elif any(status == "inconclusive" for status, _ in evaluations):
                    reasons = sorted({
                        match for status, match in evaluations
                        if status == "inconclusive" and match
                    })
                    results.append({
                        "asset_id": asset_id,
                        "package": component["name"],
                        "version": component["version"],
                        "ecosystem": component["ecosystem"],
                        "advisory_id": advisory_id,
                        "status": "inconclusive",
                        "evaluation": "version_semantics_unavailable",
                        "evidence": {"candidate_version": component["version"]},
                        "limitations": reasons or ["The applicable version range could not be evaluated."],
                    })

    results.sort(key=lambda item: (
        item["asset_id"], item["ecosystem"], item["package"], item["version"],
        item["advisory_id"], item["status"]
    ))
    return {
        "schema_version": "1.0",
        "mode": "offline_osv_and_legacy_advisory_matching",
        "network_activity": False,
        "results": results,
        "summary": {
            "potential_matches": sum(item["status"] == "potential_match" for item in results),
            "inconclusive": sum(item["status"] == "inconclusive" for item in results),
        },
        "limitations": [
            "Exact enumerated versions and OSV SEMVER/ECOSYSTEM ranges are evaluated where supported.",
            "Git commit ancestry ranges are not evaluated; use explicitly enumerated package versions.",
            "Unsupported ecosystem version schemes return inconclusive instead of a false negative.",
            "A non-match is not proof that software is safe.",
        ],
    }


def main() -> int:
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
