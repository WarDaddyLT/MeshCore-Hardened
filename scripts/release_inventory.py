"""Classification and validation of reviewed firmware assets."""

import re

from build_repeaters import ASSET_ALIASES, STANDARD_ROLE_MARKERS

CATEGORIES = ("Companion", "Repeater", "Room Server")
FIRMWARE_INVENTORY = "ASSET_INVENTORY.json"
ROLES = {
    "companion-ble": ("Companion", ["BLE"]),
    "companion-usb": ("Companion", ["USB"]),
    "repeater": ("Repeater", []),
    "room-server": ("Room Server", []),
}
PILOTS = {
    "RAK_3401_public_pilot": ("RAK_3401", "Repeater", []),
    "ThinkNode_M5_public_pilot": ("ThinkNode_M5", "Repeater", []),
    "WioTrackerL1Eink_public_pilot": ("WioTrackerL1Eink", "Companion", ["BLE", "USB"]),
    "WioTrackerL1_public_pilot": ("WioTrackerL1", "Companion", ["BLE", "USB"]),
}
# Suffixes emitted by build.sh for each resolved packaging platform.
FORMATS = {
    "ESP32_PLATFORM": (".bin", "-merged.bin"),
    "NRF52_PLATFORM": (".uf2", ".zip"),
    "NRF52_UF2_ONLY": (".uf2",),
    "STM32_PLATFORM": (".bin", ".hex"),
    "RP2040_PLATFORM": (".bin", ".uf2"),
}


def target_metadata(target, profile):
    if target in PILOTS:
        if profile not in ("pilot", "suite-with-pilot"):
            raise ValueError(f"Unsupported combination: {target} in {profile}")
        hardware, category, interfaces = PILOTS[target]
        return hardware, category, interfaces, "_public_pilot"
    for role, marker in STANDARD_ROLE_MARKERS.items():
        match = re.fullmatch(rf"(.+?){marker}(_.*)?", target, re.IGNORECASE)
        if match:
            if profile not in (role, "suite", "suite-with-pilot"):
                raise ValueError(f"Unsupported combination: {target} in {profile}")
            category, interfaces = ROLES[role]
            return match[1], category, interfaces, match[2] or ""
    raise ValueError(f"Unclassified build target: {target}")


def firmware_inventory(metadata, assets, status):
    version, commit = metadata["version"], metadata["commit"]
    profile, platforms = metadata["profile"], metadata["packaging_platforms"]
    targets = {target: target_metadata(target, profile) for target in metadata["targets"]}
    expected = {}
    for target, platform in platforms.items():
        if platform not in FORMATS:
            raise ValueError(f"Unsupported packaging platform for {target}: {platform}")
        expected[target] = set(FORMATS[platform])
    # The 1W download names refer to the same compiled RAK3401 repeater.
    # Require exact source filenames and matching size/hash, including at publication.
    records, issues = [], []
    matched_aliases = set()
    aliases = set()
    for name, (_, digest, size) in sorted(assets.items()):
        match = re.fullmatch(
            rf"([A-Za-z0-9_-]+)-{re.escape(version)}-([0-9a-f]{{7,40}})(-merged)?\.(bin|uf2|zip|hex)",
            name,
        )
        if not match:
            issues.append(f"Unclassified filename or incorrect project version: {name}")
            continue
        target, revision, variant, extension = match.groups()
        suffix = (variant or "") + "." + extension
        if not commit.startswith(revision):
            issues.append(f"Failed validation (source revision): {name}")
            continue
        if target in ASSET_ALIASES.values():
            aliases.add(name)
            continue
        if target not in expected or suffix not in FORMATS[platforms[target]]:
            issues.append(f"Unsupported target or format: {name}")
            continue
        if suffix not in expected[target]:
            issues.append(f"Duplicate target and format: {name}")
            continue
        expected[target].remove(suffix)
        hardware, category, interfaces, qualifier = targets[target]
        records.append({
            "filename": name, "build_target": target, "hardware_identifier": hardware,
            "category": category, "interfaces": interfaces, "target_qualifier": qualifier,
            "format": "." + extension, "variant": "merged" if variant else None,
            "version": version, "source_commit": commit, "size_bytes": size,
            "sha256": digest, "validation_status": status,
        })
        if target in ASSET_ALIASES:
            alias = ASSET_ALIASES[target] + name[len(target):]
            if alias not in assets:
                issues.append(f"Missing artifact: {alias}")
            elif tuple(assets[alias][1:]) != (digest, size):
                issues.append(f"RAK 1W alias differs from {name}: {alias}")
            else:
                records.append(dict(records[-1], filename=alias, alias_of=name))
                matched_aliases.add(alias)
    issues.extend(f"Unmatched RAK 1W alias: {alias}" for alias in sorted(aliases - matched_aliases))
    issues.extend(f"Missing artifact: {target} ({suffix})"
                  for target, missing in expected.items() for suffix in sorted(missing))
    if issues:
        raise ValueError("Firmware inventory failed:\n" + "\n".join(f"- {issue}" for issue in issues))
    return {"schema": 1, "firmware": records}


def category_counts(inventory):
    return {category: sum(row["category"] == category for row in inventory["firmware"])
            for category in CATEGORIES}


def inventory_summary(inventory):
    return "\n".join(f"- **{category}** — {count} firmware assets"
                     for category, count in category_counts(inventory).items())
