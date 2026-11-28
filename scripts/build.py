#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6.0"]
# ///

from __future__ import annotations

import argparse
import os
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_PATH = ROOT / "rules.yml"
CLASH_TEMPLATE_PATH = ROOT / "clash-verge-rev.yml"
SHADOWROCKET_TEMPLATE_PATH = ROOT / "shadowrocket.conf"
DEFAULT_DIST_DIR = ROOT / "dist"

VALID_POLICIES = {"DIRECT", "PROXY", "REJECT"}
META_KEYS = {"policy", "no-resolve"}
RULE_TYPE_MAP = (
    ("domain", "DOMAIN"),
    ("wildcard", "DOMAIN-WILDCARD"),
    ("suffix", "DOMAIN-SUFFIX"),
    ("keyword", "DOMAIN-KEYWORD"),
    ("ip-cidr", "IP-CIDR"),
    ("ip-cidr6", "IP-CIDR6"),
)
RULE_KEYS = {k for k, _ in RULE_TYPE_MAP}
IP_RULE_TYPES = {"IP-CIDR", "IP-CIDR6"}


@dataclass(frozen=True)
class RuleEntry:
    group: str
    rule_type: str
    value: str
    policy: str
    no_resolve: bool = False

    def format_line(self) -> str:
        parts = [self.rule_type, self.value, self.policy]
        if self.no_resolve and self.rule_type in IP_RULE_TYPES:
            parts.append("no-resolve")
        return ",".join(parts)


def collect_rules(
    node: Any,
    group_path: str,
    inherited_policy: str | None = None,
    inherited_no_resolve: bool = False,
) -> list[RuleEntry]:
    if not isinstance(node, dict):
        raise ValueError(f"Expected mapping at '{group_path}', got {type(node).__name__}")

    policy = node.get("policy", inherited_policy)
    no_resolve = bool(node.get("no-resolve", inherited_no_resolve))

    if policy is not None and policy not in VALID_POLICIES:
        raise ValueError(
            f"Invalid policy '{policy}' at '{group_path}'. Expected one of {sorted(VALID_POLICIES)}."
        )

    entries: list[RuleEntry] = []

    for key, rule_type in RULE_TYPE_MAP:
        if key not in node:
            continue
        if policy is None:
            raise ValueError(f"Missing policy for '{group_path}.{key}'")
        values = node[key]
        if not isinstance(values, list):
            raise ValueError(f"Expected list at '{group_path}.{key}', got {type(values).__name__}")
        for raw_val in values:
            val = str(raw_val).strip()
            if not val:
                raise ValueError(f"Empty rule value at '{group_path}.{key}'")
            entries.append(
                RuleEntry(
                    group=group_path,
                    rule_type=rule_type,
                    value=val,
                    policy=policy,
                    no_resolve=no_resolve,
                )
            )

    for key, val in node.items():
        if key in META_KEYS or key in RULE_KEYS:
            continue
        if isinstance(val, dict):
            child_path = f"{group_path} / {key}" if group_path else str(key)
            entries.extend(collect_rules(val, child_path, policy, no_resolve))
        else:
            raise ValueError(f"Unknown key '{key}' at '{group_path}'")

    return entries


def parse_rules_file(path: Path) -> list[RuleEntry]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path} must contain a top-level YAML mapping")

    all_entries: list[RuleEntry] = []
    for top_key, top_val in raw.items():
        all_entries.extend(collect_rules(top_val, str(top_key)))

    # Deduplicate exact matches and detect policy conflicts
    deduped: list[RuleEntry] = []
    seen: dict[tuple[str, str], RuleEntry] = {}
    for entry in all_entries:
        key = (entry.rule_type, entry.value.lower())
        existing = seen.get(key)
        if existing is not None:
            if existing.policy != entry.policy:
                raise ValueError(
                    f"Conflicting policies for {entry.rule_type},{entry.value}: "
                    f"{existing.policy} ({existing.group}) vs {entry.policy} ({entry.group})"
                )
            continue
        seen[key] = entry
        deduped.append(entry)

    return deduped


def format_yaml_rule_item(rule_line: str) -> str:
    if any(ch in rule_line for ch in ("*", ":", "#", "'", '"')):
        escaped = rule_line.replace("'", "''")
        return f"  - '{escaped}'"
    return f"  - {rule_line}"


def build_clash_config(template: str, rules: list[RuleEntry]) -> str:
    lines = [template.rstrip(), "", "rules:"]
    current_group: str | None = None
    for entry in rules:
        if entry.group != current_group:
            lines.append(f"  # {entry.group}")
            current_group = entry.group
        lines.append(format_yaml_rule_item(entry.format_line()))

    lines.extend(
        [
            "  # Fallback",
            "  - GEOIP,CN,DIRECT",
            "  - MATCH,PROXY",
            "",
        ]
    )
    content = "\n".join(lines)

    # Validate generated YAML
    parsed = yaml.safe_load(content)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("rules"), list):
        raise ValueError("Generated Clash config failed YAML validation")
    expected_count = len(rules) + 2
    if len(parsed["rules"]) != expected_count:
        raise ValueError(
            f"Generated Clash config rule count mismatch: {len(parsed['rules'])} != {expected_count}"
        )

    return content


def build_shadowrocket_config(template: str, rules: list[RuleEntry]) -> str:
    lines = [template.rstrip(), "", "[Rule]"]
    current_group: str | None = None
    for entry in rules:
        if entry.group != current_group:
            lines.append(f"# {entry.group}")
            current_group = entry.group
        lines.append(entry.format_line())

    lines.extend(
        [
            "# Fallback",
            "GEOIP,CN,DIRECT",
            "FINAL,PROXY",
            "",
        ]
    )
    return "\n".join(lines)


def build_summary(rules: list[RuleEntry]) -> str:
    by_policy = Counter(r.policy for r in rules)
    by_type = Counter(r.rule_type for r in rules)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    sha = os.environ.get("GITHUB_SHA", "")[:7]
    repo = os.environ.get("GITHUB_REPOSITORY", "")

    lines = ["## Mainland Traffic Rules", ""]
    if sha:
        lines.append(f"- **Commit**: `{sha}`")
    lines.append(f"- **Updated**: {now_utc}")
    lines.append(
        f"- **Rules**: {len(rules)} custom rules (+ `GEOIP,CN,DIRECT` & fallback) — "
        f"`PROXY`: {by_policy.get('PROXY', 0)}, `DIRECT`: {by_policy.get('DIRECT', 0)}"
    )
    type_parts = ", ".join(f"`{t}`: {by_type[t]}" for _, t in RULE_TYPE_MAP if by_type[t])
    if type_parts:
        lines.append(f"- **Breakdown**: {type_parts}")

    if repo:
        base_url = f"https://github.com/{repo}/releases/latest/download"
        lines.extend(
            [
                "",
                "### Direct Downloads",
                f"- Clash Verge Rev: `{base_url}/clash-verge-rev.yml`",
                f"- Shadowrocket: `{base_url}/shadowrocket.conf`",
            ]
        )

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Clash Verge Rev & Shadowrocket configs from rules.yml")
    parser.add_argument("--dist", type=Path, default=DEFAULT_DIST_DIR, help="Output directory")
    parser.add_argument("--summary-file", type=Path, default=None, help="Optional Markdown summary output path")
    args = parser.parse_args()

    rules = parse_rules_file(RULES_PATH)
    clash_template = CLASH_TEMPLATE_PATH.read_text(encoding="utf-8")
    shadowrocket_template = SHADOWROCKET_TEMPLATE_PATH.read_text(encoding="utf-8")

    clash_output = build_clash_config(clash_template, rules)
    shadowrocket_output = build_shadowrocket_config(shadowrocket_template, rules)

    args.dist.mkdir(parents=True, exist_ok=True)
    clash_out_path = args.dist / "clash-verge-rev.yml"
    sr_out_path = args.dist / "shadowrocket.conf"

    clash_out_path.write_text(clash_output, encoding="utf-8")
    sr_out_path.write_text(shadowrocket_output, encoding="utf-8")

    summary = build_summary(rules)
    if args.summary_file is not None:
        args.summary_file.parent.mkdir(parents=True, exist_ok=True)
        args.summary_file.write_text(summary, encoding="utf-8")

    print(summary.rstrip())
    print(f"\nWritten:\n  - {clash_out_path}\n  - {sr_out_path}")


if __name__ == "__main__":
    main()
