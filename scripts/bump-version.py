#!/usr/bin/env python3
"""Compute and apply workspace version bumps for agy-acp-proxy releases.

Updates:
  - Cargo.toml ([workspace.package].version and internal agy-proxy-* entries
    under [workspace.dependencies])
  - CHANGELOG.md (inserts a dated section under ## [Unreleased] and updates
    bottom compare links when the target version does not already exist)

Usage:
  python3 scripts/bump-version.py --bump patch|minor|major|current|custom \
      [--custom-version X.Y.Z] [--check-tag vX.Y.Z] [--dry-run] [--github-output PATH]
"""

from __future__ import annotations

import argparse
import datetime
import pathlib
import re
import sys

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)

WORKSPACE_VERSION_RE = re.compile(
    r'(?ms)(^\[workspace\.package\]\s*.*?^version\s*=\s*")([^"]+)(")'
)

INTERNAL_DEP_RE = re.compile(
    r'(?m)^(agy-proxy-[a-z0-9-]+\s*=\s*\{\s*version\s*=\s*")([^"]+)("\s*,\s*path\s*=\s*"crates/[^"]+"\s*\})'
)


def parse_semver(version: str) -> tuple[int, int, int, str | None]:
    match = SEMVER_RE.match(version)
    if not match:
        raise ValueError(f"Invalid semantic version: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), match.group(4)


def read_workspace_versions(cargo_toml: str) -> tuple[str, list[tuple[str, str]]]:
    ws_match = WORKSPACE_VERSION_RE.search(cargo_toml)
    if not ws_match:
        raise RuntimeError("Could not find [workspace.package] version in Cargo.toml")
    ws_version = ws_match.group(2)

    internal_deps: list[tuple[str, str]] = []
    for m in INTERNAL_DEP_RE.finditer(cargo_toml):
        dep_name = m.group(1).split("=")[0].strip()
        internal_deps.append((dep_name, m.group(2)))
    if not internal_deps:
        raise RuntimeError("Could not find internal agy-proxy-* workspace dependencies in Cargo.toml")
    return ws_version, internal_deps


def compute_next_version(current: str, bump: str, custom_version: str | None) -> str:
    major, minor, patch, _pre = parse_semver(current)
    if bump == "current":
        return current
    if bump == "patch":
        return f"{major}.{minor}.{patch + 1}"
    if bump == "minor":
        return f"{major}.{minor + 1}.0"
    if bump == "major":
        return f"{major + 1}.0.0"
    if bump == "custom":
        if not custom_version:
            raise ValueError("--custom-version is required when --bump=custom")
        cleaned = custom_version.strip().lstrip("v")
        parse_semver(cleaned)
        return cleaned
    raise ValueError(f"Unsupported bump kind: {bump!r}")


def update_cargo_toml(cargo_toml: str, next_version: str) -> str:
    updated, ws_count = WORKSPACE_VERSION_RE.subn(rf"\g<1>{next_version}\g<3>", cargo_toml, count=1)
    if ws_count != 1:
        raise RuntimeError(f"Expected 1 [workspace.package] version replacement, got {ws_count}")

    updated, dep_count = INTERNAL_DEP_RE.subn(rf"\g<1>{next_version}\g<3>", updated)
    if dep_count == 0:
        raise RuntimeError("Failed to update internal agy-proxy-* versions in Cargo.toml")

    return updated


def update_changelog(changelog: str, prev_version: str, next_version: str, today: str) -> str:
    version_heading = f"## [{next_version}]"
    if version_heading in changelog:
        return changelog

    unreleased_marker = "## [Unreleased]"
    if unreleased_marker not in changelog:
        return changelog

    updated = changelog.replace(
        unreleased_marker,
        f"{unreleased_marker}\n\n## [{next_version}] - {today}",
        1,
    )

    repo_url_match = re.search(
        r"(?m)^\[Unreleased\]:\s*(https://github\.com/[^/]+/[^/]+)/compare/v[^.]+\.[^.]+\.[^.]+\.\.\.HEAD\s*$",
        updated,
    )
    if repo_url_match:
        repo_url = repo_url_match.group(1)
        replacement = (
            f"[Unreleased]: {repo_url}/compare/v{next_version}...HEAD\n"
            f"[{next_version}]: {repo_url}/compare/v{prev_version}...v{next_version}"
        )
        updated = (
            updated[: repo_url_match.start()]
            + replacement
            + updated[repo_url_match.end() :]
        )

    return updated


def write_github_output(path: pathlib.Path, pairs: dict[str, str]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        for key, value in pairs.items():
            fh.write(f"{key}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Workspace version bumper and verifier")
    parser.add_argument(
        "--bump",
        choices=["patch", "minor", "major", "current", "custom"],
        help="How to compute the target version",
    )
    parser.add_argument("--custom-version", default="", help="Explicit semver when --bump=custom")
    parser.add_argument(
        "--check-tag",
        default="",
        help="Verify that Cargo.toml matches this vX.Y.Z tag (no files modified)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Compute and validate without writing files")
    parser.add_argument("--github-output", default="", help="Optional GITHUB_OUTPUT file path")
    parser.add_argument("--repo-root", default=".", help="Path to repository root")
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    cargo_path = repo_root / "Cargo.toml"
    changelog_path = repo_root / "CHANGELOG.md"

    cargo_toml = cargo_path.read_text(encoding="utf-8")
    current_version, internal_deps = read_workspace_versions(cargo_toml)

    if args.check_tag:
        tag = args.check_tag.strip()
        if not tag.startswith("v"):
            print(f"ERROR: Release tag {tag!r} must start with 'v'", file=sys.stderr)
            return 1
        tag_version = tag[1:]
        try:
            parse_semver(tag_version)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        if current_version != tag_version:
            print(
                f"ERROR: Tag {tag} does not match [workspace.package].version ({current_version}) in Cargo.toml",
                file=sys.stderr,
            )
            return 1

        mismatched = [(name, ver) for name, ver in internal_deps if ver != tag_version]
        if mismatched:
            details = ", ".join(f"{name}={ver}" for name, ver in mismatched)
            print(
                f"ERROR: Internal [workspace.dependencies] versions do not match {tag_version}: {details}",
                file=sys.stderr,
            )
            return 1

        print(f"Verified {tag} matches Cargo.toml ({current_version}) and {len(internal_deps)} internal workspace crates.")
        return 0

    if not args.bump:
        parser.error("Either --bump or --check-tag must be provided")

    next_version = compute_next_version(current_version, args.bump, args.custom_version)
    tag = f"v{next_version}"
    changed = next_version != current_version

    if changed and not args.dry_run:
        new_cargo = update_cargo_toml(cargo_toml, next_version)
        cargo_path.write_text(new_cargo, encoding="utf-8")

        if changelog_path.exists():
            today = datetime.date.today().isoformat()
            changelog = changelog_path.read_text(encoding="utf-8")
            new_changelog = update_changelog(changelog, current_version, next_version, today)
            if new_changelog != changelog:
                changelog_path.write_text(new_changelog, encoding="utf-8")

    print(f"current_version={current_version}")
    print(f"next_version={next_version}")
    print(f"tag={tag}")
    print(f"changed={'true' if changed else 'false'}")

    if args.github_output:
        write_github_output(
            pathlib.Path(args.github_output),
            {
                "current_version": current_version,
                "next_version": next_version,
                "tag": tag,
                "changed": "true" if changed else "false",
            },
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
