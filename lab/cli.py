"""Command line: python -m lab <command>."""

from __future__ import annotations

import argparse
from pathlib import Path

from lab import validate


def cmd_validate(args: argparse.Namespace) -> int:
    paths = [Path(p) for p in args.paths] or validate.find_detection_files(include_templates=True)
    results = [validate.validate_file(p) for p in paths]
    validate.check_unique_ids(results)
    errors = warnings = 0
    for r in results:
        rel = r.path.resolve().relative_to(validate.REPO_ROOT) if r.path.resolve().is_relative_to(validate.REPO_ROOT) else r.path
        status = "OK  " if r.ok else "FAIL"
        print(f"{status} {rel}")
        for e in r.errors:
            print(f"     error:   {e}")
        for w in r.warnings:
            print(f"     warning: {w}")
        errors += len(r.errors)
        warnings += len(r.warnings)
    print(f"\n{len(results)} detection file(s), {errors} error(s), {warnings} warning(s)")
    return 1 if errors else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab", description="detection-lab tooling")
    sub = parser.add_subparsers(dest="command", required=True)
    p_val = sub.add_parser("validate", help="check detection files against the schema and lab rules")
    p_val.add_argument("paths", nargs="*", help="detection.yaml files (default: all, including the template)")
    p_val.set_defaults(func=cmd_validate)
    args = parser.parse_args(argv)
    return args.func(args)
