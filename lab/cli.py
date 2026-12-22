"""Command line: python -m lab <command>."""

from __future__ import annotations

import argparse
from pathlib import Path

from lab import fixtures, ingest, navigator, parse, sentinel, validate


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


def cmd_parse(args: argparse.Namespace) -> int:
    rows = parse.iter_events(Path(args.input), dataset=args.dataset or Path(args.input).name)
    if args.event_id:
        rows = (r for r in rows if r["EventID"] in set(args.event_id))
    n = parse.write_json(rows, Path(args.output))
    print(f"wrote {n} row(s) to {args.output}")
    return 0


def cmd_fixtures(args: argparse.Namespace) -> int:
    fixtures.write_table_schema()
    targets = args.techniques or sorted(p.parent.name for p in fixtures.FIXTURES_DIR.glob("*/manifest.yaml"))
    for technique in targets:
        counts = fixtures.build(technique)
        print(f"{technique}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    if args.action == "check":
        ok = sentinel.is_up_to_date() and navigator.is_up_to_date()
        print(
            "rules, triage notes and ATT&CK layer are up to date"
            if ok
            else "rules, triage notes or ATT&CK layer are out of date: run python -m lab rules build"
        )
        return 0 if ok else 1
    n = sentinel.write()
    print(f"wrote {n} rule(s) to {sentinel.OUTPUT.relative_to(validate.REPO_ROOT)}")
    t = navigator.write()
    print(f"wrote {t} technique(s) to {navigator.OUTPUT.relative_to(validate.REPO_ROOT)}")
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    techniques = args.techniques or sorted(p.parent.name for p in fixtures.FIXTURES_DIR.glob("*/manifest.yaml"))
    if not args.dry_run and not (args.endpoint and args.rule):
        print("--endpoint and --rule are required unless --dry-run")
        return 2
    for technique in techniques:
        ingest.run(technique, args.endpoint or "", args.rule or "", args.stream, args.benign, args.dry_run)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab", description="detection-lab tooling")
    sub = parser.add_subparsers(dest="command", required=True)
    p_val = sub.add_parser("validate", help="check detection files against the schema and lab rules")
    p_val.add_argument("paths", nargs="*", help="detection.yaml files (default: all, including the template)")
    p_val.set_defaults(func=cmd_validate)
    p_parse = sub.add_parser("parse", help="convert a Windows XML event log to LabWinEvent_CL JSON rows")
    p_parse.add_argument("input")
    p_parse.add_argument("-o", "--output", required=True)
    p_parse.add_argument("--event-id", type=int, action="append", help="keep only these Event IDs")
    p_parse.add_argument("--dataset", help="value for the Dataset column (default: file name)")
    p_parse.set_defaults(func=cmd_parse)

    p_fix = sub.add_parser("fixtures", help="rebuild fixtures from fixtures/<technique>/manifest.yaml")
    p_fix.add_argument("action", choices=["build"])
    p_fix.add_argument("techniques", nargs="*", help="e.g. T1003.001 (default: all)")
    p_fix.set_defaults(func=cmd_fixtures)

    p_rules = sub.add_parser("rules", help="build or check the generated Sentinel rules, playbook triage notes and ATT&CK Navigator layer")
    p_rules.add_argument("action", choices=["build", "check"])
    p_rules.set_defaults(func=cmd_rules)

    p_ing = sub.add_parser("ingest", help="replay fixtures into Sentinel through the Logs Ingestion API")
    p_ing.add_argument("techniques", nargs="*", help="e.g. T1003.001 (default: all)")
    p_ing.add_argument("--endpoint", help="data collection endpoint logs ingestion URL (Bicep output ingestionEndpoint)")
    p_ing.add_argument("--rule", help="data collection rule immutable ID (Bicep output collectionRuleImmutableId)")
    p_ing.add_argument("--stream", default="Custom-LabWinEvent")
    p_ing.add_argument("--benign", action="store_true", help="also send the normal-activity fixture")
    p_ing.add_argument("--dry-run", action="store_true", help="show what would be sent, send nothing")
    p_ing.set_defaults(func=cmd_ingest)

    args = parser.parse_args(argv)
    return args.func(args)
