"""Command-line interface for Noxwarden."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .baseline import BaselineError, compare_baseline, load_baseline, write_baseline
from .config import SEVERITY_ORDER, validate_max_size_mb
from .output import (
    format_error_json,
    format_result,
    format_result_json,
    format_result_sarif,
)
from .policy import PolicyError, load_policy
from .scanner import ScanCancelled, ScanError, scan_repository

PROG = "noxwarden"
VERSION = __version__


def _max_size_arg(value: str) -> float:
    try:
        return validate_max_size_mb(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Catch accidental repository hygiene problems (secrets, sensitive "
            "files, oversized files, missing README/LICENSE/.gitignore) before "
            "you push to GitHub."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a repository for hygiene issues")
    scan.add_argument("path", nargs="?", default=".", help="directory to scan (default: .)")
    scan.add_argument("--staged", action="store_true", help="inspect staged Git blobs instead of the working tree")
    scan.add_argument(
        "--format", choices=["text", "json", "sarif"], default="text",
        help="output format: text, json, or SARIF 2.1.0 (default: text)",
    )
    scan.add_argument("--max-size-mb", type=_max_size_arg, default=None, metavar="N",
                      help="files larger than this many MiB are flagged (overrides profile)")
    scan.add_argument("--fail-on", choices=["low", "medium", "high"], default=None,
                      help="exit 1 at or above this severity (overrides profile)")
    scan.add_argument("--profile", choices=["balanced", "strict", "permissive"], default=None,
                      help="built-in policy profile (default: balanced)")
    scan.add_argument("--config", metavar="PATH", help="custom policy JSON file")
    scan.add_argument("--baseline", metavar="PATH", help="suppress findings already present in this baseline")
    scan.add_argument("--write-baseline", metavar="PATH", help="write current finding fingerprints to a baseline")
    scan.add_argument("--verbose", action="store_true", help="show warnings and per-file scan progress")
    scan.add_argument("--quiet", action="store_true", help="suppress progress and warnings, but still show findings")
    scan.add_argument("--summary-only", action="store_true", help="show only summary counts, no finding details")

    gui = sub.add_parser("gui", help="launch the desktop GUI (requires tkinter)")
    gui.add_argument("path", nargs="?", default=".", help="initial folder to display (default: current directory)")
    return parser


def _print_error(args: argparse.Namespace, message: str) -> int:
    if args.format == "json":
        print(format_error_json(message, args.path))
    else:
        print(f"{PROG}: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "gui":
        from .gui import run_gui
        return run_gui(args.path)

    if args.format == "sarif" and args.summary_only:
        parser.error("--summary-only cannot be used with SARIF output")

    progress_state = {"printed": False}

    try:
        policy = load_policy(args.profile, args.config)
        fail_on = args.fail_on or policy.fail_on
        max_size_mb = args.max_size_mb if args.max_size_mb is not None else policy.max_size_mb
        baseline = load_baseline(args.baseline) if args.baseline else None

        def on_progress(event: dict[str, object]) -> None:
            if not args.verbose or args.quiet:
                return
            current = int(event.get("current", 0))
            total = int(event.get("total", 0))
            phase = str(event.get("phase", "scan"))
            path = str(event.get("path", ""))
            print(
                f"\r{PROG}: {phase} {current}/{total} {path[:72]:72}",
                end="", file=sys.stderr, flush=True,
            )
            progress_state["printed"] = True

        result = scan_repository(
            args.path,
            staged=args.staged,
            max_size_mb=max_size_mb,
            progress_callback=on_progress if args.verbose and not args.quiet else None,
            extra_ignore_patterns=policy.ignore_paths,
            enabled_rules=policy.enabled_rules,
            severity_overrides=policy.severity_overrides,
        )
    except (ScanError, PolicyError, BaselineError) as exc:
        if progress_state["printed"]:
            print(file=sys.stderr)
        return _print_error(args, str(exc))
    except ScanCancelled:
        if progress_state["printed"]:
            print(file=sys.stderr)
        if args.format == "json":
            print(format_error_json("scan cancelled", args.path))
        else:
            print(f"{PROG}: scan cancelled", file=sys.stderr)
        return 130
    except KeyboardInterrupt:
        if progress_state["printed"]:
            print(file=sys.stderr)
        print(f"{PROG}: interrupted", file=sys.stderr)
        return 130

    if progress_state["printed"]:
        print(file=sys.stderr)

    if args.write_baseline:
        try:
            count = write_baseline(result.findings, args.write_baseline)
        except BaselineError as exc:
            return _print_error(args, str(exc))
        if not args.quiet:
            print(f"{PROG}: wrote {count} finding fingerprint(s) to baseline", file=sys.stderr)

    if baseline is not None:
        result.findings, result.baseline_matched, result.baseline_resolved = compare_baseline(
            result.findings, baseline
        )
        if not args.quiet:
            print(
                f"{PROG}: baseline matched {result.baseline_matched}; "
                f"{len(result.findings)} new finding(s); "
                f"{result.baseline_resolved} resolved finding(s)",
                file=sys.stderr,
            )

    if args.format == "sarif":
        print(format_result_sarif(result))
    elif args.format == "json":
        print(format_result_json(result, summary_only=args.summary_only))
    else:
        if not args.quiet:
            for warning in result.warnings:
                print(f"{PROG}: warning: {warning}", file=sys.stderr)
        print(format_result(result, summary_only=args.summary_only))

    if result.incomplete:
        if not args.quiet:
            print(f"{PROG}: scan incomplete - some files could not be inspected", file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[fail_on]
    relevant = [
        finding for finding in result.findings
        if SEVERITY_ORDER[finding.severity] >= threshold
    ]
    if relevant:
        if not args.quiet and not args.summary_only:
            print(
                f"\n{PROG}: {len(relevant)} finding(s) at or above --fail-on {fail_on}",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
