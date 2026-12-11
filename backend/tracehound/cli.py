"""Command line: replay scenarios, ingest files and print incidents."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from tracehound.models import Source
from tracehound.scenarios import SCENARIOS, benign_noise, get_scenario
from tracehound.service import Tracehound
from tracehound.store import Store


def _print_incidents(engine: Tracehound, triage: bool) -> None:
    incidents = engine.store.incidents()
    if not incidents:
        print("No incidents.")
    for inc in incidents:
        print(f"\n[{inc.severity.value.upper()}] {inc.id}  {inc.title}")
        print(f"  {inc.first_seen:%Y-%m-%d %H:%M:%S} → {inc.last_seen:%H:%M:%S} UTC  tactics: {', '.join(inc.tactics)}")
        for alert in engine.store.alerts(inc.alert_ids):
            ents = ", ".join(f"{k}={v}" for k, v in alert.entities.items())
            print(
                f"  - {alert.timestamp:%H:%M:%S} {alert.rule_id} {alert.attack.technique:<10} "
                f"{alert.title} ({len(alert.event_ids)} events; {ents})"
            )
        if triage:
            t = engine.triage(inc.id)
            print(f"\n  Triage by {t.generated_by}: {t.verdict}, {t.severity.value}, confidence {t.confidence}")
            print(f"  {t.summary}")
            for action in t.recommended_actions:
                print(f"   * {action}")
            for warning in t.injection_warnings:
                print(f"   ! {warning}")
            for note in t.notes:
                print(f"   i {note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tracehound", description="AI-assisted SIEM investigator")
    parser.add_argument("--db", default=":memory:", help="SQLite path (default: in memory)")
    sub = parser.add_subparsers(dest="command", required=True)

    rp = sub.add_parser("replay", help="replay an attack scenario")
    rp.add_argument("scenario", choices=[*SCENARIOS, "all"])
    rp.add_argument("--no-noise", action="store_true", help="skip benign background traffic")
    rp.add_argument("--triage", action="store_true", help="write triage for each incident")

    ip = sub.add_parser("ingest", help="ingest log files and print incidents")
    ip.add_argument("files", nargs="+", type=Path)
    ip.add_argument("--source", choices=[s.value for s in Source])
    ip.add_argument("--host", help="host name for web access logs")
    ip.add_argument("--triage", action="store_true")

    ex = sub.add_parser("export", help="write scenario log files to a directory")
    ex.add_argument("directory", type=Path)

    args = parser.parse_args(argv)
    engine = Tracehound(Store(args.db))

    if args.command == "replay":
        ids = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
        for sid in ids:
            result = engine.replay(sid, with_noise=not args.no_noise)
            if result["missing_rules"]:
                print(f"{sid}: expected rules did not fire: {result['missing_rules']}", file=sys.stderr)
        _print_incidents(engine, args.triage)
    elif args.command == "ingest":
        source = Source(args.source) if args.source else None
        for path in args.files:
            res = engine.ingest(path.read_text(encoding="utf-8"), source, args.host, analyze=False)
            print(f"{path}: {res.parsed} events ({res.source}), {res.new} new")
        engine.analyze()
        _print_incidents(engine, args.triage)
    elif args.command == "export":
        args.directory.mkdir(parents=True, exist_ok=True)
        files = [f for sid in SCENARIOS for f in get_scenario(sid).files] + benign_noise()
        for f in files:
            (args.directory / f.name).write_text(f.content, encoding="utf-8")
            print(args.directory / f.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
