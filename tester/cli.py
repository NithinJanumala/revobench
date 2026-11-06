"""Command line:  python -m tester.cli {run,summary,rejudge} ...

Passwords are NEVER taken from the command line (it ends up in shell history and process
lists). Set REVOBENCH_PW_<USER> instead, e.g. REVOBENCH_PW_RAHUL; otherwise the lab default
from tester.scenarios is used.
"""

import argparse
import asyncio
import os
import re
import sys
from collections import Counter

from tester.evidence import append_jsonl, load_jsonl, make_record
from tester.policy import Policy, load_policy
from tester.rejudge import changed, rejudge
from tester.scenarios import LAB_ADMIN, lab_password, run_revoke_membership, run_revoke_sessions
from tester.summary import VERDICTS, format_interval, format_table, summarize

SCENARIOS = {"revoke_membership": run_revoke_membership, "revoke_sessions": run_revoke_sessions}
EXIT_ALL_HARNESS_ERRORS = 2


def password_for(username: str) -> str:
    var = "REVOBENCH_PW_" + re.sub(r"[^A-Za-z0-9]", "_", username).upper()
    return os.environ.get(var) or lab_password(username)


def cmd_run(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    if args.subject or args.control:
        data = policy.model_dump(mode="json")
        data["subject"] = args.subject or data["subject"]
        data["control_subject"] = args.control or data["control_subject"]
        policy = Policy.model_validate(data)
    scenario = SCENARIOS[args.scenario]

    verdicts: Counter[str] = Counter()
    harness_errors = 0
    for n in range(1, args.repeats + 1):
        secrets: list[str] = []
        run = asyncio.run(scenario(
            args.target_url, policy, args.target_label,
            admin=args.admin, password_for=password_for, secrets_sink=secrets,
        ))
        record = make_record(run, policy, admin=args.admin, target_url=args.target_url,
                             target_label=args.target_label, secrets=secrets)
        append_jsonl(args.out, record, secrets=secrets)

        j = record.judgement
        verdicts[j.overall] += 1
        harness_errors += run.harness_error is not None
        findings = ",".join(f"{f.requirement}:{f.verdict}" for f in j.findings)
        line = f"#{n} {j.overall} interval={format_interval(j.enforcement_interval_ms)} findings={findings}"
        if run.harness_error:
            line += f" harness_error={record.run.harness_error}"
        print(line, flush=True)

    print("summary: " + " ".join(f"{v}={verdicts.get(v, 0)}" for v in VERDICTS))
    # A VIOLATION is a finding, not a crash. Only "nothing worked at all" is an error exit.
    return EXIT_ALL_HARNESS_ERRORS if harness_errors == args.repeats else 0


def cmd_summary(args: argparse.Namespace) -> int:
    print(format_table(summarize(load_jsonl(args.input))))
    return 0


def cmd_rejudge(args: argparse.Namespace) -> int:
    results = rejudge(load_jsonl(args.input))
    diff = changed(results)
    print(f"{len(results)} records re-judged, {len(diff)} verdicts changed")
    for record_id, old, new in diff:
        print(f"  {record_id}: {old} -> {new}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m tester.cli", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run a scenario N times and append evidence")
    run.add_argument("--policy", required=True, help="policy JSON file")
    run.add_argument("--target-url", required=True, help="e.g. http://127.0.0.1:8000")
    run.add_argument("--target-label", required=True, help="e.g. lab:vuln_stale_cache")
    run.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    run.add_argument("--repeats", type=int, default=1)
    run.add_argument("--out", required=True, help="evidence file (.jsonl), appended to")
    run.add_argument("--admin", default=LAB_ADMIN, help="admin username")
    run.add_argument("--subject", help="override policy.subject")
    run.add_argument("--control", help="override policy.control_subject")
    run.set_defaults(func=cmd_run)

    summary = sub.add_parser("summary", help="aggregate an evidence file")
    summary.add_argument("--in", dest="input", required=True)
    summary.set_defaults(func=cmd_summary)

    rj = sub.add_parser("rejudge", help="re-judge saved evidence with the current oracle")
    rj.add_argument("--in", dest="input", required=True)
    rj.set_defaults(func=cmd_rejudge)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "repeats", 1) < 1:
        print("--repeats must be >= 1", file=sys.stderr)
        return 1
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
