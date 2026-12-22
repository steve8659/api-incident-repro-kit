"""Command line entry point for fixture-backed escalation packets."""

from argparse import ArgumentParser
import json
from pathlib import Path

from .packet import build_packet, request_id_for_har_entry
from .scenarios import CASE_NAMES, run_cases

MAX_INPUT_BYTES = 1024 * 1024
MAX_HAR_BYTES = 64 * MAX_INPUT_BYTES


def load_input(path: Path, limit: int = MAX_INPUT_BYTES) -> object:
    with path.open("rb") as source:
        contents = source.read(limit + 1)
    if len(contents) > limit:
        raise ValueError("Input size limit exceeded")
    return json.loads(contents)


def main() -> None:
    parser = ArgumentParser(description="Run loopback API incidents and print safe escalation packets.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--case", choices=("all", *CASE_NAMES), default="all")
    source.add_argument("--input", type=Path, help="Project a local JSON report with case and events fields.")
    source.add_argument("--har", type=Path, help="Inspect a local HAR export without echoing its contents.")
    parser.add_argument("--output", type=Path, help="Write the packet to this path.")
    parser.add_argument("--request-id", type=int, metavar="ENTRY",
                        help="Privately look up the original request ID from a single HAR entry.")
    args = parser.parse_args()
    if args.request_id is not None and (args.har is None or args.output is not None):
        parser.error("--request-id requires --har and cannot be used with --output.")
    if args.output is not None and args.output.exists():
        parser.error("Choose an output path that does not already exist.")
    if args.input is not None or args.har is not None:
        limit = MAX_HAR_BYTES if args.har is not None else MAX_INPUT_BYTES
        try:
            data = load_input(args.input or args.har, limit)
        except (OSError, ValueError, RecursionError):
            parser.error(f"Input must be a readable JSON file (up to {limit // MAX_INPUT_BYTES} MiB).")
        if args.request_id is not None:
            identifier = request_id_for_har_entry(data, args.request_id)
            if identifier is None:
                parser.error("No usable request ID for that HAR entry.")
            print(json.dumps({"entry": args.request_id, "request_id": identifier}))
            return
        if args.har is not None:
            reports = [{"case": "har-capture", "har": data}]
        elif isinstance(data, dict) and isinstance(data.get("case"), str) and data["case"] in CASE_NAMES:
            reports = [data]
        else:
            parser.error("A JSON report must have a recognized case field.")
    else:
        reports = run_cases(args.case)

    packets = [build_packet(report) for report in reports]
    output = json.dumps(packets, indent=2, sort_keys=True) + "\n"
    if args.output is None:
        print(output, end="")
    else:
        try:
            with args.output.open("x", encoding="utf-8") as destination:
                destination.write(output)
        except OSError:
            parser.error("Unable to create the requested output file.")


if __name__ == "__main__":
    main()
