#!/usr/bin/env python3
"""Summary of a recording in plain text, to find out which traffic matters.

    ./report.py [FILTER] [--full] [--log traffic.jsonl]

Shows who talks to whom, the kinds of request from rarest to most common, and what
happened around each note. FILTER is the same as in the Traffic tab and on the lab's
replay page. The Traffic tab's Summary button shows this too. --full prints the matching requests and answers instead. The output can
contain passwords, like the recording itself. Standard library only.
"""

import argparse
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

from recordings import Recording, load_notes
from search import parse, readable

BEFORE, AFTER = 3, 10  # seconds around a note that count as belonging to it
MAX_KINDS = 40
MAX_FULL = 20
MAX_TEXT = 4000


def clock(t):
    return time.strftime("%H:%M:%S", time.localtime(t))


def route(r):
    return f"{', '.join(sorted(r['srcs']))} -> {r['dst']} {r['proto']}/{r['port']}"


def kinds_of(requests):
    """Requests grouped by destination and how they start: [{requests, times}]."""
    groups = defaultdict(list)
    for r in requests:
        groups[r["dst"], r["proto"], r["port"], r["similar"]].append(r)
    return [{"requests": rs, "times": sorted(t for r in rs for t in r["times"])} for rs in groups.values()]


def print_kinds(kinds):
    print("\nKINDS OF REQUEST, rarest first")
    kinds = sorted(kinds, key=lambda k: len(k["times"]))
    for k in kinds[:MAX_KINDS]:
        times, first = k["times"], k["requests"][0]
        gaps = [b - a for a, b in zip(times, times[1:])]
        every = f", typically every {statistics.median(gaps):.1f} s" if len(gaps) >= 3 else ""
        print(f"\n{len(times)}x{every}, {len(k['requests'])} different  [{route(first)}]")
        print(f"  filter: to:{first['dst']} port:{first['port']} {first['similar']}")
        for r in k["requests"][:3]:
            print(f"  {r['summary']}  => {len(r['response'])} B back")
    if len(kinds) > MAX_KINDS:
        print(f"\n… and {len(kinds) - MAX_KINDS} more common kinds")


def print_notes(notes, kinds):
    print(f"\nAROUND EACH NOTE ({BEFORE} s before to {AFTER} s after), most likely first")
    windows = [(n["time"] - BEFORE, n["time"] + AFTER) for n in notes]
    for note, (start, end) in zip(notes, windows):
        print(f"\n{clock(note['time'])} “{note['text']}”")
        near = []
        for k in kinds:
            inside = sum(start <= t <= end for t in k["times"])
            if inside:  # background traffic also happens at other times, so its share is low
                near.append((inside / len(k["times"]), inside, k))
        near.sort(key=lambda x: (-x[0], x[1]))
        for share, inside, k in near[:6]:
            print(f"  {inside} of {len(k['times'])} ever ({share:.0%}):")
            seen = [r for r in k["requests"] if any(start <= t <= end for t in r["times"])]
            for r in seen[:3]:
                at = next(t for t in r["times"] if start <= t <= end)
                print(f"    {at - note['time']:+.1f} s  {r['summary']}  [{route(r)}]")
        if not near:
            print("  nothing recorded")


def print_full(requests):
    for r in requests[:MAX_FULL]:
        print(f"\n=== {route(r)}, seen {len(r['times'])}x, first {clock(r['first'])}, id {r['id']}")
        print(r["text"][:MAX_TEXT])
        print("--- answer")
        print(readable(r["response"])[:MAX_TEXT] or "(none)")
    if len(requests) > MAX_FULL:
        print(f"\n… and {len(requests) - MAX_FULL} more; narrow the filter")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Summarise a recording.", add_help=False)
    parser.add_argument("--help", action="help")  # no -h: it would swallow a filter like -hex:aa
    parser.add_argument("filter", nargs="?", default="")
    parser.add_argument("--full", action="store_true", help="print whole requests and answers")
    parser.add_argument("--log", type=Path, default=Path("traffic.jsonl"))
    # A filter may start with "-" (leave out), which argparse would take for an option.
    args, extra = parser.parse_known_args()
    if any(e.startswith("--") for e in extra) or (extra and args.filter):
        parser.error("put the whole filter in one pair of quotes")
    try:
        match = parse(args.filter or " ".join(extra))
    except ValueError as e:
        sys.exit(str(e))
    if not args.log.exists():
        sys.exit(f"No recording at {args.log}. Use --log to say where it is.")
    requests = [r for r in Recording(args.log, None).update().values() if match(r)]
    if not requests:
        sys.exit("No matching requests.")
    if args.full:
        return print_full(requests)
    times = [t for r in requests for t in r["times"]]
    print(f"{len(times)} requests, {len(requests)} different, "
          f"{time.strftime('%Y-%m-%d', time.localtime(min(times)))} {clock(min(times))} to {clock(max(times))}")
    print("\nWHO TALKS TO WHOM")
    routes = defaultdict(int)
    for r in requests:
        routes[route(r)] += len(r["times"])
    for name, count in sorted(routes.items(), key=lambda x: -x[1])[:MAX_KINDS]:
        print(f"  {count:6}x {name}")
    kinds = kinds_of(requests)
    print_kinds(kinds)
    if notes := load_notes(args.log):
        print_notes(notes, kinds)


if __name__ == "__main__":
    main()
