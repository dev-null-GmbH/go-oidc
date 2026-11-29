#!/usr/bin/env python3
"""Check complete supplier exports alongside the unmodified conformance runner."""
from collections import defaultdict
from contextlib import redirect_stdout
import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def check_block_order(events):
    starts = set()
    for event in events:
        block = event.get("blockId")
        if event.get("startBlock") is True and event.get("src") == "-START-BLOCK-":
            if not block or block in starts:
                raise ValueError("Missing or duplicate block ID in export")
            starts.add(block)
        elif block is not None and "result" in event and block not in starts:
            raise ValueError("Exported result precedes its block start")


def check_module(export, config_file, failures, skips, analyze):
    info, events = export["testInfo"], export["results"]
    if info["status"] not in ("FINISHED", "INTERRUPTED") or not events:
        raise ValueError("Incomplete conformance result")
    name, variant, status = info["testName"], info["variant"], info["result"]
    expected = [entry for entry in skips if entry["test-name"] == name
                and entry["configuration-filename"] == config_file and entry["variant"] == variant]
    if expected or status == "SKIPPED":
        reasons = [(event.get("src"), event.get("msg")) for event in events if event.get("result") == "SKIPPED"]
        if (len(expected) != 1 or info["status"] != "FINISHED" or status != "SKIPPED"
                or not expected[0]["skip-message"] or reasons != [(name, expected[0]["skip-message"])]):
            raise ValueError("Unexpected skip status, module, variant or reason")
    check_block_order(events)
    counts = defaultdict(int)
    analyze(info["testId"], name, variant, status, {"config_file": config_file}, events,
            [entry.copy() for entry in failures], [entry.copy() for entry in expected], counts)
    if any(count for label, count in counts.items() if label.startswith("UNEXPECTED_") or label.endswith("_NOT_HAPPEN")):
        raise ValueError("Unexpected or missing condition in export")
    return expected


SUITE_SCRIPTS = Path(__file__).resolve().parents[1] / "conformance-suite/scripts"


def verify(profile, archives):
    sys.path.insert(0, str(SUITE_SCRIPTS))
    # The upstream module installs a stdout filter at import time.
    with redirect_stdout(sys.stdout):
        analyze = runpy.run_path(str(SUITE_SCRIPTS / "run-test-plan.py"))["analyze_result_logs"]
    def policy(name):
        path = profile / name
        return json.loads(path.read_bytes()) if path.exists() else []
    failures, skips = policy("failures.json"), policy("skips.json")
    config_file = "./" + (profile / "config.json").as_posix()
    found = []
    checked = 0
    for path in archives:
        with ZipFile(path) as archive:
            members = archive.namelist()
            names = [name for name in members if name.endswith(".json")]
            if not names or len(set(members)) != len(members):
                raise ValueError("Missing or duplicated result in export")
            for name in names:
                if not archive.read(name[:-5] + ".sig"):
                    raise ValueError("Missing supplier signature")
                found.extend(check_module(json.loads(archive.read(name)), config_file, failures, skips, analyze))
                checked += 1
    if not checked or found != skips:
        raise ValueError("Missing or duplicate documented skip")
    print(f"Checked {checked} exported module results and {len(found)} documented skips")


def run(args):
    position = args.index("--export-dir") + 1
    profile = Path(args[position])
    # Each invocation checks only the exports of the supplier process it started.
    with TemporaryDirectory(prefix=".conformance-export-", dir=profile) as temporary:
        args[position] = temporary
        # The native analyzer reports this diagnostic when it stops reading a
        # module's remaining conditions. Its overall exit can still be zero.
        truncated = False
        with subprocess.Popen([sys.executable, SUITE_SCRIPTS / "run-test-plan.py", *args],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as runner:
            for line in runner.stdout:
                if b"Unknown block ID in results: " in line:
                    truncated = True
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            status = runner.wait()
        archives = []
        for source in sorted(Path(temporary).glob("*.zip")):
            destination = profile / source.name
            if destination.exists():
                raise ValueError("Supplier export already exists")
            source.rename(destination)
            archives.append(destination)
        if status:
            return status
        if truncated:
            raise ValueError("Upstream stopped reading a module log")
        verify(profile, archives)
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--run"]:
        sys.exit(run(sys.argv[2:]))
    verify(Path(sys.argv[1]), [Path(path) for path in sys.argv[2:]])
