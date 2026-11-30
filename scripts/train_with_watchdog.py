"""Run a training command with a no-output watchdog and complete log capture."""

from __future__ import annotations

import argparse
import os
import selectors
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--idle-seconds", type=float, default=1800.0)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command after --")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        raise ValueError("A training command is required after --")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    last_output = started
    timed_out = False
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
        env=dict(os.environ, PYTHONUNBUFFERED="1"),
    )
    assert process.stdout is not None
    with args.log.open("w", encoding="utf-8") as log:
        log.write(f"WATCHDOG command={shlex.join(command)} idle_seconds={args.idle_seconds}\n")
        log.flush()
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            events = selector.select(timeout=5.0)
            for key, _ in events:
                line = key.fileobj.readline()
                if line:
                    log.write(line)
                    log.flush()
                    last_output = time.monotonic()
            if process.poll() is not None:
                remainder = process.stdout.read()
                if remainder:
                    log.write(remainder)
                break
            idle = time.monotonic() - last_output
            if idle > args.idle_seconds:
                timed_out = True
                message = f"WATCHDOG_TIMEOUT no output for {idle:.1f}s; terminating process group {process.pid}\n"
                log.write(message)
                log.flush()
                sys.stderr.write(message)
                os.killpg(process.pid, signal.SIGTERM)
                time.sleep(10)
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                break
        log.write(f"WATCHDOG_EXIT returncode={process.returncode} elapsed_sec={time.monotonic()-started:.3f} timed_out={timed_out}\n")
    if timed_out:
        raise SystemExit(70)
    raise SystemExit(process.returncode or 0)


if __name__ == "__main__":
    main()
