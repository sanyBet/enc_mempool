"""Run the committee fault cases and a fixed-height Anvil measurement matrix."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def version(*cmd):
    return subprocess.check_output(cmd, text=True).splitlines()[0]


def start_fork(upstream, log):
    args = ["anvil", "--fork-url", upstream, "--fork-block-number", "22000000",
            "--chain-id", "31337", "--hardfork", "cancun", "--no-mining",
            "--order", "fifo", "--host", "127.0.0.1", "--port", "0", "--retries", "2"]
    with log.open("w") as stream:
        return subprocess.Popen(args, stdout=stream, stderr=subprocess.STDOUT)


def local_rpc(node, log):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        if node.poll() is not None:
            raise RuntimeError(f"Anvil startup failed with exit {node.returncode}")
        match = re.search(r"Listening on (127\.0\.0\.1:\d+)", log.read_text())
        if match:
            return "http://" + match[1]
        time.sleep(0.1)
    raise TimeoutError("Anvil startup timed out")


def cold_starts(bridge, member, samples):
    observations = []
    for l, t in [(3, 2), (7, 2), (7, 5)]:
        for sample in range(samples):
            start = time.perf_counter_ns()
            with subprocess.Popen([bridge, member, str(l), str(t), "16"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as p:
                setup = json.loads(p.stdout.readline())
                ready_ms = (time.perf_counter_ns() - start) / 1e6
                p.stdin.close()
                if p.wait(timeout=30) or not setup["ready"]:
                    raise RuntimeError("committee initialization failed")
            observations.append(dict(L=l, T=t, B=16, repetition=sample+1, ready_ms=ready_ms, **setup))
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--upstream", default="https://ethereum.reth.rs/rpc")
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("samples must be positive")
    for directory, targets in [(ROOT / "mempool", ["--bin", "member"]), (HERE, ["--bins"])]:
        subprocess.run(["cargo", "build", "--release", "--locked", *targets], cwd=directory, check=True)
    member = ROOT / "mempool/target/release/member"
    bridge = HERE / "target/release/round4-bridge"
    faults = json.loads(subprocess.check_output([HERE / "target/release/faults", member], text=True))
    startups = cold_starts(bridge, member, args.samples)
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "anvil.log"
        node = start_fork(args.upstream, log)
        try:
            chain = subprocess.check_output([sys.executable, str(HERE / "scenario.py"),
                "--rpc", local_rpc(node, log), "--bridge", str(bridge), "--member", str(member),
                "--samples", str(args.samples)], text=True)
        finally:
            if node.poll() is None:
                node.send_signal(signal.SIGINT)
                node.wait(timeout=30)
    machine = {"platform": platform.platform(), "machine": platform.machine(), "logical_cpus": os.cpu_count(),
               "rustc": version("rustc","-V"), "anvil": version("anvil","--version"), "python": platform.python_version()}
    if platform.system() == "Darwin":
        machine.update(cpu=version("sysctl","-n","machdep.cpu.brand_string"), ram_bytes=int(version("sysctl","-n","hw.memsize")))
    print(json.dumps(dict(machine=machine, cold_starts=startups, process_faults=faults, chain=json.loads(chain)), indent=2))


if __name__ == "__main__":
    main()
