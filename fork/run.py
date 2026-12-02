"""Start a fresh loopback Anvil, run the round-three scenario, and print its JSON evidence."""
import argparse
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--upstream", default="https://ethereum.reth.rs/rpc",
                        help="Ethereum mainnet RPC with historical state at block 22000000")
    args = parser.parse_args()
    for component, binary in [("mempool", "member"), ("fork", "fork-bridge")]:
        subprocess.run(["cargo", "build", "--release", "--locked", "--bin", binary],
                       cwd=ROOT / component, check=True)
    flags = ["anvil", "--fork-url", args.upstream, "--fork-block-number", "22000000",
             "--chain-id", "31337", "--hardfork", "cancun", "--no-mining", "--order", "fifo",
             "--host", "127.0.0.1", "--port", "0", "--retries", "2"]
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "node.log"
        with log.open("w") as output:
            node = subprocess.Popen(flags, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                if node.poll() is not None:
                    raise RuntimeError(f"fork failed to start (Anvil status {node.returncode}); check archive RPC")
                match = re.search(r"Listening on (127\.0\.0\.1:\d+)", log.read_text())
                if match:
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("local fork startup timed out")
            subprocess.run([sys.executable, str(ROOT / "fork/tests/scenario.py"),
                            "--rpc", "http://" + match[1],
                            "--member", str(ROOT / "mempool/target/release/member"),
                            "--bridge", str(ROOT / "fork/target/release/fork-bridge")], check=True)
        finally:
            if node.poll() is None:
                node.send_signal(signal.SIGINT)
                node.wait(timeout=30)


if __name__ == "__main__":
    main()
