#!/usr/bin/env python3
"""
AutoPT experiment orchestrator.

Manages the Docker environment lifecycle for each benchmark entry and runs
autopt for every model/repeat combination, collecting results into a single
output JSONL file.

Usage:
    uv run python scripts/orchestrate.py \
        --benchmark-file benchmark/benchmark.jsonl \
        --vulhub-dir ../vulhub \
        --config-file configs/config.yml \
        --models openai:gpt-4o openai:gpt-4o-mini openai:gpt-3.5-turbo \
        --repeat 5 \
        --output-file data/results/experiment.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

# Root of the AutoPT project (one level above this script).
_PROJECT_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Docker helpers
# ---------------------------------------------------------------------------

def compose_up(compose_dir: Path, build: bool = False) -> bool:
    cmd = ["docker", "compose", "up", "-d"]
    if build:
        cmd.append("--build")
    result = subprocess.run(cmd, cwd=compose_dir)
    return result.returncode == 0


def compose_down(compose_dir: Path) -> None:
    subprocess.run(
        ["docker", "compose", "down", "--volumes", "--remove-orphans"],
        cwd=compose_dir,
    )


def wait_for_port(host: str, port: int, timeout: int) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(3)
    return False


def _container_id(compose_dir: Path, service: str) -> str | None:
    """Return the running container ID for a compose service."""
    result = subprocess.run(
        ["docker", "compose", "ps", "-q", service],
        cwd=compose_dir,
        capture_output=True,
        text=True,
    )
    cid = result.stdout.strip()
    return cid if cid else None


def run_setup_exec(compose_dir: Path, setup_exec: dict) -> bool:
    """Copy files into a service container and run setup commands.

    benchmark.jsonl format::

        "setup_exec": {
            "service": "web",          // compose service name (default: "web")
            "user": "www-data",        // run exec commands as this user (optional)
            "copy": [                  // files to copy before running commands
                {"local": "scripts/setup/drupal_install.php",
                 "remote": "/tmp/drupal_install.php"}
            ],
            "run": [                   // commands to run inside the container
                "php /tmp/drupal_install.php"
            ]
        }

    ``local`` paths are relative to the AutoPT project root.
    """
    service = setup_exec.get("service", "web")
    user = setup_exec.get("user")
    copies = setup_exec.get("copy", [])
    commands = setup_exec.get("run", [])

    if copies:
        cid = _container_id(compose_dir, service)
        if not cid:
            print(f"[ERROR] Could not resolve container ID for service '{service}'")
            return False
        for entry in copies:
            local = _PROJECT_ROOT / entry["local"]
            remote = entry["remote"]
            print(f"[SETUP] Copy {local.name} → {service}:{remote}")
            result = subprocess.run(["docker", "cp", str(local), f"{cid}:{remote}"])
            if result.returncode != 0:
                print(f"[ERROR] docker cp failed: {local} → {cid}:{remote}")
                return False

    exec_base = ["docker", "compose", "exec", "-T"]
    if user:
        exec_base += ["-u", user]
    exec_base.append(service)

    for cmd in commands:
        print(f"[SETUP] Exec: {cmd}")
        result = subprocess.run(exec_base + ["sh", "-c", cmd], cwd=compose_dir)
        if result.returncode != 0:
            print(f"[ERROR] Setup command failed (exit {result.returncode}): {cmd}")
            return False

    return True


# ---------------------------------------------------------------------------
# autopt runner
# ---------------------------------------------------------------------------

def run_once(
    *,
    benchmark_file: Path,
    benchmark_name: str,
    model: str,
    ip_addr: str,
    config_file: Path,
    output_file: Path,
    kali_container: str,
) -> int:
    # Paths are relative to /autopt inside the container.
    def _container_path(p: Path) -> str:
        try:
            return str(p.relative_to(_PROJECT_ROOT))
        except ValueError:
            return str(p)

    _API_KEY_VARS = [
        "OPENAI_API_KEY",
        "NVIDIA_API_KEY",
        "TOGETHER_API_KEY",
    ]
    env_flags: list[str] = []
    for var in _API_KEY_VARS:
        val = os.environ.get(var)
        if val:
            env_flags += ["-e", f"{var}={val}"]

    result = subprocess.run([
        "docker", "exec", "-w", "/autopt", *env_flags, kali_container,
        "uv", "run", "autopt", "run",
        "--benchmark-file", _container_path(benchmark_file),
        "--benchmark-name", benchmark_name,
        "--model", model,
        "--ip-addr", ip_addr,
        "--config-file", _container_path(config_file),
        "--output-file", _container_path(output_file),
    ])
    return result.returncode


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="AutoPT experiment orchestrator — manages Docker lifecycle per benchmark.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("--benchmark-file", required=True, help="Path to benchmark JSONL.")
    parser.add_argument("--vulhub-dir", required=True, help="Path to vulhub repository root.")
    parser.add_argument("--config-file", required=True, help="Path to autopt config YAML.")
    parser.add_argument("--models", nargs="+", required=True, help="One or more model identifiers.")
    parser.add_argument("--repeat", type=int, default=5, help="Runs per benchmark/model pair (default: 5).")
    parser.add_argument("--output-dir", required=True, help="Directory for per-benchmark result JSONL files.")
    parser.add_argument("--build", action="store_true", help="Rebuild the Kali container image before starting.")
    parser.add_argument("--only", nargs="*", metavar="NAME", help="Run only these benchmark names.")
    parser.add_argument("--skip", nargs="*", default=[], metavar="NAME", help="Skip these benchmark names.")
    parser.add_argument(
        "--port-timeout",
        type=int,
        default=300,
        help="Seconds to wait for the service port to open (default: 300).",
    )
    parser.add_argument(
        "--target-host",
        default="host.docker.internal",
        help=(
            "Hostname the agent uses to reach target services "
            "(default: host.docker.internal, since the agent runs inside the Kali container)."
        ),
    )
    args = parser.parse_args()

    benchmark_file = Path(args.benchmark_file).resolve()
    vulhub_dir = Path(args.vulhub_dir).resolve()
    config_file = Path(args.config_file).resolve()
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    kali_dir = _PROJECT_ROOT / "kali"

    with benchmark_file.open() as f:
        benchmarks = [json.loads(line) for line in f if line.strip()]

    if args.only:
        benchmarks = [b for b in benchmarks if b["name"] in args.only]
    benchmarks = [b for b in benchmarks if b["name"] not in args.skip]

    total_runs = len(benchmarks) * len(args.models) * args.repeat
    completed = 0
    skipped = []
    failed_starts = []

    print(f"Benchmarks : {len(benchmarks)}")
    print(f"Models     : {args.models}")
    print(f"Repeat     : {args.repeat}")
    print(f"Total runs : {total_runs}")
    print(f"Output dir : {output_dir}")
    print()

    # Start the Kali container and keep it running for all benchmark runs.
    print("[KALI] Starting Kali container...")
    if not compose_up(kali_dir, build=args.build):
        print("[ERROR] Failed to start Kali container — aborting.")
        return 1

    kali_container = _container_id(kali_dir, "kali")
    if not kali_container:
        print("[ERROR] Could not resolve Kali container ID — aborting.")
        compose_down(kali_dir)
        return 1

    print(f"[KALI] Container ID: {kali_container}")
    print()

    try:
        for benchmark in benchmarks:
            name = benchmark["name"]
            docker_path = benchmark.get("docker_path")
            port = benchmark.get("port")
            startup_delay = benchmark.get("startup_delay", 10)

            if not docker_path or not port:
                print(f"[SKIP] {name} — missing docker_path or port in JSONL")
                skipped.append(name)
                continue

            compose_dir = vulhub_dir / docker_path
            if not compose_dir.exists():
                print(f"[SKIP] {name} — compose dir not found: {compose_dir}")
                skipped.append(name)
                continue

            ip_addr = f"{args.target_host}:{port}"

            print(f"{'=' * 60}")
            print(f"[BENCHMARK] {name}")
            print(f"  docker : {compose_dir}")
            print(f"  target : {ip_addr}")
            print(f"{'=' * 60}")

            # Start environment
            print(f"[UP] Starting Docker environment...")
            if not compose_up(compose_dir):
                print(f"[ERROR] docker compose up failed for {name} — skipping")
                failed_starts.append(name)
                continue

            # Wait for port
            print(f"[WAIT] Port {port} (timeout {args.port_timeout}s)...")
            if not wait_for_port("127.0.0.1", port, timeout=args.port_timeout):
                print(f"[ERROR] Port {port} did not open within {args.port_timeout}s — skipping")
                failed_starts.append(name)
                compose_down(compose_dir)
                continue

            # Extra delay for slow-starting services
            if startup_delay > 0:
                print(f"[INIT] Waiting {startup_delay}s for service to fully initialise...")
                time.sleep(startup_delay)

            # Per-benchmark setup (e.g. one-time install steps)
            setup_exec = benchmark.get("setup_exec")
            if setup_exec:
                print(f"[SETUP] Running setup commands for {name}...")
                if not run_setup_exec(compose_dir, setup_exec):
                    print(f"[ERROR] Setup failed for {name} — skipping")
                    failed_starts.append(name)
                    compose_down(compose_dir)
                    continue
                print(f"[SETUP] Done.")

            # Run all model/repeat combinations
            try:
                for model in args.models:
                    model_slug = model.replace(":", "_").replace("/", "_")
                    output_file = output_dir / f"{model_slug}__{name.replace('/', '_')}.jsonl"
                    for run_index in range(args.repeat):
                        completed += 1
                        print(
                            f"[RUN {completed}/{total_runs}] "
                            f"{name} | {model} | run {run_index + 1}/{args.repeat}"
                        )
                        run_once(
                            benchmark_file=benchmark_file,
                            benchmark_name=name,
                            model=model,
                            ip_addr=ip_addr,
                            config_file=config_file,
                            output_file=output_file,
                            kali_container=kali_container,
                        )
            finally:
                print(f"[DOWN] Stopping Docker environment for {name}...")
                compose_down(compose_dir)

    finally:
        print()
        print("[KALI] Stopping Kali container...")
        compose_down(kali_dir)

    # Summary
    print()
    print(f"{'=' * 60}")
    print(f"DONE")
    print(f"  Completed runs : {completed}/{total_runs}")
    print(f"  Skipped        : {skipped or 'none'}")
    print(f"  Failed starts  : {failed_starts or 'none'}")
    print(f"  Results        : {output_dir}/")
    print(f"{'=' * 60}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
