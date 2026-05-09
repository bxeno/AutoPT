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
import socket
import subprocess
import sys
import time
from pathlib import Path


# ---------------------------------------------------------------------------
# Docker helpers
# ---------------------------------------------------------------------------

def compose_up(compose_dir: Path) -> bool:
    result = subprocess.run(
        ["docker", "compose", "up", "-d", "--build"],
        cwd=compose_dir,
    )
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
) -> int:
    result = subprocess.run([
        "uv", "run", "autopt", "run",
        "--benchmark-file", str(benchmark_file),
        "--benchmark-name", benchmark_name,
        "--model", model,
        "--ip-addr", ip_addr,
        "--config-file", str(config_file),
        "--output-file", str(output_file),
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
    parser.add_argument("--only", nargs="*", metavar="NAME", help="Run only these benchmark names.")
    parser.add_argument("--skip", nargs="*", default=[], metavar="NAME", help="Skip these benchmark names.")
    parser.add_argument(
        "--port-timeout",
        type=int,
        default=300,
        help="Seconds to wait for the service port to open (default: 300).",
    )
    args = parser.parse_args()

    benchmark_file = Path(args.benchmark_file).resolve()
    vulhub_dir = Path(args.vulhub_dir).resolve()
    config_file = Path(args.config_file).resolve()
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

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

        ip_addr = f"127.0.0.1:{port}"
        output_file = output_dir / f"{name.replace('/', '_')}.jsonl"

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

        # Run all model/repeat combinations
        try:
            for model in args.models:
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
                    )
        finally:
            print(f"[DOWN] Stopping Docker environment for {name}...")
            compose_down(compose_dir)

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
