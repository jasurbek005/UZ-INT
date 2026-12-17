"""Integration checks for the offline sandbox probe."""

import ast
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]

LAUNCHER = ROOT / "scripts/cti/sandbox_probe.sh"
PROBE = ROOT / "security/sandbox/probe.py"

EXPECTED_KEYS = {
    "network_isolated",
    "home_empty",
    "capabilities_dropped",
    "system_read_only",
    "environment_clean",
    "passed",
}


def run_probe(env=None):
    result = subprocess.run(
        [str(LAUNCHER)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )

    assert result.returncode == 0, (
        "Sandbox probe failed"
    )

    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def probe_result():
    return run_probe()


def test_launcher_exists():
    assert LAUNCHER.is_file()


def test_launcher_executable():
    assert os.access(LAUNCHER, os.X_OK)


def test_launcher_syntax():
    subprocess.run(
        ["/usr/bin/bash", "-n", str(LAUNCHER)],
        check=True,
        timeout=5,
    )


def test_probe_python_syntax():
    ast.parse(PROBE.read_text(encoding="utf-8"))


def test_probe_success(probe_result):
    assert probe_result["passed"] is True


def test_probe_schema(probe_result):
    assert set(probe_result) == EXPECTED_KEYS
    assert all(
        type(value) is bool
        for value in probe_result.values()
    )


def test_network_isolation(probe_result):
    assert probe_result["network_isolated"] is True


def test_home_isolation(probe_result):
    assert probe_result["home_empty"] is True


def test_capabilities_removed(probe_result):
    assert probe_result["capabilities_dropped"] is True


def test_read_only_system(probe_result):
    assert probe_result["system_read_only"] is True


def test_clean_environment(probe_result):
    assert probe_result["environment_clean"] is True


def test_synthetic_secret_environment():
    env = os.environ.copy()

    for name in (
        "BOT_TOKEN",
        "TELEGRAM_BOT_TOKEN",
        "API_KEY",
        "DATABASE_URL",
    ):
        env[name] = "synthetic-test-value"

    result = run_probe(env=env)

    assert result["environment_clean"] is True
    assert result["passed"] is True


def test_repeated_execution():
    first = run_probe()
    second = run_probe()

    assert first == second


def test_parallel_execution():
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(run_probe)
            for _ in range(4)
        ]

        results = [
            future.result()
            for future in futures
        ]

    assert all(
        result["passed"] is True
        for result in results
    )


def test_result_consistency(probe_result):
    checks = [
        value
        for key, value in probe_result.items()
        if key != "passed"
    ]

    assert probe_result["passed"] == all(checks)
