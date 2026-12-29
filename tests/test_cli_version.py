"""CLI regression tests for ``python -m sip_protocol``."""

import subprocess
import sys

from sip_protocol import __version__


def run_cli(*args):
    """Run the module CLI without a shell and return the result."""
    return subprocess.run(
        [sys.executable, "-m", "sip_protocol", *args],
        input="",
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_version_flag_prints_package_version():
    result = run_cli("--version")
    assert result.returncode == 0
    assert result.stdout == f"sip_protocol {__version__}\n"
    assert result.stderr == ""


def test_help_lists_version_and_existing_options():
    result = run_cli("--help")
    assert result.returncode == 0
    assert "--version" in result.stdout
    assert "--psk" in result.stdout


def test_no_arguments_still_requires_psk():
    result = run_cli()
    assert result.returncode == 2
    assert "--psk" in result.stderr
