"""Proves the test-suite network guard is active.

If someone removes `--disable-socket` from pyproject.toml, this test fails,
so kill switch tests can never silently start calling Google APIs.
"""

import socket

import pytest
from pytest_socket import SocketBlockedError

# pytest-socket emits a UserWarning for every blocked call; here blocking is the expected outcome.
pytestmark = pytest.mark.filterwarnings("ignore:A test tried to use socket:UserWarning")


def test_inet_socket_is_blocked() -> None:
    with pytest.raises(SocketBlockedError):
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)


def test_dns_lookup_is_blocked() -> None:
    # A name lookup would be the first step of any real API call.
    with pytest.raises(SocketBlockedError):
        socket.create_connection(("billingbudgets.example.invalid", 443), timeout=1)
