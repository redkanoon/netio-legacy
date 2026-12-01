"""Constants for the NETIO Legacy (KSHELL) integration."""

from __future__ import annotations

DOMAIN = "netio_legacy"

DEFAULT_PORT = 1234
DEFAULT_USERNAME = "admin"
DEFAULT_ENCRYPTED_LOGIN = False
DEFAULT_SCAN_INTERVAL = 5
DEFAULT_TIMEOUT = 10

MIN_SCAN_INTERVAL = 2
MAX_SCAN_INTERVAL = 300

MIN_TIMEOUT = 2
MAX_TIMEOUT = 30

CONF_ENCRYPTED_LOGIN = "encrypted_login"
CONF_TIMEOUT = "timeout"
