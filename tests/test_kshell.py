"""Unit tests for the async NETIO KSHELL client and integration metadata."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPONENT_DIR = REPO_ROOT / "custom_components" / "netio_legacy"

# Load kshell directly without importing homeassistant so tests run standalone.
_KSHELL_SPEC = importlib.util.spec_from_file_location(
    "netio_legacy_kshell", COMPONENT_DIR / "kshell.py"
)
assert _KSHELL_SPEC and _KSHELL_SPEC.loader
kshell = importlib.util.module_from_spec(_KSHELL_SPEC)
sys.modules[_KSHELL_SPEC.name] = kshell
_KSHELL_SPEC.loader.exec_module(kshell)


class MockKshellServer:
    """In-process mock Koukaam NETIO-230x KSHELL TCP server."""

    def __init__(
        self,
        *,
        username: str = "admin",
        password: str = "secret",
        challenge_hash: str = "EB5D61F6",
        support_clogin: bool = True,
        initial_states: list[bool] | None = None,
        alias: str | None = "NETIO-230B",
        version: str | None = "V2.35",
        outlet_names: dict[int, str] | None = None,
        send_telnet_iac: bool = False,
        reject_metadata_code: int | None = None,
        timeout_on_port_list: bool = False,
        spaced_statuses: bool = False,
        snapshot_until_reconnect: bool = False,
        ignored_switches: int = 0,
        transitional_reads: int = 0,
        drop_switch_response: bool = False,
        minimum_switch_interval: float = 0.0,
    ) -> None:
        self.username = username
        self.password = password
        self.challenge_hash = challenge_hash
        self.support_clogin = support_clogin
        self.states = list(initial_states or [True, False, True, False])
        self.alias = alias
        self.version = version
        self.outlet_names = dict(
            outlet_names
            if outlet_names is not None
            else {1: "Router", 2: "Switch", 3: "NAS", 4: ""}
        )
        self.send_telnet_iac = send_telnet_iac
        self.reject_metadata_code = reject_metadata_code
        self.timeout_on_port_list = timeout_on_port_list
        self.spaced_statuses = spaced_statuses
        self.snapshot_until_reconnect = snapshot_until_reconnect
        self.ignored_switches = ignored_switches
        self.transitional_reads = transitional_reads
        self.drop_switch_response = drop_switch_response
        self.minimum_switch_interval = minimum_switch_interval
        self._last_switch_at = float("-inf")
        self._pending_switch: tuple[int, bool, int] | None = None
        self.switch_received = asyncio.Event()

        self.active_connections = 0
        self.total_connections = 0
        self.max_concurrent_connections = 0
        self.quit_count = 0
        self.commands_received: list[str] = []
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self._active_writers: list[asyncio.StreamWriter] = []

    async def start(self) -> None:
        """Start listening on a random localhost TCP port."""
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sockets = self._server.sockets
        assert sockets
        self.port = sockets[0].getsockname()[1]

    async def stop(self) -> None:
        """Stop the mock server."""
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def drop_all_clients(self) -> None:
        """Forcibly drop all active client connections to simulate unexpected EOF."""
        for writer in list(self._active_writers):
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.active_connections += 1
        self.total_connections += 1
        self._active_writers.append(writer)
        self.max_concurrent_connections = max(
            self.max_concurrent_connections, self.active_connections
        )
        authenticated = False
        session_states = self.states.copy() if self.snapshot_until_reconnect else None
        try:
            prefix = b"\xff\xfb\x01\xff\xfd\x03" if self.send_telnet_iac else b""
            greeting = f"100 HELLO {self.challenge_hash} - KSHELL V1.5\r\n".encode(
                "utf-8"
            )
            writer.write(prefix + greeting)
            await writer.drain()

            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                self.commands_received.append(line)

                if line == "quit":
                    self.quit_count += 1
                    writer.write(b"110 BYE\r\n")
                    await writer.drain()
                    break

                if line.startswith("clogin "):
                    if not self.support_clogin:
                        writer.write(b"502 UNKNOWN COMMAND\r\n")
                        await writer.drain()
                        continue
                    parts = line.split(maxsplit=2)
                    expected = hashlib.md5(
                        f"{self.username}{self.password}{self.challenge_hash}".encode(
                            "utf-8"
                        )
                    ).hexdigest()
                    if (
                        len(parts) == 3
                        and parts[1] == self.username
                        and parts[2].lower() == expected
                    ):
                        authenticated = True
                        writer.write(b"250 OK\r\n")
                    else:
                        writer.write(b"503 INVALID LOGIN\r\n")
                    await writer.drain()
                    continue

                if line.startswith("login "):
                    parts = line.split(maxsplit=2)
                    if (
                        len(parts) == 3
                        and parts[1] == self.username
                        and parts[2] == self.password
                    ):
                        authenticated = True
                        writer.write(b"250 OK\r\n")
                    else:
                        writer.write(b"503 INVALID LOGIN\r\n")
                    await writer.drain()
                    continue

                if not authenticated:
                    writer.write(b"505 FORBIDDEN\r\n")
                    await writer.drain()
                    continue

                if line == "port list":
                    if self.timeout_on_port_list:
                        writer.write(b"130 CONNECTION TIMEOUT\r\n")
                        await writer.drain()
                        break
                    states = session_states if session_states is not None else self.states
                    bits = ["1" if state else "0" for state in states]
                    if self._pending_switch is not None:
                        index, target, reads_left = self._pending_switch
                        if reads_left:
                            bits[index] = "3" if target else "2"
                            self._pending_switch = (index, target, reads_left - 1)
                        else:
                            self.states[index] = target
                            bits[index] = "1" if target else "0"
                            self._pending_switch = None
                    separator = " " if self.spaced_statuses else ""
                    writer.write(f"250 {separator.join(bits)}\r\n".encode("utf-8"))
                    await writer.drain()
                    continue

                parts = line.split()
                if len(parts) == 3 and parts[0] == "port" and parts[1].isdigit():
                    self.switch_received.set()
                    index = int(parts[1]) - 1
                    target = parts[2] == "1"
                    now = asyncio.get_running_loop().time()
                    if not 0 <= index < len(self.states) or parts[2] not in ("0", "1"):
                        writer.write(b"501 INVALID PARAMETER\r\n")
                    else:
                        if self.ignored_switches:
                            self.ignored_switches -= 1
                        elif now - self._last_switch_at >= self.minimum_switch_interval:
                            if self.transitional_reads:
                                self._pending_switch = (index, target, self.transitional_reads)
                            else:
                                self.states[index] = target
                        self._last_switch_at = now
                        if self.drop_switch_response:
                            self.drop_switch_response = False
                            break
                        writer.write(b"250 OK\r\n")
                    await writer.drain()
                    continue

                if line == "alias":
                    if self.reject_metadata_code is not None:
                        writer.write(f"{self.reject_metadata_code} ERR\r\n".encode())
                    elif self.alias is not None:
                        writer.write(f'250 "{self.alias}"\r\n'.encode("utf-8"))
                    else:
                        writer.write(b"502 UNKNOWN COMMAND\r\n")
                    await writer.drain()
                    continue

                if line == "version":
                    if self.reject_metadata_code is not None:
                        writer.write(f"{self.reject_metadata_code} ERR\r\n".encode())
                    elif self.version is not None:
                        writer.write(f"250 {self.version}\r\n".encode("utf-8"))
                    else:
                        writer.write(b"502 UNKNOWN COMMAND\r\n")
                    await writer.drain()
                    continue

                if line.startswith("port setup "):
                    if self.reject_metadata_code is not None:
                        writer.write(f"{self.reject_metadata_code} ERR\r\n".encode())
                    else:
                        outlet = int(line.split()[2])
                        name = self.outlet_names.get(outlet, "")
                        writer.write(
                            f'250 "{name}" manual 5 1\r\n'.encode("utf-8")
                        )
                    await writer.drain()
                    continue

                writer.write(b"502 UNKNOWN COMMAND\r\n")
                await writer.drain()
        finally:
            self.active_connections -= 1
            if writer in self._active_writers:
                self._active_writers.remove(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class TestNetioKshellClient(unittest.IsolatedAsyncioTestCase):
    """Test cases for NetioKshellClient against MockKshellServer."""

    async def test_device_info_with_clogin_and_iac_stripping(self) -> None:
        server = MockKshellServer(send_telnet_iac=True, password="my-secret-password")
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient(
            "127.0.0.1",
            server.port,
            "admin",
            "my-secret-password",
            encrypted_login=True,
            idle_timeout=0.0,
        )
        self.addAsyncCleanup(client.async_close)
        info = await client.async_get_device_info()

        self.assertEqual(info.states, [True, False, True, False])
        self.assertEqual(info.alias, "NETIO-230B")
        self.assertEqual(info.version, "V2.35")
        self.assertEqual(info.outlet_names, {1: "Router", 2: "Switch", 3: "NAS"})
        self.assertEqual(server.quit_count, 1)
        # Verify clogin was used and plaintext password never crossed the wire.
        self.assertTrue(
            any(cmd.startswith("clogin admin ") for cmd in server.commands_received)
        )
        self.assertFalse(
            any("my-secret-password" in cmd for cmd in server.commands_received)
        )

    async def test_parse_port_list_transitional_states(self) -> None:
        # NETIO-230x returns '3' while an outlet is turning on (power-up delay)
        # and '2' during short-off / turning off transitions.
        self.assertEqual(kshell._outlet_states(kshell._parse_port_statuses("3111")), [True] * 4)
        self.assertEqual(kshell._parse_port_statuses("2 0 1 0"), "2010")
        self.assertEqual(kshell._outlet_states("0123"), [False, True, False, True])
        with self.assertRaises(kshell.NetioCommandError):
            kshell._parse_port_statuses("4000")

    async def test_plaintext_login_when_disabled(self) -> None:
        server = MockKshellServer(challenge_hash="00000000", support_clogin=False)
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient(
            "127.0.0.1",
            server.port,
            "admin",
            "secret",
            encrypted_login=False,
        )
        states = await client.async_get_states()
        self.assertEqual(states, [True, False, True, False])
        self.assertIn("login admin secret", server.commands_received)

    async def test_clogin_zero_hash_raises_not_supported_without_downgrade(self) -> None:
        server = MockKshellServer(challenge_hash="00000000")
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient(
            "127.0.0.1", server.port, "admin", "secret", encrypted_login=True
        )
        with self.assertRaises(kshell.NetioCloginNotSupportedError):
            await client.async_get_states()
        # Ensure no plaintext login command was attempted.
        self.assertFalse(
            any(cmd.startswith("login ") for cmd in server.commands_received)
        )

    async def test_clogin_rejected_502_raises_not_supported_without_downgrade(
        self,
    ) -> None:
        server = MockKshellServer(challenge_hash="EB5D61F6", support_clogin=False)
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient(
            "127.0.0.1", server.port, "admin", "secret", encrypted_login=True
        )
        with self.assertRaises(kshell.NetioCloginNotSupportedError):
            await client.async_get_states()
        self.assertFalse(
            any(cmd.startswith("login ") for cmd in server.commands_received)
        )

    async def test_get_and_set_outlets(self) -> None:
        server = MockKshellServer(initial_states=[False, False, False, False])
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        states = await client.async_set_outlet(2, True, outlet_count=4)
        self.assertEqual(states, [False, True, False, False])
        self.assertIn("port 2 1", server.commands_received)

        states = await client.async_set_outlet(2, False, outlet_count=4)
        self.assertEqual(states, [False, False, False, False])
        self.assertIn("port 2 0", server.commands_received)

    async def test_invalid_auth_raises_auth_error(self) -> None:
        server = MockKshellServer(username="admin", password="correct")
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "wrong")
        with self.assertRaises(kshell.NetioAuthError):
            await client.async_get_states()

    async def test_limited_user_metadata_fallback(self) -> None:
        server = MockKshellServer(reject_metadata_code=505)
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        info = await client.async_get_device_info()

        self.assertEqual(info.states, [True, False, True, False])
        self.assertIsNone(info.alias)
        self.assertIsNone(info.version)
        self.assertEqual(info.outlet_names, {})

    async def test_kshell_timeout_code_raises_connection_error(self) -> None:
        server = MockKshellServer(timeout_on_port_list=True)
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        with self.assertRaises(kshell.NetioConnectionError):
            await client.async_get_states()

    async def test_serialized_sessions(self) -> None:
        server = MockKshellServer()
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        results = await asyncio.gather(
            client.async_get_states(),
            client.async_set_outlet(4, True),
            client.async_get_states(),
        )
        self.assertEqual(server.max_concurrent_connections, 1)
        self.assertEqual(results[-1][3], True)

    async def test_invalid_outlet_index_raises_value_error(self) -> None:
        client = kshell.NetioKshellClient("127.0.0.1", 1234, "admin", "secret")
        with self.assertRaises(ValueError):
            await client.async_set_outlet(5, True, outlet_count=4)

    async def test_credentials_with_newline_rejected(self) -> None:
        client = kshell.NetioKshellClient("127.0.0.1", 1234, "admin\r\n", "secret")
        with self.assertRaises(kshell.NetioAuthError):
            await client.async_get_states()

    async def test_excessive_empty_lines_raise_command_error(self) -> None:
        async def _blank_flood(
            _reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                writer.write(b"\r\n" * 30)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(_blank_flood, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)

        client = kshell.NetioKshellClient("127.0.0.1", port, "admin", "secret", timeout=2.0)
        self.addAsyncCleanup(client.async_close)
        with self.assertRaises(kshell.NetioCommandError):
            await client.async_get_states()

    async def test_oversized_line_raises_connection_error(self) -> None:
        async def _huge_line(
            _reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                writer.write(b"A" * 70000)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(_huge_line, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)

        client = kshell.NetioKshellClient("127.0.0.1", port, "admin", "secret", timeout=2.0)
        self.addAsyncCleanup(client.async_close)
        with self.assertRaises(kshell.NetioConnectionError):
            await client.async_get_states()

    async def test_connection_refused_raises_connection_error(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]

        client = kshell.NetioKshellClient(
            "127.0.0.1", closed_port, "admin", "secret", timeout=2.0
        )
        with self.assertRaises(kshell.NetioConnectionError):
            await client.async_get_states()

    async def test_alias_ok_is_treated_as_none(self) -> None:
        server = MockKshellServer(alias="OK", version="V2.35")
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient(
            "127.0.0.1", server.port, "admin", "secret", idle_timeout=0.0
        )
        self.addAsyncCleanup(client.async_close)
        info = await client.async_get_device_info()
        self.assertIsNone(info.alias)
        self.assertEqual(info.version, "V2.35")

    async def test_rapid_switching_reuses_warm_session_and_closes_on_idle(self) -> None:
        server = MockKshellServer(
            initial_states=[False] * 4, minimum_switch_interval=0.25
        )
        await server.start()
        self.addAsyncCleanup(server.stop)

        client = kshell.NetioKshellClient(
            "127.0.0.1", server.port, "admin", "secret", idle_timeout=0.25
        )
        self.addAsyncCleanup(client.async_close)

        s1, s2, s3 = await asyncio.gather(
            client.async_set_outlet(1, True),
            client.async_set_outlet(2, True),
            client.async_set_outlet(1, False),
        )

        self.assertEqual(s1, [True, False, False, False])
        self.assertEqual(s2, [True, True, False, False])
        self.assertEqual(s3, [False, True, False, False])
        # All three rapid switches reused a single KSHELL session!
        self.assertEqual(server.total_connections, 1)

        # Wait past idle_timeout and confirm clean 'quit' freed the slot.
        await asyncio.sleep(0.45)
        self.assertEqual(server.quit_count, 1)
        self.assertEqual(server.active_connections, 0)

    async def test_poll_observes_external_changes_and_releases_session(self) -> None:
        server = MockKshellServer(
            initial_states=[True, False, False, False],
            spaced_statuses=True,
            snapshot_until_reconnect=True,
        )
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)

        info = await client.async_get_device_info()
        self.assertEqual(info.states, [True, False, False, False])
        server.states[:] = [False, True, False, False]
        self.assertEqual(await client.async_get_states(4), server.states)
        server.states[2] = True
        self.assertEqual(await client.async_get_states(4), server.states)
        self.assertEqual(server.quit_count, 3)
        self.assertEqual(server.active_connections, 0)
        self.assertEqual(server.max_concurrent_connections, 1)

    async def test_ignored_command_is_retried_and_persistent_mismatch_fails(self) -> None:
        server = MockKshellServer(initial_states=[False] * 4, ignored_switches=1)
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)

        states = await client.async_set_outlet(2, True)
        self.assertEqual(states, [False, True, False, False])
        self.assertEqual(server.commands_received.count("port 2 1"), 2)
        server.ignored_switches = 2
        with self.assertRaises(kshell.NetioStateConfirmationError) as err:
            await client.async_set_outlet(2, False)
        self.assertEqual(err.exception.states, [False, True, False, False])
        self.assertEqual(server.commands_received.count("port 2 0"), 2)

    async def test_switch_waits_for_a_steady_state_without_resending(self) -> None:
        server = MockKshellServer(initial_states=[False] * 4, transitional_reads=5)
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)

        self.assertTrue((await client.async_set_outlet(2, True))[1])
        self.assertTrue(server.states[1])
        self.assertEqual(server.commands_received.count("port 2 1"), 1)

    async def test_queued_toggles_read_the_device_and_invert_each_change(self) -> None:
        server = MockKshellServer(initial_states=[False] * 4)
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)

        await client.async_get_states(4)
        server.states[0] = True
        first, second = await asyncio.gather(
            client.async_set_outlet(1, None),
            client.async_set_outlet(1, None),
        )
        self.assertFalse(first[0])
        self.assertTrue(second[0])
        self.assertTrue(server.states[0])

    async def test_reconnect_does_not_invert_toggle_after_lost_response(self) -> None:
        server = MockKshellServer(
            initial_states=[False] * 4, drop_switch_response=True
        )
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)

        self.assertTrue((await client.async_set_outlet(1, None))[0])
        self.assertTrue(server.states[0])
        self.assertEqual(server.total_connections, 2)
        self.assertEqual(server.commands_received.count("port 1 1"), 1)
        self.assertNotIn("port 1 0", server.commands_received)

    async def test_superseded_switch_does_not_send_or_retry_old_commands(self) -> None:
        server = MockKshellServer(initial_states=[False] * 4, ignored_switches=1)
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)
        newer_request = asyncio.Event()

        async with asyncio.TaskGroup() as tasks:
            first = tasks.create_task(
                client.async_set_outlet(2, True, superseded=newer_request.is_set)
            )
            await asyncio.wait_for(server.switch_received.wait(), timeout=2)
            queued = tasks.create_task(
                client.async_set_outlet(2, True, superseded=newer_request.is_set)
            )
            newer_request.set()
            latest = await client.async_set_outlet(2, False)

        self.assertIsNone(first.result())
        self.assertIsNone(queued.result())
        self.assertEqual(latest, [False] * 4)
        switch_commands = [
            command for command in server.commands_received if command.startswith("port 2 ")
        ]
        self.assertEqual(switch_commands, ["port 2 1", "port 2 0"])

    async def test_latest_state_waits_for_an_in_flight_transition(self) -> None:
        server = MockKshellServer(initial_states=[False] * 4, transitional_reads=2)
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)
        newer_request = asyncio.Event()

        async with asyncio.TaskGroup() as tasks:
            first = tasks.create_task(
                client.async_set_outlet(2, True, superseded=newer_request.is_set)
            )
            await asyncio.wait_for(server.switch_received.wait(), timeout=2)
            newer_request.set()
            latest = await client.async_set_outlet(2, False)

        self.assertIsNone(first.result())
        self.assertEqual(latest, [False] * 4)
        writes_and_reads = [
            command for command in server.commands_received if command.startswith("port ")
        ]
        self.assertEqual(writes_and_reads[:5], [
            "port 2 1", "port list", "port list", "port list", "port 2 0",
        ])
        self.assertFalse(server.states[1])

    async def test_stale_readback_is_refreshed_before_sending_again(self) -> None:
        server = MockKshellServer(
            initial_states=[False] * 4, snapshot_until_reconnect=True
        )
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)

        self.assertTrue((await client.async_set_outlet(2, True))[1])
        self.assertEqual(server.commands_received.count("port 2 1"), 1)
        self.assertEqual(server.total_connections, 2)

    async def test_stale_second_readback_is_refreshed_without_a_third_write(self) -> None:
        server = MockKshellServer(
            initial_states=[False] * 4,
            snapshot_until_reconnect=True,
            ignored_switches=1,
        )
        await server.start()
        self.addAsyncCleanup(server.stop)
        client = kshell.NetioKshellClient("127.0.0.1", server.port, "admin", "secret")
        self.addAsyncCleanup(client.async_close)

        self.assertTrue((await client.async_set_outlet(2, True))[1])
        self.assertEqual(server.commands_received.count("port 2 1"), 2)
        self.assertEqual(server.total_connections, 3)


class TestIntegrationMetadata(unittest.TestCase):
    """Validate manifest, HACS config, syntax, and translation key parity."""

    def test_python_syntax_all_component_files(self) -> None:
        py_files = sorted(COMPONENT_DIR.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 6)
        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            ast.parse(source, filename=str(py_file))

    def test_manifest_hassfest_compliance(self) -> None:
        manifest = json.loads((COMPONENT_DIR / "manifest.json").read_text("utf-8"))
        keys = list(manifest.keys())
        self.assertEqual(keys[:2], ["domain", "name"])
        self.assertEqual(keys[2:], sorted(keys[2:]))
        self.assertEqual(manifest["domain"], "netio_legacy")
        self.assertEqual(manifest["categories"], ["plugs_switches"])
        self.assertEqual(manifest["codeowners"], ["@redkanoon"])
        self.assertEqual(manifest["connectivity"], ["network"])
        self.assertEqual(manifest["documentation"], "https://github.com/redkanoon/netio-legacy")
        self.assertTrue(manifest["config_flow"])
        self.assertEqual(manifest["requirements"], [])

    def test_hacs_json(self) -> None:
        hacs = json.loads((REPO_ROOT / "hacs.json").read_text("utf-8"))
        self.assertIn("name", hacs)
        self.assertNotIn("render_readme", hacs)

    def test_brand_icons_present(self) -> None:
        brand_dir = COMPONENT_DIR / "brand"
        for filename in ("icon.png", "icon@2x.png", "logo.png", "logo@2x.png"):
            path = brand_dir / filename
            self.assertTrue(path.is_file(), f"Missing brand asset: {filename}")
            # Verify PNG signature
            self.assertTrue(path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

    def test_translations_match_strings(self) -> None:
        strings = json.loads((COMPONENT_DIR / "strings.json").read_text("utf-8"))
        en = json.loads(
            (COMPONENT_DIR / "translations" / "en.json").read_text("utf-8")
        )
        de = json.loads(
            (COMPONENT_DIR / "translations" / "de.json").read_text("utf-8")
        )

        def collect_keys(obj: dict, prefix: str = "") -> set[str]:
            found: set[str] = set()
            for key, value in obj.items():
                path = f"{prefix}.{key}" if prefix else key
                if isinstance(value, dict):
                    found |= collect_keys(value, path)
                else:
                    found.add(path)
            return found

        self.assertEqual(collect_keys(strings), collect_keys(en))
        self.assertEqual(collect_keys(strings), collect_keys(de))


if __name__ == "__main__":
    unittest.main()
