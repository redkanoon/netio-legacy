"""Async KSHELL (Telnet/TCP) client for legacy Koukaam NETIO-230x devices."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import hashlib
import logging
import shlex
from typing import TypeVar

_LOGGER = logging.getLogger(__name__)

# Telnet protocol control bytes (RFC 854)
_TELNET_IAC = 255
_TELNET_DONT = 254
_TELNET_DO = 253
_TELNET_WONT = 252
_TELNET_WILL = 251
_TELNET_SB = 250
_TELNET_SE = 240

# KSHELL response status codes
_CODE_HELLO = 100
_CODE_BYE = 110
_CODE_TIMEOUT = 130
_CODE_TOO_MANY_CONNECTIONS = 507
_CODE_OK = 250
_CODE_UNKNOWN_COMMAND = 502
_AUTH_ERROR_CODES = frozenset({503, 505})

_DEFAULT_IDLE_TIMEOUT = 0.75
_RETRY_BACKOFF_SECONDS = 0.25
_MIN_SWITCH_INTERVAL = 0.30
_SWITCH_READBACK_DELAYS = (0.12, 0.20, 0.35, 0.50, 0.70, 0.95)
_QUIT_READ_TIMEOUT = 0.5
_MAX_EMPTY_LINES = 16

_T = TypeVar("_T")


class NetioError(Exception):
    """Base exception for NETIO KSHELL errors."""


class NetioConnectionError(NetioError):
    """Raised when the NETIO device cannot be reached or drops the connection."""


class NetioAuthError(NetioError):
    """Raised when KSHELL authentication fails."""


class NetioCloginNotSupportedError(NetioError):
    """Raised when encrypted clogin is requested but unsupported by the device."""


class NetioCommandError(NetioError):
    """Raised when the NETIO device returns an error or unexpected response."""


class NetioStateConfirmationError(NetioCommandError):
    """Raised when the device did not confirm an outlet change."""

    def __init__(self, outlet: int, target: str, statuses: str) -> None:
        super().__init__(
            f"Outlet {outlet} did not confirm {'on' if target == '1' else 'off'} "
            f"(device reported {statuses[outlet - 1]!r})"
        )
        self.states = (
            _outlet_states(statuses) if statuses[outlet - 1] in "01" else None
        )


@dataclass(slots=True)
class NetioDeviceInfo:
    """Initial information and outlet states read from a NETIO device."""

    states: list[bool]
    alias: str | None = None
    version: str | None = None
    outlet_names: dict[int, str] = field(default_factory=dict)


def _strip_telnet_iac(data: bytes) -> bytes:
    """Strip Telnet IAC command sequences from a raw byte stream."""
    if _TELNET_IAC not in data:
        return data

    out = bytearray()
    i = 0
    length = len(data)
    while i < length:
        byte = data[i]
        if byte != _TELNET_IAC:
            out.append(byte)
            i += 1
            continue

        if i + 1 >= length:
            break

        cmd = data[i + 1]
        if cmd == _TELNET_IAC:
            out.append(_TELNET_IAC)
            i += 2
        elif cmd in (_TELNET_DO, _TELNET_DONT, _TELNET_WILL, _TELNET_WONT):
            i += 3
        elif cmd == _TELNET_SB:
            i += 2
            while i < length:
                if (
                    data[i] == _TELNET_IAC
                    and i + 1 < length
                    and data[i + 1] == _TELNET_SE
                ):
                    i += 2
                    break
                i += 1
        else:
            i += 2

    return bytes(out)


def _parse_response(line: str) -> tuple[int, str]:
    """Parse a KSHELL response line formatted as '<3-digit-code> [payload]'."""
    stripped = line.strip()
    parts = stripped.split(maxsplit=1)
    if not parts or len(parts[0]) != 3 or not parts[0].isdigit():
        raise NetioCommandError(f"Malformed KSHELL response: {stripped!r}")
    code = int(parts[0])
    payload = parts[1].strip() if len(parts) > 1 else ""
    return code, payload


def _parse_port_statuses(payload: str) -> str:
    """Parse compact or whitespace-separated KSHELL outlet statuses."""
    statuses = "".join(payload.strip().strip('"').split())
    if not statuses or any(status not in "0123" for status in statuses):
        raise NetioCommandError(f"Unexpected port list payload: {payload!r}")
    return statuses


def _outlet_states(statuses: str) -> list[bool]:
    """Convert KSHELL statuses to the binary states exposed by the integration."""
    return [status in "13" for status in statuses]


def _parse_quoted_first_token(payload: str) -> str | None:
    """Extract the first (possibly quoted) token from a KSHELL response payload."""
    if not payload:
        return None
    try:
        tokens = shlex.split(payload)
    except ValueError:
        tokens = payload.split(maxsplit=1)
    if not tokens:
        return None
    name = tokens[0].strip()
    return name or None


def _extract_hello_hash(greeting_payload: str) -> str | None:
    """Extract the session challenge hash from 'HELLO <hash> ...'."""
    parts = greeting_payload.split()
    if len(parts) < 2 or parts[0].upper() != "HELLO":
        return None
    challenge = parts[1].strip()
    if not challenge or all(ch == "0" for ch in challenge):
        return None
    if len(challenge) < 4 or not challenge.isalnum():
        return None
    return challenge


def _compute_clogin_digest(username: str, password: str, challenge_hash: str) -> str:
    """Compute the KSHELL clogin MD5 digest: MD5(username + password + hash)."""
    raw = f"{username}{password}{challenge_hash}".encode("utf-8")
    return hashlib.md5(raw).hexdigest()  # noqa: S324 - required by NETIO KSHELL protocol


class _KshellSession:
    """Authenticated KSHELL TCP session."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        timeout: float,
        host: str,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._timeout = timeout
        self._host = host

    @property
    def is_closing(self) -> bool:
        """Return True if the underlying transport is closed or at EOF."""
        return self._writer.is_closing() or self._reader.at_eof()

    async def read_response(self, *, timeout: float | None = None) -> tuple[int, str]:
        """Read the next non-empty KSHELL response line."""
        effective_timeout = self._timeout if timeout is None else timeout
        empty_lines = 0
        while True:
            try:
                raw = await asyncio.wait_for(
                    self._reader.readline(), timeout=effective_timeout
                )
            except TimeoutError as err:
                raise NetioConnectionError(
                    f"Timed out waiting for response from {self._host}"
                ) from err
            except (OSError, ValueError) as err:
                raise NetioConnectionError(
                    f"Connection error reading from {self._host}: {err}"
                ) from err

            if not raw:
                raise NetioConnectionError(
                    f"Connection closed unexpectedly by {self._host}"
                )

            cleaned = _strip_telnet_iac(raw).decode("utf-8", errors="replace").strip()
            if not cleaned:
                empty_lines += 1
                if empty_lines > _MAX_EMPTY_LINES:
                    raise NetioCommandError(
                        f"Too many empty lines received from {self._host}"
                    )
                continue

            _LOGGER.debug("%s <- %s", self._host, cleaned)
            code, payload = _parse_response(cleaned)
            if code == _CODE_TIMEOUT:
                raise NetioConnectionError(
                    f"KSHELL session timed out on {self._host}: {payload}"
                )
            if code == _CODE_TOO_MANY_CONNECTIONS:
                raise NetioConnectionError(
                    f"All KSHELL connection slots on {self._host} are in use"
                )
            return code, payload

    async def send_command(
        self, command: str, *, redact_log: bool = False
    ) -> tuple[int, str]:
        """Send a single KSHELL command and return its parsed response."""
        if "\r" in command or "\n" in command:
            raise NetioCommandError("KSHELL command must not contain line breaks")

        _LOGGER.debug("%s -> %s", self._host, "<redacted>" if redact_log else command)
        try:
            self._writer.write(f"{command}\r\n".encode("utf-8"))
            await asyncio.wait_for(self._writer.drain(), timeout=self._timeout)
        except TimeoutError as err:
            raise NetioConnectionError(
                f"Timed out sending command to {self._host}"
            ) from err
        except OSError as err:
            raise NetioConnectionError(
                f"Connection error writing to {self._host}: {err}"
            ) from err

        return await self.read_response()

    async def async_close(self) -> None:
        """Send 'quit', wait briefly for '110 BYE', and close the TCP socket."""
        try:
            if not self._writer.is_closing():
                self._writer.write(b"quit\r\n")
                await asyncio.wait_for(self._writer.drain(), timeout=_QUIT_READ_TIMEOUT)
                # Wait briefly for '110 BYE' so the embedded TCP stack closes cleanly
                # instead of receiving an immediate TCP RST.
                try:
                    code, _ = await self.read_response(timeout=_QUIT_READ_TIMEOUT)
                    if code != _CODE_BYE:
                        _LOGGER.debug("%s unexpected quit response: %s", self._host, code)
                except NetioError:
                    pass
        except (OSError, TimeoutError):
            pass
        finally:
            self._writer.close()
            try:
                await asyncio.wait_for(self._writer.wait_closed(), timeout=1.0)
            except (OSError, TimeoutError):
                pass


class NetioKshellClient:
    """Async KSHELL client with brief session reuse, clean quit, and retry.

    Legacy Koukaam NETIO-230A/B/C units have strict single-session TCP stacks
    and a 60-second idle timeout. Reusing a warm session briefly during rapid
    back-to-back commands avoids socket-teardown collisions, while closing the
    session cleanly with 'quit' + '110 BYE' after a short idle period keeps the
    KSHELL slot free for other clients and avoids 60-second idle timeouts.
    """

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = 10.0,
        encrypted_login: bool = False,
        idle_timeout: float = _DEFAULT_IDLE_TIMEOUT,
    ) -> None:
        """Initialize the KSHELL client."""
        self.host = host
        self.port = port
        self._username = username
        self._password = password
        self._timeout = timeout
        self._encrypted_login = encrypted_login
        self._idle_timeout = idle_timeout
        self._lock = asyncio.Lock()
        self._session_obj: _KshellSession | None = None
        self._last_activity: float = 0.0
        self._idle_timer: asyncio.TimerHandle | None = None
        self._idle_close_task: asyncio.Task[None] | None = None
        self._next_switch_at = 0.0

    def _cancel_idle_timer(self) -> None:
        """Cancel any scheduled idle close timer."""
        if self._idle_timer is not None:
            self._idle_timer.cancel()
            self._idle_timer = None

    def _schedule_idle_timer(self) -> None:
        """Schedule closing the warm session after idle_timeout seconds."""
        self._cancel_idle_timer()
        if self._session_obj is None or self._idle_timeout <= 0:
            return
        loop = asyncio.get_running_loop()
        self._last_activity = loop.time()
        self._idle_timer = loop.call_later(
            self._idle_timeout, self._trigger_idle_close
        )

    def _trigger_idle_close(self) -> None:
        """Start an async task to close the session if still idle."""
        self._idle_timer = None
        if self._idle_close_task is not None and not self._idle_close_task.done():
            return
        self._idle_close_task = asyncio.create_task(self._async_idle_close())

    async def _async_idle_close(self) -> None:
        """Close the warm session if no newer activity occurred."""
        async with self._lock:
            if self._session_obj is None:
                return
            loop = asyncio.get_running_loop()
            if loop.time() - self._last_activity < self._idle_timeout - 0.05:
                return
            await self._close_session_locked()

    async def _close_session_locked(self) -> None:
        """Close and clear the cached session (caller must hold self._lock)."""
        self._cancel_idle_timer()
        session = self._session_obj
        self._session_obj = None
        if session is not None:
            await session.async_close()

    async def async_close(self) -> None:
        """Cleanly close any open KSHELL session and cancel pending timers."""
        self._cancel_idle_timer()
        if self._idle_close_task is not None and not self._idle_close_task.done():
            self._idle_close_task.cancel()
            try:
                await self._idle_close_task
            except asyncio.CancelledError:
                pass
            self._idle_close_task = None
        async with self._lock:
            await self._close_session_locked()

    async def _open_session_locked(self) -> _KshellSession:
        """Open and authenticate a new KSHELL session (caller must hold self._lock)."""
        if any(ch in self._username for ch in ("\r", "\n")) or any(
            ch in self._password for ch in ("\r", "\n")
        ):
            raise NetioAuthError("Credentials must not contain line breaks")

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self._timeout,
            )
        except TimeoutError as err:
            raise NetioConnectionError(
                f"Timed out connecting to {self.host}:{self.port}"
            ) from err
        except OSError as err:
            raise NetioConnectionError(
                f"Cannot connect to {self.host}:{self.port}: {err}"
            ) from err

        session = _KshellSession(reader, writer, self._timeout, self.host)
        try:
            greeting_code, greeting_payload = await session.read_response()
            if greeting_code != _CODE_HELLO:
                raise NetioCommandError(
                    f"Unexpected greeting from {self.host}: "
                    f"{greeting_code} {greeting_payload}"
                )

            if self._encrypted_login:
                challenge = _extract_hello_hash(greeting_payload)
                if not challenge:
                    raise NetioCloginNotSupportedError(
                        "Device did not provide a valid KSHELL challenge hash for clogin"
                    )
                digest = _compute_clogin_digest(
                    self._username, self._password, challenge
                )
                login_code, login_payload = await session.send_command(
                    f"clogin {self._username} {digest}",
                    redact_log=True,
                )
                if login_code == _CODE_UNKNOWN_COMMAND:
                    raise NetioCloginNotSupportedError(
                        f"Device rejected clogin command: {login_code} {login_payload}"
                    )
            else:
                login_code, login_payload = await session.send_command(
                    f"login {self._username} {self._password}",
                    redact_log=True,
                )

            if login_code in _AUTH_ERROR_CODES:
                raise NetioAuthError(
                    f"Authentication failed: {login_code} {login_payload}"
                )
            if login_code != _CODE_OK:
                raise NetioCommandError(
                    f"Unexpected login response: {login_code} {login_payload}"
                )
        except (Exception, asyncio.CancelledError):
            await session.async_close()
            raise

        self._session_obj = session
        return session

    async def _run_with_retry(
        self,
        operation: Callable[[_KshellSession], Awaitable[_T]],
        *,
        keep_session: bool = False,
        retry_command_errors: bool = False,
    ) -> _T:
        """Serialize operations and retry once on a fresh connection."""
        async with self._lock:
            self._cancel_idle_timer()
            if not keep_session:
                await self._close_session_locked()
            for attempt in range(2):
                reused = False
                try:
                    if (
                        self._session_obj is not None
                        and not self._session_obj.is_closing
                    ):
                        session = self._session_obj
                        reused = True
                    else:
                        await self._close_session_locked()
                        session = await self._open_session_locked()

                    result = await operation(session)
                except (NetioConnectionError, NetioCommandError) as err:
                    await self._close_session_locked()
                    if attempt or (
                        isinstance(err, NetioCommandError) and not retry_command_errors
                    ):
                        raise
                    _LOGGER.debug("%s retrying KSHELL operation: %s", self.host, err)
                    if isinstance(err, NetioConnectionError) and not reused:
                        await asyncio.sleep(_RETRY_BACKOFF_SECONDS)
                    continue
                except (Exception, asyncio.CancelledError):
                    await self._close_session_locked()
                    raise

                if keep_session and self._idle_timeout > 0:
                    self._schedule_idle_timer()
                else:
                    await self._close_session_locked()
                return result

            raise AssertionError("KSHELL operation did not return or raise")

    @staticmethod
    async def _read_port_statuses(
        session: _KshellSession, outlet_count: int | None = None
    ) -> str:
        """Read and validate the device's current outlet statuses."""
        code, payload = await session.send_command("port list")
        if code != _CODE_OK:
            raise NetioCommandError(f"Failed to read port list: {code} {payload}")
        statuses = _parse_port_statuses(payload)
        if outlet_count is not None and len(statuses) != outlet_count:
            raise NetioCommandError(
                f"Expected {outlet_count} outlet statuses, got {len(statuses)}"
            )
        return statuses

    async def async_get_states(self, outlet_count: int | None = None) -> list[bool]:
        """Poll using a fresh session and release the device immediately."""

        async def _op(session: _KshellSession) -> list[bool]:
            return _outlet_states(await self._read_port_statuses(session, outlet_count))

        return await self._run_with_retry(_op)

    async def async_set_outlet(
        self,
        outlet: int,
        state: bool | None,
        outlet_count: int = 4,
        *,
        superseded: Callable[[], bool] | None = None,
    ) -> list[bool] | None:
        """Set or toggle an outlet and return readback unless the request is obsolete."""
        if outlet < 1 or outlet > outlet_count:
            raise ValueError(
                f"Outlet index {outlet} is out of range (1..{outlet_count})"
            )

        target = None if state is None else str(int(state))
        sent = False

        async def _op(session: _KshellSession) -> list[bool] | None:
            nonlocal target, sent
            if superseded is not None and superseded():
                return None
            if target is None:
                statuses = await self._read_port_statuses(session, outlet_count)
                target = "0" if statuses[outlet - 1] in "13" else "1"

            if sent:
                # A fresh session can confirm a switch whose first response was
                # lost or whose status was stale. Reuse the original toggle target.
                try:
                    statuses = await self._read_port_statuses(session, outlet_count)
                except NetioCommandError as err:
                    _LOGGER.debug("%s could not read before retry: %s", self.host, err)
                else:
                    if statuses[outlet - 1] == target:
                        return _outlet_states(statuses)

            resend = sent
            loop = asyncio.get_running_loop()
            delay = self._next_switch_at - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            if superseded is not None and superseded():
                return None
            sent = True
            try:
                try:
                    code, payload = await session.send_command(f"port {outlet} {target}")
                finally:
                    self._next_switch_at = loop.time() + _MIN_SWITCH_INTERVAL
                if code != _CODE_OK:
                    _LOGGER.debug(
                        "%s unexpected response switching outlet %d: %s %s",
                        self.host,
                        outlet,
                        code,
                        payload,
                    )

                # Allow a command already sent to settle before the next write.
                # A newer request suppresses retries, not this device readback.
                for delay in _SWITCH_READBACK_DELAYS:
                    await asyncio.sleep(delay)
                    statuses = await self._read_port_statuses(session, outlet_count)
                    if statuses[outlet - 1] == target:
                        if superseded is not None and superseded():
                            return None
                        return _outlet_states(statuses)
            except (NetioCommandError, NetioConnectionError):
                if not resend:
                    raise

            if superseded is not None and superseded():
                return None
            if resend:
                # The last write may have succeeded even if its session
                # stopped reporting current states. Verify without a third write.
                await self._close_session_locked()
                await asyncio.sleep(_SWITCH_READBACK_DELAYS[0])
                fresh_session = await self._open_session_locked()
                statuses = await self._read_port_statuses(fresh_session, outlet_count)
                if statuses[outlet - 1] == target:
                    return _outlet_states(statuses)

            raise NetioStateConfirmationError(outlet, target, statuses)

        return await self._run_with_retry(
            _op, keep_session=True, retry_command_errors=True
        )

    async def async_get_device_info(self) -> NetioDeviceInfo:
        """Fetch outlet states and optional device metadata in a single session."""

        async def _op(session: _KshellSession) -> NetioDeviceInfo:
            states = _outlet_states(await self._read_port_statuses(session))

            alias = await self._try_query_text(session, "alias")
            version = await self._try_query_text(session, "version")

            outlet_names: dict[int, str] = {}
            for index in range(1, len(states) + 1):
                name = await self._try_query_outlet_name(session, index)
                if name:
                    outlet_names[index] = name

            return NetioDeviceInfo(
                states=states,
                alias=alias,
                version=version,
                outlet_names=outlet_names,
            )

        return await self._run_with_retry(_op)

    @staticmethod
    async def _try_query_text(session: _KshellSession, command: str) -> str | None:
        """Run an optional metadata command without failing on unsupported firmware."""
        try:
            code, payload = await session.send_command(command)
        except NetioCommandError:
            return None
        if code != _CODE_OK or not payload:
            return None
        cleaned = payload.strip().strip('"').strip()
        if not cleaned or cleaned.upper() == "OK":
            return None
        return cleaned

    @staticmethod
    async def _try_query_outlet_name(
        session: _KshellSession, outlet: int
    ) -> str | None:
        """Query the configured label of an outlet via 'port setup <n>'."""
        try:
            code, payload = await session.send_command(f"port setup {outlet}")
        except NetioCommandError:
            return None
        if code != _CODE_OK or not payload:
            return None
        return _parse_quoted_first_token(payload)
