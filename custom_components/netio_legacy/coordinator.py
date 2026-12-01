"""DataUpdateCoordinator for the NETIO Legacy (KSHELL) integration."""

from __future__ import annotations

import asyncio
from datetime import timedelta
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import DOMAIN
from .kshell import (
    NetioAuthError,
    NetioDeviceInfo,
    NetioError,
    NetioKshellClient,
    NetioStateConfirmationError,
)

_LOGGER = logging.getLogger(__name__)


class NetioLegacyCoordinator(DataUpdateCoordinator[list[bool]]):
    """Coordinator polling a legacy NETIO device over KSHELL."""

    config_entry: ConfigEntry

    def __init__(
        self,
        hass: HomeAssistant,
        config_entry: ConfigEntry,
        client: NetioKshellClient,
        scan_interval: int,
    ) -> None:
        """Initialize the NETIO Legacy coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            config_entry=config_entry,
            name=f"{DOMAIN}_{client.host}_{client.port}",
            update_interval=timedelta(seconds=scan_interval),
        )
        self.client = client
        self.device_info_data: NetioDeviceInfo | None = None
        self._outlet_lock = asyncio.Lock()
        self._outlet_revisions: dict[int, int] = {}

    async def async_set_outlet(self, outlet: int, state: bool | None) -> None:
        """Apply the latest explicit state ahead of obsolete work for that outlet."""
        revision = self._outlet_revisions.get(outlet, 0)
        if state is not None:
            revision += 1
            self._outlet_revisions[outlet] = revision

        def superseded() -> bool:
            return self._outlet_revisions.get(outlet, 0) != revision

        async with self._outlet_lock:
            if superseded():
                return
            outlet_count = (
                len(self.data)
                if self.data
                else (len(self.device_info_data.states) if self.device_info_data else 4)
            )
            try:
                states = await self.client.async_set_outlet(
                    outlet, state, outlet_count, superseded=superseded
                )
            except NetioError as err:
                if superseded():
                    return
                if isinstance(err, NetioStateConfirmationError) and err.states is not None:
                    self.async_set_updated_data(err.states)
                raise
            if states is not None and not superseded():
                self.async_set_updated_data(states)

    async def _async_update_data(self) -> list[bool]:
        """Fetch the latest outlet states from the NETIO device."""
        try:
            async with self._outlet_lock:
                if self.device_info_data is None:
                    info = await self.client.async_get_device_info()
                    self.device_info_data = info
                    return info.states
                return await self.client.async_get_states(len(self.device_info_data.states))
        except NetioAuthError as err:
            raise ConfigEntryAuthFailed(
                f"Authentication failed for {self.client.host}:{self.client.port}: {err}"
            ) from err
        except NetioError as err:
            raise UpdateFailed(
                f"Error communicating with NETIO device "
                f"{self.client.host}:{self.client.port}: {err}"
            ) from err
