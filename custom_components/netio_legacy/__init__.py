"""The NETIO Legacy (KSHELL) integration."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    CONF_HOST,
    CONF_PASSWORD,
    CONF_PORT,
    CONF_SCAN_INTERVAL,
    CONF_USERNAME,
    Platform,
)
from homeassistant.core import HomeAssistant

from .const import (
    CONF_ENCRYPTED_LOGIN,
    CONF_TIMEOUT,
    DEFAULT_ENCRYPTED_LOGIN,
    DEFAULT_PORT,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_TIMEOUT,
    DEFAULT_USERNAME,
)
from .coordinator import NetioLegacyCoordinator
from .kshell import NetioKshellClient

PLATFORMS: list[Platform] = [Platform.SWITCH]

type NetioLegacyConfigEntry = ConfigEntry[NetioLegacyCoordinator]


async def async_setup_entry(
    hass: HomeAssistant, entry: NetioLegacyConfigEntry
) -> bool:
    """Set up NETIO Legacy (KSHELL) from a config entry."""
    host: str = entry.data[CONF_HOST]
    port: int = entry.data.get(CONF_PORT, DEFAULT_PORT)
    username: str = entry.data.get(CONF_USERNAME, DEFAULT_USERNAME)
    password: str = entry.data[CONF_PASSWORD]
    encrypted_login: bool = entry.data.get(
        CONF_ENCRYPTED_LOGIN, DEFAULT_ENCRYPTED_LOGIN
    )

    scan_interval: int = entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
    timeout: float = float(entry.options.get(CONF_TIMEOUT, DEFAULT_TIMEOUT))

    client = NetioKshellClient(
        host=host,
        port=port,
        username=username,
        password=password,
        timeout=timeout,
        encrypted_login=encrypted_login,
    )
    coordinator = NetioLegacyCoordinator(
        hass=hass,
        config_entry=entry,
        client=client,
        scan_interval=scan_interval,
    )

    await coordinator.async_config_entry_first_refresh()

    entry.runtime_data = coordinator
    entry.async_on_unload(entry.add_update_listener(async_reload_entry))

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(
    hass: HomeAssistant, entry: NetioLegacyConfigEntry
) -> bool:
    """Unload a NETIO Legacy config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        await entry.runtime_data.client.async_close()
    return unload_ok


async def async_reload_entry(
    hass: HomeAssistant, entry: NetioLegacyConfigEntry
) -> None:
    """Reload config entry when options are updated."""
    await hass.config_entries.async_reload(entry.entry_id)
