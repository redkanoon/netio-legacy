"""Switch platform for the NETIO Legacy (KSHELL) integration."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchDeviceClass, SwitchEntity
from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import NetioLegacyConfigEntry
from .const import DOMAIN
from .coordinator import NetioLegacyCoordinator
from .kshell import NetioAuthError, NetioError, NetioStateConfirmationError


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NetioLegacyConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up NETIO Legacy switch entities from a config entry."""
    coordinator = entry.runtime_data
    outlet_count = len(coordinator.data) if coordinator.data else 4
    outlet_names = (
        coordinator.device_info_data.outlet_names
        if coordinator.device_info_data
        else {}
    )

    entities = [
        NetioLegacySwitch(
            coordinator=coordinator,
            entry=entry,
            outlet_number=outlet_number,
            outlet_name=outlet_names.get(outlet_number),
        )
        for outlet_number in range(1, outlet_count + 1)
    ]
    async_add_entities(entities)


class NetioLegacySwitch(CoordinatorEntity[NetioLegacyCoordinator], SwitchEntity):
    """Representation of a single legacy NETIO power outlet."""

    _attr_has_entity_name = True
    _attr_device_class = SwitchDeviceClass.OUTLET

    def __init__(
        self,
        coordinator: NetioLegacyCoordinator,
        entry: NetioLegacyConfigEntry,
        outlet_number: int,
        outlet_name: str | None = None,
    ) -> None:
        """Initialize a NETIO Legacy outlet switch."""
        super().__init__(coordinator)
        self._entry = entry
        self._outlet_number = outlet_number
        self._outlet_index = outlet_number - 1
        self._attr_unique_id = f"{entry.entry_id}_outlet_{outlet_number}"

        if outlet_name:
            self._attr_name = outlet_name
        else:
            self._attr_translation_key = "outlet"
            self._attr_translation_placeholders = {"outlet": str(outlet_number)}

        sw_version = (
            coordinator.device_info_data.version
            if coordinator.device_info_data
            else None
        )
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=entry.title,
            manufacturer="Koukaam / NETIO",
            model="NETIO Legacy (KSHELL)",
            sw_version=sw_version,
            configuration_url=f"http://{entry.data[CONF_HOST]}",
        )

    @property
    def is_on(self) -> bool | None:
        """Return True if the outlet is currently turned on."""
        data = self.coordinator.data
        if data is None or self._outlet_index >= len(data):
            return None
        return data[self._outlet_index]

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Turn the outlet on."""
        await self._async_set_state(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Turn the outlet off."""
        await self._async_set_state(False)

    async def async_toggle(self, **kwargs: Any) -> None:
        """Toggle the outlet using the device state when its turn arrives."""
        await self._async_set_state(None)

    async def _async_set_state(self, state: bool | None) -> None:
        """Send an outlet switch command and report communication errors."""
        try:
            await self.coordinator.async_set_outlet(self._outlet_number, state)
        except NetioAuthError as err:
            self._entry.async_start_reauth(self.hass)
            raise HomeAssistantError(
                f"Authentication failed while switching outlet {self._outlet_number}: {err}"
            ) from err
        except NetioStateConfirmationError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="outlet_state_unconfirmed",
                translation_placeholders={"outlet": str(self._outlet_number)},
            ) from err
        except NetioError as err:
            raise HomeAssistantError(
                f"Failed to switch outlet {self._outlet_number}: {err}"
            ) from err
