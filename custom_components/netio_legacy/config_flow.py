"""Config flow for the NETIO Legacy (KSHELL) integration."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import (
    CONF_HOST,
    CONF_NAME,
    CONF_PASSWORD,
    CONF_PORT,
    CONF_SCAN_INTERVAL,
    CONF_USERNAME,
)
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .const import (
    CONF_ENCRYPTED_LOGIN,
    CONF_TIMEOUT,
    DEFAULT_ENCRYPTED_LOGIN,
    DEFAULT_PORT,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_TIMEOUT,
    DEFAULT_USERNAME,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MAX_TIMEOUT,
    MIN_SCAN_INTERVAL,
    MIN_TIMEOUT,
)
from .kshell import (
    NetioAuthError,
    NetioCloginNotSupportedError,
    NetioConnectionError,
    NetioDeviceInfo,
    NetioError,
    NetioKshellClient,
)

_LOGGER = logging.getLogger(__name__)

PASSWORD_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _build_unique_id(host: str, port: int) -> str:
    """Build a normalized unique ID for a NETIO KSHELL endpoint."""
    return f"{host.strip().lower()}:{port}"


async def _async_validate_connection(
    host: str,
    port: int,
    username: str,
    password: str,
    encrypted_login: bool = DEFAULT_ENCRYPTED_LOGIN,
    timeout: float = DEFAULT_TIMEOUT,
) -> NetioDeviceInfo:
    """Validate credentials and connectivity against the NETIO device."""
    client = NetioKshellClient(
        host=host,
        port=port,
        username=username,
        password=password,
        timeout=timeout,
        encrypted_login=encrypted_login,
        idle_timeout=0.0,
    )
    try:
        return await client.async_get_device_info()
    finally:
        await client.async_close()


class NetioLegacyConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for NETIO Legacy (KSHELL)."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            host = user_input[CONF_HOST].strip()
            port = int(user_input[CONF_PORT])
            username = user_input[CONF_USERNAME].strip()
            password = user_input[CONF_PASSWORD]
            encrypted_login = bool(
                user_input.get(CONF_ENCRYPTED_LOGIN, DEFAULT_ENCRYPTED_LOGIN)
            )
            custom_name = user_input.get(CONF_NAME, "").strip()

            await self.async_set_unique_id(_build_unique_id(host, port))
            self._abort_if_unique_id_configured()

            try:
                info = await _async_validate_connection(
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    encrypted_login=encrypted_login,
                )
            except NetioAuthError:
                errors["base"] = "invalid_auth"
            except NetioCloginNotSupportedError:
                errors["base"] = "clogin_not_supported"
            except (NetioConnectionError, NetioError):
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error connecting to NETIO device")
                errors["base"] = "unknown"
            else:
                title = custom_name or info.alias or f"NETIO ({host})"
                return self.async_create_entry(
                    title=title,
                    data={
                        CONF_HOST: host,
                        CONF_PORT: port,
                        CONF_USERNAME: username,
                        CONF_PASSWORD: password,
                        CONF_ENCRYPTED_LOGIN: encrypted_login,
                    },
                    options={
                        CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL,
                        CONF_TIMEOUT: DEFAULT_TIMEOUT,
                    },
                )

        default_host = user_input.get(CONF_HOST, "") if user_input else ""
        default_port = (
            user_input.get(CONF_PORT, DEFAULT_PORT) if user_input else DEFAULT_PORT
        )
        default_user = (
            user_input.get(CONF_USERNAME, DEFAULT_USERNAME)
            if user_input
            else DEFAULT_USERNAME
        )
        default_encrypted = (
            bool(user_input.get(CONF_ENCRYPTED_LOGIN, DEFAULT_ENCRYPTED_LOGIN))
            if user_input
            else DEFAULT_ENCRYPTED_LOGIN
        )
        default_name = user_input.get(CONF_NAME, "") if user_input else ""

        schema = vol.Schema(
            {
                vol.Required(CONF_HOST, default=default_host): str,
                vol.Required(CONF_PORT, default=default_port): vol.All(
                    vol.Coerce(int), vol.Range(min=1, max=65535)
                ),
                vol.Required(CONF_USERNAME, default=default_user): str,
                vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR,
                vol.Required(
                    CONF_ENCRYPTED_LOGIN, default=default_encrypted
                ): bool,
                vol.Optional(CONF_NAME, default=default_name): str,
            }
        )

        return self.async_show_form(
            step_id="user",
            data_schema=schema,
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle reconfiguration of an existing NETIO Legacy entry."""
        errors: dict[str, str] = {}
        reconfigure_entry = self._get_reconfigure_entry()

        if user_input is not None:
            host = user_input[CONF_HOST].strip()
            port = int(user_input[CONF_PORT])
            username = user_input[CONF_USERNAME].strip()
            password = user_input[CONF_PASSWORD]
            encrypted_login = bool(
                user_input.get(CONF_ENCRYPTED_LOGIN, DEFAULT_ENCRYPTED_LOGIN)
            )

            new_unique_id = _build_unique_id(host, port)
            if new_unique_id != reconfigure_entry.unique_id:
                await self.async_set_unique_id(new_unique_id)
                self._abort_if_unique_id_configured()

            try:
                await _async_validate_connection(
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    encrypted_login=encrypted_login,
                )
            except NetioAuthError:
                errors["base"] = "invalid_auth"
            except NetioCloginNotSupportedError:
                errors["base"] = "clogin_not_supported"
            except (NetioConnectionError, NetioError):
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error reconfiguring NETIO device")
                errors["base"] = "unknown"
            else:
                return self.async_update_reload_and_abort(
                    reconfigure_entry,
                    unique_id=new_unique_id,
                    data_updates={
                        CONF_HOST: host,
                        CONF_PORT: port,
                        CONF_USERNAME: username,
                        CONF_PASSWORD: password,
                        CONF_ENCRYPTED_LOGIN: encrypted_login,
                    },
                )

        schema = vol.Schema(
            {
                vol.Required(
                    CONF_HOST,
                    default=user_input.get(CONF_HOST)
                    if user_input
                    else reconfigure_entry.data[CONF_HOST],
                ): str,
                vol.Required(
                    CONF_PORT,
                    default=user_input.get(CONF_PORT)
                    if user_input
                    else reconfigure_entry.data.get(CONF_PORT, DEFAULT_PORT),
                ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
                vol.Required(
                    CONF_USERNAME,
                    default=user_input.get(CONF_USERNAME)
                    if user_input
                    else reconfigure_entry.data.get(CONF_USERNAME, DEFAULT_USERNAME),
                ): str,
                vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR,
                vol.Required(
                    CONF_ENCRYPTED_LOGIN,
                    default=bool(user_input.get(CONF_ENCRYPTED_LOGIN))
                    if user_input
                    else reconfigure_entry.data.get(
                        CONF_ENCRYPTED_LOGIN, DEFAULT_ENCRYPTED_LOGIN
                    ),
                ): bool,
            }
        )

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=schema,
            errors=errors,
        )

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Handle reauthentication when credentials become invalid."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Confirm updated credentials during reauthentication."""
        errors: dict[str, str] = {}
        reauth_entry = self._get_reauth_entry()

        if user_input is not None:
            username = user_input[CONF_USERNAME].strip()
            password = user_input[CONF_PASSWORD]
            host = reauth_entry.data[CONF_HOST]
            port = int(reauth_entry.data.get(CONF_PORT, DEFAULT_PORT))
            encrypted_login = bool(
                reauth_entry.data.get(CONF_ENCRYPTED_LOGIN, DEFAULT_ENCRYPTED_LOGIN)
            )

            try:
                await _async_validate_connection(
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    encrypted_login=encrypted_login,
                )
            except NetioAuthError:
                errors["base"] = "invalid_auth"
            except NetioCloginNotSupportedError:
                errors["base"] = "clogin_not_supported"
            except (NetioConnectionError, NetioError):
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during NETIO reauthentication")
                errors["base"] = "unknown"
            else:
                return self.async_update_reload_and_abort(
                    reauth_entry,
                    data_updates={
                        CONF_USERNAME: username,
                        CONF_PASSWORD: password,
                    },
                )

        schema = vol.Schema(
            {
                vol.Required(
                    CONF_USERNAME,
                    default=user_input.get(CONF_USERNAME)
                    if user_input
                    else reauth_entry.data.get(CONF_USERNAME, DEFAULT_USERNAME),
                ): str,
                vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR,
            }
        )

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=schema,
            errors=errors,
            description_placeholders={"host": reauth_entry.data[CONF_HOST]},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Return the options flow handler."""
        return NetioLegacyOptionsFlow()


class NetioLegacyOptionsFlow(OptionsFlow):
    """Handle options for NETIO Legacy (KSHELL)."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage the integration options."""
        if user_input is not None:
            return self.async_create_entry(
                title="",
                data={
                    CONF_SCAN_INTERVAL: int(user_input[CONF_SCAN_INTERVAL]),
                    CONF_TIMEOUT: int(user_input[CONF_TIMEOUT]),
                },
            )

        current_scan_interval = self.config_entry.options.get(
            CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
        )
        current_timeout = self.config_entry.options.get(
            CONF_TIMEOUT, DEFAULT_TIMEOUT
        )

        schema = vol.Schema(
            {
                vol.Required(
                    CONF_SCAN_INTERVAL,
                    default=current_scan_interval,
                ): NumberSelector(
                    NumberSelectorConfig(
                        min=MIN_SCAN_INTERVAL,
                        max=MAX_SCAN_INTERVAL,
                        step=1,
                        mode=NumberSelectorMode.BOX,
                    )
                ),
                vol.Required(
                    CONF_TIMEOUT,
                    default=current_timeout,
                ): NumberSelector(
                    NumberSelectorConfig(
                        min=MIN_TIMEOUT,
                        max=MAX_TIMEOUT,
                        step=1,
                        mode=NumberSelectorMode.BOX,
                    )
                ),
            }
        )

        return self.async_show_form(step_id="init", data_schema=schema)
