"""`sensor.<base>_lock` — electronic lock state from `elock.state` events."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import DoorphoneRuntime, build_device_info
from .const import DOMAIN

ELOCK_STATE_MAP: dict[int, str] = {
    0: "unlocked",
    1: "locked",
    -1: "not_present",
}

ELOCK_ICON_MAP: dict[str, str] = {
    "locked": "mdi:lock",
    "unlocked": "mdi:lock-open-variant",
    "not_present": "mdi:lock-off",
}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    runtime: DoorphoneRuntime = hass.data[DOMAIN][entry.entry_id]
    device_info = build_device_info(entry)

    sensors: dict[int, ElockStateSensor] = {
        0: ElockStateSensor(runtime, entry.entry_id, 0, device_info),
    }
    async_add_entities([sensors[0]])

    def _on_event(event: dict[str, Any]) -> None:
        if event.get("event") != "elock.state":
            return
        states = event.get("states")
        if not isinstance(states, list):
            return
        new_entities: list[ElockStateSensor] = []
        for idx, item in enumerate(states):
            if idx not in sensors and isinstance(item, dict):
                if item.get("on_off_state") == -1:
                    continue
                sensor = ElockStateSensor(runtime, entry.entry_id, idx, device_info)
                sensor.apply_event(event, item)
                sensors[idx] = sensor
                new_entities.append(sensor)
        if new_entities:
            async_add_entities(new_entities)

    runtime.listeners.append(_on_event)


class ElockStateSensor(SensorEntity):
    _attr_should_poll = False
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = ["unlocked", "locked", "not_present", "unknown"]

    def __init__(
        self,
        runtime: DoorphoneRuntime,
        entry_id: str,
        index: int,
        device_info: Any,
    ) -> None:
        self._runtime = runtime
        self._index = index
        self._attr_unique_id = f"{entry_id}_elock_{index + 1}"
        self._attr_name = "Lock" if index == 0 else f"Lock {index + 1}"
        self._attr_device_info = device_info
        self._attr_native_value: str | None = None
        self._attr_icon = "mdi:lock-question"
        self._extra: dict[str, Any] = {}

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return self._extra

    async def async_added_to_hass(self) -> None:
        self._runtime.listeners.append(self._handle_event)

    async def async_will_remove_from_hass(self) -> None:
        try:
            self._runtime.listeners.remove(self._handle_event)
        except ValueError:
            pass

    def apply_event(self, event: dict[str, Any], item: dict[str, Any]) -> None:
        raw_state = item.get("on_off_state")
        if isinstance(raw_state, int):
            mapped = ELOCK_STATE_MAP.get(raw_state, "unknown")
        else:
            mapped = "unknown"
        self._attr_native_value = mapped
        self._attr_icon = ELOCK_ICON_MAP.get(mapped, "mdi:lock-question")

        extra: dict[str, Any] = {
            k: item[k]
            for k in ("on_off_state", "lock_alarm_state", "lock_alarm_seq_no")
            if k in item
        }
        for k in ("elock_num", "seq_no", "ts"):
            if k in event:
                extra[k] = event[k]
        self._extra = extra

    def _handle_event(self, event: dict[str, Any]) -> None:
        if event.get("event") != "elock.state":
            return
        states = event.get("states")
        if not isinstance(states, list) or self._index >= len(states):
            return
        item = states[self._index]
        if not isinstance(item, dict):
            return
        self.apply_event(event, item)
        self.schedule_update_ha_state()
