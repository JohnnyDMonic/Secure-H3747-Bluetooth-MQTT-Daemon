import asyncio
import base64
import json
import logging
import os
import random
import signal
import struct
import time
from pathlib import Path
from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import paho.mqtt.client as mqtt

# === YOUR HOME ASSISTANT MOSQUITTO CONFIGURATION ===
MQTT_HOST = os.getenv("MQTT_HOST", "homeassistant.local")
MQTT_PORT = int(os.getenv("MQTT_PORT", "1883"))
MQTT_USER = os.getenv("MQTT_USER", "mozzy")
MQTT_PASS = os.getenv("MQTT_PASS", "mozzy")

# === POLLING, CONFIG FILE & TOPIC SETTINGS ===
POLL_INTERVAL_SEC = int(os.getenv("POLL_INTERVAL_SEC", "30"))
BASE_TOPIC = "h3747"
DISCOVERY_PREFIX = "homeassistant"
CONFIG_FILE = Path(__file__).resolve().parent / "h3747_config.json"

RX_CHAR_UUID = "da73f3e1-b19e-11e2-9e96-0800200c9a66"  # Write to H3747
TX_CHAR_UUID = "e973f2e2-b19e-11e2-9e96-0800200c9a66"  # Notify from H3747
SERVICE_UUID = "e9730001-b19e-11e2-9e96-0800200c9a66"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("h3747_daemon")

HOME_AWAY_MAP = {
    0: "Summer",
    1: "Away",
    2: "Home",
}

HOME_AWAY_REVERSE = {
    "Summer": 0,
    "Away": 1,
    "Home": 2,
}

HOLD_PRESET_MINUTES = {
    "Hold 1h": 60,
    "Hold 2h": 120,
    "Hold 3h": 180,
    "Hold 4h": 240,
    "Permanent Hold": 255,
}

HW_BOOST_OPTIONS = {
    "Off": 0,
    "Boost 30m": 30,
    "Boost 1h": 60,
    "Boost 2h": 120,
}

def fmt_mins(mins: int) -> str:
    hrs = (mins // 60) % 24
    rem = mins % 60
    return f"{hrs:02d}:{rem:02d}"

def describe_override(ot: int, duration: int) -> str:
    if ot == 0:
        return "Schedule"
    if ot == 1:
        return "Manual (Until Next)"
    if ot == 3:
        if duration == 255:
            return "Permanent Hold"
        if duration > 0:
            return f"Hold ({duration}m left)"
        return "Timed Hold"
    if ot == 2:
        return "Advance / Boost"
    return f"Override OT={ot}"

async def scan_for_h3747(timeout: float = 15.0) -> str:
    log.info("Scanning for Secure H3747 over Bluetooth LE (up to %.0fs)...", timeout)
    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    for addr, (dev, adv) in devices.items():
        name = (dev.name or adv.local_name or "").upper()
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        if "H3747" in name or SERVICE_UUID in uuids or RX_CHAR_UUID in uuids:
            log.info("Found Secure H3747 at BLE MAC %s (name=%s)", addr, dev.name or adv.local_name)
            return addr
    raise RuntimeError("Could not find Secure H3747 via BLE scan. Ensure it is powered and in range.")

async def load_or_commission_config() -> dict:
    if CONFIG_FILE.exists():
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        if all(data.get(k) for k in ("mac", "gmi", "key_b64")):
            log.info("Loaded H3747 configuration from %s (MAC=%s, GMI=%s)", CONFIG_FILE, data["mac"], data["gmi"])
            return data

    print("\n=== Secure H3747 First-Time Commissioning ===")
    print("No h3747_config.json found. Put your H3747 receiver into pairing mode")
    print("(press and hold Zone 1 + Zone 3 buttons until the pairing LED flashes).\n")

    mac = await scan_for_h3747(timeout=15.0)
    print(f"Detected H3747 BLE MAC: {mac}")

    key_b64 = input("Enter 16-byte Base64 BLE Key (or press Enter to attempt default pairing key): ").strip()
    if not key_b64:
        key_b64 = base64.b64encode(b"\x00" * 16).decode("ascii")

    gmi = input("Enter 14-digit GMI (or press Enter to auto-discover from H3747): ").strip()
    if not gmi:
        probe = H3747Client(mac=mac, gmi="00000000000000", key_b64=key_b64)
        try:
            res = await probe.send_command(11, 17)
            r_info = res.get("R", {})
            gmi = str(r_info.get("GMI") or r_info.get("MC") or r_info.get("SN") or "").strip()
        finally:
            await probe.disconnect()

    if not gmi:
        raise RuntimeError("Unable to auto-discover GMI; please re-run and enter the 14-digit GMI.")

    cfg = {"mac": mac, "gmi": gmi, "key_b64": key_b64}
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    log.info("Saved H3747 configuration to %s", CONFIG_FILE)
    return cfg

class H3747Client:
    def __init__(self, mac: str, gmi: str, key_b64: str):
        self.mac = mac
        self.gmi = gmi
        self.key = base64.b64decode(key_b64)
        self.cipher = Cipher(algorithms.AES(self.key), modes.ECB())
        self._rx_buffer = bytearray()
        self._msg_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._client: BleakClient | None = None
        self._lock = asyncio.Lock()

    def _aes_encrypt(self, data: bytes) -> bytes:
        enc = self.cipher.encryptor()
        return enc.update(data) + enc.finalize()

    def _aes_decrypt(self, data: bytes) -> bytes:
        dec = self.cipher.decryptor()
        return dec.update(data) + dec.finalize()

    def _on_notify(self, _, data: bytearray):
        if not data:
            return
        seq = data[0]
        self._rx_buffer.extend(data[1:])
        if seq == 0xFF:
            self._msg_queue.put_nowait(bytes(self._rx_buffer))
            self._rx_buffer.clear()

    def _on_disconnect(self, _):
        log.warning("BLE disconnected from H3747")
        self._client = None

    async def _write_ble_chunks(self, client: BleakClient, payload: bytes):
        chunk_size = 19
        total = (len(payload) + chunk_size - 1) // chunk_size
        for idx in range(total):
            part = payload[idx * chunk_size : (idx + 1) * chunk_size]
            header = bytes([0xFF if idx == total - 1 else idx + 1])
            await client.write_gatt_char(RX_CHAR_UUID, header + part, response=True)

    async def _four_pass_auth(self, client: BleakClient):
        await asyncio.sleep(0.1)
        r_app = os.urandom(16)
        pass1 = struct.pack(">H", 20) + b"\x01\x00\x10\x00" + r_app
        await self._write_ble_chunks(client, pass1)

        raw_pass2 = await asyncio.wait_for(self._msg_queue.get(), timeout=10.0)
        pass2 = raw_pass2[2:]
        if len(pass2) < 20 or pass2[0] != 0x02 or pass2[1] != 0x00:
            raise RuntimeError(f"4-Pass Auth failed at Pass 2: {raw_pass2.hex()}")
        r_meter = pass2[4:20]

        pass3 = struct.pack(">H", 20) + b"\x03\x00\x10\x00" + self._aes_encrypt(r_meter)
        await self._write_ble_chunks(client, pass3)

        raw_pass4 = await asyncio.wait_for(self._msg_queue.get(), timeout=10.0)
        pass4 = raw_pass4[2:]
        if len(pass4) < 20 or pass4[0] != 0x04 or pass4[1] != 0x00:
            raise RuntimeError(f"4-Pass Auth failed at Pass 4: {raw_pass4.hex()}")
        if self._aes_decrypt(pass4[4:20]) != r_app:
            raise RuntimeError("4-Pass Auth failed: Key mismatch on Pass 4")

    async def _ensure_connected(self) -> BleakClient:
        if self._client is not None and self._client.is_connected:
            return self._client

        await self.disconnect()
        self._rx_buffer.clear()
        self._msg_queue = asyncio.Queue()

        log.info("Connecting to H3747 (%s)...", self.mac)
        client = BleakClient(self.mac, disconnected_callback=self._on_disconnect)
        await client.connect(timeout=15.0)
        try:
            await client.start_notify(TX_CHAR_UUID, self._on_notify)
            await self._four_pass_auth(client)
        except Exception:
            await client.disconnect()
            raise

        self._client = client
        log.info("Authenticated with H3747")
        return client

    async def disconnect(self):
        if self._client is not None:
            try:
                if self._client.is_connected:
                    await self._client.disconnect()
            except Exception:
                pass
            finally:
                self._client = None

    async def send_command(self, service_id: int, handler_id: int, extra_params=None) -> dict:
        async with self._lock:
            for attempt in range(2):
                try:
                    client = await self._ensure_connected()
                    self._rx_buffer.clear()
                    while not self._msg_queue.empty():
                        self._msg_queue.get_nowait()

                    now = int(time.time())
                    req_id = f"1-{random.randint(10000000, 99999999)}"
                    params = [{"GMI": self.gmi, "HI": handler_id, "SI": service_id}]
                    if extra_params is not None:
                        params.append(extra_params)

                    req = {"DTS": now, "I": req_id, "M": "Request", "P": params, "V": "1.0"}
                    json_bytes = json.dumps(req, separators=(",", ":")).encode("utf-8")

                    inner = struct.pack(">H", len(json_bytes)) + json_bytes
                    pad_len = (16 - (len(inner) % 16)) % 16
                    padded = inner + (b"\x00" * pad_len)

                    await self._write_ble_chunks(client, self._aes_encrypt(padded))

                    while True:
                        enc_reply = await asyncio.wait_for(self._msg_queue.get(), timeout=10.0)
                        dec_reply = self._aes_decrypt(enc_reply)
                        msg_len = struct.unpack(">H", dec_reply[:2])[0]
                        reply_json = json.loads(dec_reply[2 : 2 + msg_len].decode("utf-8"))
                        if reply_json.get("I") == req_id:
                            return reply_json
                except Exception as exc:
                    log.warning("BLE attempt %d failed: %s", attempt + 1, exc)
                    await self.disconnect()
                    if attempt == 1:
                        raise

class H3747MqttDaemon:
    def __init__(self, cfg: dict):
        self.mac = cfg["mac"]
        self.gmi = cfg["gmi"]
        self.device_id = f"secure_h3747_{self.gmi}"
        self.ble = H3747Client(self.mac, self.gmi, cfg["key_b64"])
        self.loop = asyncio.get_running_loop()
        self.cmd_queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue()
        self.stop_event = asyncio.Event()

        # Discovered channels: {cn: {"cn": int, "zt": int, "name": str}}
        self.channels: dict[int, dict] = {}
        self.primary_thermostat_cn: int = 1
        self.channel_targets: dict[int, float] = {}
        self.hw_serial: str = self.gmi
        self.fw_version: str = "1.0"
        self.discovery_published: bool = False

        self.mqtt = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"{self.device_id}_bridge")
        if MQTT_USER:
            self.mqtt.username_pw_set(MQTT_USER, MQTT_PASS)
        self.mqtt.will_set(f"{BASE_TOPIC}/availability", "offline", qos=1, retain=True)
        self.mqtt.on_connect = self._on_mqtt_connect
        self.mqtt.on_disconnect = self._on_mqtt_disconnect
        self.mqtt.on_message = self._on_mqtt_message

    def _device_info(self) -> dict:
        return {
            "identifiers": [self.device_id],
            "name": "Secure H3747",
            "manufacturer": "Secure Meters",
            "model": "H3747 4-Channel Programmer & Thermostat",
            "sw_version": self.fw_version,
            "serial_number": self.hw_serial,
        }

    def _pub(self, topic: str, payload, retain: bool = True):
        if not isinstance(payload, str):
            payload = json.dumps(payload)
        self.mqtt.publish(topic, payload, qos=1, retain=retain)

    async def _discover_hardware(self):
        try:
            info_res = await self.ble.send_command(11, 17)
            r_info = info_res.get("R", {})
            if isinstance(r_info, dict):
                self.hw_serial = r_info.get("SN", self.hw_serial)
                self.fw_version = r_info.get("FV", self.fw_version)
        except Exception as exc:
            log.warning("Could not read HI:17 device info: %s", exc)

        zones_res = await self.ble.send_command(11, 49)
        r_zones = zones_res.get("R", [])
        discovered: dict[int, dict] = {}

        for entry in r_zones:
            if not entry or not isinstance(entry, dict):
                continue
            cn = int(entry.get("CN", 0))
            zt = int(entry.get("ZT", 0))
            raw_name = (entry.get("ZNM") or "").strip()

            if zt == 1:
                name = raw_name if raw_name else "Hot Water"
            elif zt == 0:
                name = raw_name if raw_name else f"Zone {cn}"
            else:
                name = raw_name if raw_name else f"Channel {cn}"

            discovered[cn] = {"cn": cn, "zt": zt, "name": name}
            self.channel_targets.setdefault(cn, 18.0)

        if not discovered:
            discovered = {
                1: {"cn": 1, "zt": 0, "name": "Heating"},
                2: {"cn": 2, "zt": 2, "name": "Auxiliary"},
                3: {"cn": 3, "zt": 1, "name": "Hot Water"},
            }

        self.channels = discovered
        thermostats = [cn for cn, cfg in self.channels.items() if cfg["zt"] == 0]
        if thermostats:
            self.primary_thermostat_cn = thermostats[0]

        log.info("Discovered H3747 channels: %s", self.channels)
        
        self._pub(f"{BASE_TOPIC}/channels", self.channels, retain=True)

    def _publish_discovery(self):
        if not self.channels:
            return

        dev = self._device_info()
        avail = f"{BASE_TOPIC}/availability"
        entities = []

        # === GLOBAL SYSTEM ENTITIES ===
        entities.extend([
            (
                "select",
                "system_mode",
                {
                    "name": "System Mode",
                    "unique_id": f"{self.device_id}_system_mode",
                    "device": dev,
                    "availability_topic": avail,
                    "state_topic": f"{BASE_TOPIC}/system/mode",
                    "command_topic": f"{BASE_TOPIC}/system/mode/set",
                    "options": ["Home", "Away", "Summer"],
                    "icon": "mdi:home-thermometer",
                },
            ),
            (
                "number",
                "away_temperature",
                {
                    "name": "Away Temperature",
                    "unique_id": f"{self.device_id}_away_temp",
                    "device": dev,
                    "availability_topic": avail,
                    "state_topic": f"{BASE_TOPIC}/system/away_temp",
                    "command_topic": f"{BASE_TOPIC}/system/away_temp/set",
                    "min": 5.0,
                    "max": 30.0,
                    "step": 0.5,
                    "unit_of_measurement": "°C",
                    "icon": "mdi:bag-suitcase",
                },
            ),
            (
                "number",
                "frost_temperature",
                {
                    "name": "Frost Protection Temperature",
                    "unique_id": f"{self.device_id}_frost_temp",
                    "device": dev,
                    "availability_topic": avail,
                    "state_topic": f"{BASE_TOPIC}/system/frost_temp",
                    "command_topic": f"{BASE_TOPIC}/system/frost_temp/set",
                    "min": 5.0,
                    "max": 20.0,
                    "step": 0.5,
                    "unit_of_measurement": "°C",
                    "icon": "mdi:snowflake-thermometer",
                },
            ),
            (
                "button",
                "refresh_status",
                {
                    "name": "Refresh Status",
                    "unique_id": f"{self.device_id}_refresh",
                    "device": dev,
                    "availability_topic": avail,
                    "command_topic": f"{BASE_TOPIC}/refresh",
                    "payload_press": "PRESS",
                    "icon": "mdi:refresh",
                },
            ),
        ])

        # === PER-CHANNEL ENTITIES ===
        for cn, cfg in sorted(self.channels.items()):
            zt = cfg["zt"]
            zname = cfg["name"]
            prefix = f"{BASE_TOPIC}/ch{cn}"

            if zt == 0:
                entities.extend([
                    (
                        "climate",
                        f"ch{cn}_climate",
                        {
                            "name": zname,
                            "unique_id": f"{self.device_id}_ch{cn}_climate",
                            "device": dev,
                            "availability_topic": avail,
                            "current_temperature_topic": f"{prefix}/current_temp",
                            "current_humidity_topic": f"{prefix}/humidity",
                            "temperature_state_topic": f"{prefix}/target_temp",
                            "temperature_command_topic": f"{prefix}/target_temp/set",
                            "mode_state_topic": f"{prefix}/hvac_mode",
                            "mode_command_topic": f"{prefix}/hvac_mode/set",
                            "modes": ["auto", "heat", "off"],
                            "preset_mode_state_topic": f"{prefix}/preset",
                            "preset_mode_command_topic": f"{prefix}/preset/set",
                            "preset_modes": [
                                "Hold 1h",
                                "Hold 2h",
                                "Hold 3h",
                                "Hold 4h",
                                "Permanent Hold",
                            ],
                            "action_topic": f"{prefix}/action",
                            "min_temp": 5.0,
                            "max_temp": 30.0,
                            "temp_step": 0.5,
                            "temperature_unit": "C",
                        },
                    ),
                    (
                        "sensor",
                        f"ch{cn}_temp",
                        {
                            "name": f"{zname} Temperature",
                            "unique_id": f"{self.device_id}_ch{cn}_temp",
                            "device": dev,
                            "availability_topic": avail,
                            "state_topic": f"{prefix}/current_temp",
                            "device_class": "temperature",
                            "state_class": "measurement",
                            "unit_of_measurement": "°C",
                        },
                    ),
                    (
                        "sensor",
                        f"ch{cn}_humidity",
                        {
                            "name": f"{zname} Humidity",
                            "unique_id": f"{self.device_id}_ch{cn}_humidity",
                            "device": dev,
                            "availability_topic": avail,
                            "state_topic": f"{prefix}/humidity",
                            "device_class": "humidity",
                            "state_class": "measurement",
                            "unit_of_measurement": "%",
                        },
                    ),
                    (
                        "sensor",
                        f"ch{cn}_override",
                        {
                            "name": f"{zname} Override Status",
                            "unique_id": f"{self.device_id}_ch{cn}_override",
                            "device": dev,
                            "availability_topic": avail,
                            "state_topic": f"{prefix}/override_status",
                            "icon": "mdi:timer-outline",
                        },
                    ),
                    (
                        "sensor",
                        f"ch{cn}_next",
                        {
                            "name": f"{zname} Next Schedule",
                            "unique_id": f"{self.device_id}_ch{cn}_next",
                            "device": dev,
                            "availability_topic": avail,
                            "state_topic": f"{prefix}/next_schedule",
                            "icon": "mdi:calendar-clock",
                        },
                    ),
                ])

            elif zt in (1, 2):
                is_hw = zt == 1
                bin_cfg = {
                    "name": zname,
                    "unique_id": f"{self.device_id}_ch{cn}_state",
                    "device": dev,
                    "availability_topic": avail,
                    "state_topic": f"{prefix}/state",
                    "payload_on": "ON",
                    "payload_off": "OFF",
                    "icon": "mdi:water-boiler" if is_hw else "mdi:electric-switch",
                }
                if is_hw:
                    bin_cfg["device_class"] = "heat"

                entities.extend([
                    ("binary_sensor", f"ch{cn}_state", bin_cfg),
                    (
                        "sensor",
                        f"ch{cn}_boost_rem",
                        {
                            "name": f"{zname} Boost Remaining",
                            "unique_id": f"{self.device_id}_ch{cn}_boost_rem",
                            "device": dev,
                            "availability_topic": avail,
                            "state_topic": f"{prefix}/boost_remaining",
                            "unit_of_measurement": "min",
                            "icon": "mdi:timer-sand",
                        },
                    ),
                    (
                        "sensor",
                        f"ch{cn}_next",
                        {
                            "name": f"{zname} Next Schedule",
                            "unique_id": f"{self.device_id}_ch{cn}_next",
                            "device": dev,
                            "availability_topic": avail,
                            "state_topic": f"{prefix}/next_schedule",
                            "icon": "mdi:calendar-clock",
                        },
                    ),
                    (
                        "select",
                        f"ch{cn}_boost_select",
                        {
                            "name": f"{zname} Boost",
                            "unique_id": f"{self.device_id}_ch{cn}_boost_select",
                            "device": dev,
                            "availability_topic": avail,
                            "state_topic": f"{prefix}/boost_mode",
                            "command_topic": f"{prefix}/boost_mode/set",
                            "options": ["Off", "Boost 30m", "Boost 1h", "Boost 2h"],
                            "icon": "mdi:water-plus" if is_hw else "mdi:timer-plus",
                        },
                    ),
                    (
                        "button",
                        f"ch{cn}_boost_1h",
                        {
                            "name": f"{zname} Boost 1h",
                            "unique_id": f"{self.device_id}_ch{cn}_boost_1h",
                            "device": dev,
                            "availability_topic": avail,
                            "command_topic": f"{prefix}/boost_mode/set",
                            "payload_press": "Boost 1h",
                            "icon": "mdi:fire",
                        },
                    ),
                    (
                        "button",
                        f"ch{cn}_boost_cancel",
                        {
                            "name": f"{zname} Cancel Boost",
                            "unique_id": f"{self.device_id}_ch{cn}_boost_cancel",
                            "device": dev,
                            "availability_topic": avail,
                            "command_topic": f"{prefix}/boost_mode/set",
                            "payload_press": "Off",
                            "icon": "mdi:fire-off",
                        },
                    ),
                ])

        for component, obj_id, cfg in entities:
            disc_topic = f"{DISCOVERY_PREFIX}/{component}/{self.device_id}/{obj_id}/config"
            self._pub(disc_topic, cfg, retain=True)

        self.discovery_published = True
        log.info("Published %d Home Assistant MQTT Discovery entities", len(entities))

    def _on_mqtt_connect(self, client, userdata, flags, reason_code, properties=None):
        if reason_code == 0:
            log.info("Connected to Mosquitto broker at %s:%d", MQTT_HOST, MQTT_PORT)
            if self.channels:
                self._publish_discovery()
            self._pub(f"{BASE_TOPIC}/availability", "online", retain=True)
            client.subscribe(f"{BASE_TOPIC}/+/+/set", qos=1)
            client.subscribe(f"{BASE_TOPIC}/refresh", qos=1)
            client.subscribe(f"{BASE_TOPIC}/schedule/get", qos=1)
            client.subscribe(f"{BASE_TOPIC}/schedule/set", qos=1)
            self.loop.call_soon_threadsafe(self.cmd_queue.put_nowait, ("refresh", ""))
        else:
            log.error("MQTT connection failed with code %s", reason_code)

    def _on_mqtt_disconnect(self, client, userdata, flags, reason_code, properties=None):
        log.warning("Disconnected from Mosquitto (rc=%s)", reason_code)

    def _on_mqtt_message(self, client, userdata, msg):
        topic = msg.topic
        payload = msg.payload.decode("utf-8", errors="replace").strip()
        log.info("MQTT RX [%s] -> %s", topic, payload)
        self.loop.call_soon_threadsafe(self.cmd_queue.put_nowait, (topic, payload))

    def _publish_status(self, res: dict):
        status_list = res.get("R", {}).get("V", [])
        for ch in status_list:
            cn = int(ch.get("I", 0))
            if cn not in self.channels:
                continue

            zt = self.channels[cn]["zt"]
            prefix = f"{BASE_TOPIC}/ch{cn}"
            attrs = {item["I"]: item for item in ch.get("V", [])}

            if zt == 0:
                cur_raw = attrs.get(2, {}).get("V", 255)
                cur = cur_raw / 10.0
                hum = attrs.get(8, {}).get("V", 255)

                sensor_valid = (0 <= hum <= 100) and (-10.0 <= cur <= 50.0)
                if not sensor_valid:
                    log.warning(
                        "Channel %d reported uninitialized sensor sentinel (raw_temp=%s, hum=%s); skipping temp/humidity update",
                        cn,
                        cur_raw,
                        hum,
                    )

                tgt_item = attrs.get(1, {})
                tgt = tgt_item.get("V", 0) / 10.0
                ot = tgt_item.get("OT", 0)
                rem_d = tgt_item.get("D", 0)

                heat_on = attrs.get(3, {}).get("V", 0) == 1
                mode_val = attrs.get(6, {}).get("V", 2)
                mode_str = HOME_AWAY_MAP.get(mode_val, "Home")
                away_sp = attrs.get(7, {}).get("V", 0) / 10.0
                frost_sp = attrs.get(11, {}).get("V", 0) / 10.0

                next_raw = attrs.get(9, {}).get("V", 0)
                next_sp = attrs.get(10, {}).get("V", 0) / 10.0
                if next_raw == 65535:
                    next_str = "None (Permanent Hold)"
                else:
                    next_str = f"{fmt_mins(next_raw)} -> {next_sp:.1f}°C"

                if mode_val == 0:
                    hvac_mode = "off"
                elif ot in (1, 3):
                    hvac_mode = "heat"
                else:
                    hvac_mode = "auto"

                if ot == 3:
                    if rem_d == 255:
                        preset = "Permanent Hold"
                    elif rem_d > 180:
                        preset = "Hold 4h"
                    elif rem_d > 120:
                        preset = "Hold 3h"
                    elif rem_d > 60:
                        preset = "Hold 2h"
                    else:
                        preset = "Hold 1h"
                else:
                    preset = "none"

                self.channel_targets[cn] = tgt
                if sensor_valid:
                    self._pub(f"{prefix}/current_temp", f"{cur:.1f}")
                    self._pub(f"{prefix}/humidity", str(hum))

                self._pub(f"{prefix}/target_temp", f"{tgt:.1f}")
                self._pub(f"{prefix}/action", "heating" if heat_on else "idle")
                self._pub(f"{prefix}/hvac_mode", hvac_mode)
                self._pub(f"{prefix}/preset", preset)
                self._pub(f"{prefix}/override_status", describe_override(ot, rem_d))
                self._pub(f"{prefix}/next_schedule", next_str)

                self._pub(f"{BASE_TOPIC}/system/mode", mode_str)
                self._pub(f"{BASE_TOPIC}/system/away_temp", f"{away_sp:.1f}")
                self._pub(f"{BASE_TOPIC}/system/frost_temp", f"{frost_sp:.1f}")

            elif zt in (1, 2):
                attr_id = 4 if zt == 1 else 5
                state_item = attrs.get(attr_id, {})
                state_on = state_item.get("V", 0) == 1
                rem_mins = state_item.get("D", 0)
                next_t = fmt_mins(attrs.get(9, {}).get("V", 0))
                next_st = "ON" if attrs.get(10, {}).get("V", 0) == 1 else "OFF"

                if rem_mins > 60:
                    boost_mode = "Boost 2h"
                elif rem_mins > 30:
                    boost_mode = "Boost 1h"
                elif rem_mins > 0:
                    boost_mode = "Boost 30m"
                else:
                    boost_mode = "Off"

                self._pub(f"{prefix}/state", "ON" if state_on else "OFF")
                self._pub(f"{prefix}/boost_remaining", str(rem_mins))
                self._pub(f"{prefix}/boost_mode", boost_mode)
                self._pub(f"{prefix}/next_schedule", f"{next_t} -> {next_st}")

    async def _poll_once(self):
        if not self.channels:
            await self._discover_hardware()
        if not self.discovery_published and self.mqtt.is_connected():
            self._publish_discovery()

        res = await self.ble.send_command(service_id=1, handler_id=3)
        self._publish_status(res)
        self._pub(f"{BASE_TOPIC}/availability", "online", retain=True)

        # Periodically sync 42-slot schedules (on startup and every 15 minutes)
        now_ts = time.time()
        if not hasattr(self, "_last_sched_poll") or (now_ts - self._last_sched_poll) >= 900:
            for cn in sorted(self.channels.keys()):
                try:
                    s_res = await self.ble.send_command(17, 22, [cn])
                    r_list = s_res.get("R", [])
                    if r_list:
                        self._pub(f"{BASE_TOPIC}/schedule/ch{cn}", r_list, retain=True)
                except Exception as exc:
                    log.warning("Schedule poll failed for ch%d: %s", cn, exc)
            self._last_sched_poll = now_ts


    async def _handle_command(self, topic: str, payload: str):
        if topic == f"{BASE_TOPIC}/refresh":
            await self._poll_once()
            return

        if topic == f"{BASE_TOPIC}/system/mode/set":
            if payload in HOME_AWAY_REVERSE:
                await self.ble.send_command(
                    15, 2, [self.primary_thermostat_cn, {"I": 6, "V": HOME_AWAY_REVERSE[payload]}]
                )
                await asyncio.sleep(0.15)
                await self._poll_once()
            return

        if topic == f"{BASE_TOPIC}/system/away_temp/set":
            temp_c = max(5.0, min(30.0, round(float(payload) * 2) / 2))
            await self.ble.send_command(
                15, 2, [self.primary_thermostat_cn, {"I": 7, "V": int(round(temp_c * 10))}]
            )
            await asyncio.sleep(0.15)
            await self._poll_once()
            return

        if topic == f"{BASE_TOPIC}/system/frost_temp/set":
            temp_c = max(5.0, min(20.0, round(float(payload) * 2) / 2))
            await self.ble.send_command(
                15,
                2,
                [self.primary_thermostat_cn, {"D": 0, "I": 11, "OT": 1, "V": int(round(temp_c * 10))}],
            )
            await asyncio.sleep(0.15)
            await self._poll_once()
            return

        if topic == f"{BASE_TOPIC}/schedule/get":
            ch_id = int(json.loads(payload)[0]) if payload.startswith("[") else int(payload)
            res = await self.ble.send_command(17, 22, [ch_id])
            r_list = res.get("R", [])
            if r_list:
                self._pub(f"{BASE_TOPIC}/schedule/ch{ch_id}", r_list[0], retain=True)
            return

        if topic == f"{BASE_TOPIC}/schedule/set":
            data = json.loads(payload)
            ch_id = int(data["channel"])
            slots = data["D"]
            if len(slots) != 42:
                raise ValueError("Schedule payload 'D' must contain exactly 42 entries.")
            await self.ble.send_command(17, 21, [{"D": slots, "I": ch_id}])
            await asyncio.sleep(0.2)
            res = await self.ble.send_command(17, 22, [ch_id])
            r_list = res.get("R", [])
            if r_list:
                self._pub(f"{BASE_TOPIC}/schedule/ch{ch_id}", r_list[0], retain=True)
            await self._poll_once()
            return

        parts = topic.split("/")
        if len(parts) == 4 and parts[0] == BASE_TOPIC and parts[1].startswith("ch") and parts[3] == "set":
            cn = int(parts[1][2:])
            attr = parts[2]
            zt = self.channels.get(cn, {}).get("zt", 0)
            cur_tgt = self.channel_targets.get(cn, 18.0)

            if attr == "target_temp":
                temp_c = max(5.0, min(30.0, round(float(payload) * 2) / 2))
                await self.ble.send_command(
                    15, 2, [cn, {"D": 0, "I": 1, "OT": 1, "V": int(round(temp_c * 10))}]
                )
            elif attr == "hvac_mode":
                if payload == "off":
                    await self.ble.send_command(15, 2, [cn, {"I": 6, "V": 0}])
                elif payload == "auto":
                    await self.ble.send_command(15, 2, [cn, {"I": 6, "V": 2}])
                    await asyncio.sleep(0.1)
                    await self.ble.send_command(
                        15, 2, [cn, {"D": 0, "I": 1, "OT": 0, "V": int(round(cur_tgt * 10))}]
                    )
                elif payload == "heat":
                    await self.ble.send_command(15, 2, [cn, {"I": 6, "V": 2}])
                    await asyncio.sleep(0.1)
                    await self.ble.send_command(
                        15, 2, [cn, {"D": 0, "I": 1, "OT": 1, "V": int(round(cur_tgt * 10))}]
                    )
            elif attr == "preset":
                if payload == "none":
                    await self.ble.send_command(15, 2, [cn, {"I": 6, "V": 2}])
                    await asyncio.sleep(0.1)
                    await self.ble.send_command(
                        15, 2, [cn, {"D": 0, "I": 1, "OT": 0, "V": int(round(cur_tgt * 10))}]
                    )
                elif payload in HOLD_PRESET_MINUTES:
                    mins = HOLD_PRESET_MINUTES[payload]
                    await self.ble.send_command(
                        15, 2, [cn, {"D": mins, "I": 1, "OT": 3, "V": int(round(cur_tgt * 10))}]
                    )
            elif attr == "boost_mode":
                mins = HW_BOOST_OPTIONS.get(payload, 0)
                if zt == 1:
                    await self.ble.send_command(16, 2, [cn, {"D": mins, "I": 4, "OT": 2, "V": 0}])
                elif zt == 2:
                    await self.ble.send_command(33, 2, [cn, {"D": mins, "I": 5, "OT": 2, "V": 0}])

            await asyncio.sleep(0.15)
            await self._poll_once()

    async def run(self):
        try:
            await self._discover_hardware()
        except Exception as exc:
            log.error("Initial hardware discovery failed (will retry): %s", exc)

        self.mqtt.connect(MQTT_HOST, MQTT_PORT, keepalive=60)
        self.mqtt.loop_start()

        try:
            await self._poll_once()
        except Exception as exc:
            log.error("Initial poll failed: %s", exc)
            self._pub(f"{BASE_TOPIC}/availability", "offline", retain=True)

        while not self.stop_event.is_set():
            try:
                topic, payload = await asyncio.wait_for(
                    self.cmd_queue.get(), timeout=POLL_INTERVAL_SEC
                )
                try:
                    await self._handle_command(topic, payload)
                except Exception as exc:
                    log.error("Command [%s] failed: %s", topic, exc)
            except asyncio.TimeoutError:
                try:
                    await self._poll_once()
                except Exception as exc:
                    log.error("Scheduled poll failed: %s", exc)
                    self._pub(f"{BASE_TOPIC}/availability", "offline", retain=True)

        self._pub(f"{BASE_TOPIC}/availability", "offline", retain=True)
        await self.ble.disconnect()
        self.mqtt.loop_stop()
        self.mqtt.disconnect()

async def main():
    cfg = await load_or_commission_config()
    daemon = H3747MqttDaemon(cfg)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, daemon.stop_event.set)
        except NotImplementedError:
            pass
    await daemon.run()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
