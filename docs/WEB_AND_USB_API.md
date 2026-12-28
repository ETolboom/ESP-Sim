# Web UI, HTTP API & USB Serial/JTAG Protocol

`ESP-Sim-RS` exposes the existing HTTP web panel and JSON API as its primary interface, plus an optional feature-gated (`usb-control`) JSON-Lines bridge over USB Serial/JTAG. Both transports share a single command router (`espsim-protocol` + `firmware/src/router.rs`).

---

## Web Pages

All HTML pages are gzip-compressed at build time, served with `ETag` (derived from `app_elf_sha256`), and answer `304 Not Modified` on matching `If-None-Match`. `/` and `/pump` fetch `GET /capabilities` on load and hide controls not compiled into the active firmware.

| Page | Description | Aliases |
|---|---|---|
| `/` | Home overview (active pump & CGM status, firmware info, pod comms counters) | |
| `/cgm` | CGM selector, sensor configuration (G6, G7, CareSens Air), glucose source | `/g7` → `/cgm` |
| `/pump` | Pump selector and Omnipod / YpsoPump / Medtrum / Tandem controls | `/pod`, `/medtrum` → `/pump` |
| `/settings` | Wi-Fi, clock, memory/PSRAM, firmware version, and reboot | |
| `/setup` | Captive portal Wi-Fi setup or dismiss sheet | |

---

## HTTP JSON API

| Endpoint | Method | Purpose |
|---|---|---|
| `/capabilities` | `GET` | Compiled-in chip, pumps, CGMs, `virtual_person`, `display`, `usb_control`, `air_replay`, `firmware_version` |
| `/status`, `/command` | `GET`, `POST` | Omnipod DASH / O5 status and commands (`changeReservoir`, `setActiveTime`, `setAlerts`, `setFault`, `crashNextCommand`, `resetPod`) |
| `/ypso` | `GET`, `POST` | YpsoPump status/commands and `pumpSelect` switcher |
| `/patch`, `/patch/log` | `GET`, `POST` | Medtrum Nano status/commands and record log (`?before=N&max=M`) |
| `/tandem` | `GET`, `POST` | Tandem Mobi status and commands (`tandemPairingCode`, `tandemPairingState`, `tandemForget`, `tandemNew`, `tandemReservoir`, `tandemBattery`, `tandemBasalCycle`, `tandemRaise`, `tandemCartridgeInsert`, `tandemFillButton`) |
| `/cgm/status`, `/cgm/command` | `GET`, `POST` | Dexcom G6/G7, virtual person, and CareSens Air status/commands (also aliased at `/g7/*`) |
| `/settings/status` | `GET` | Wi-Fi/AP state, IP, clock, TZ, firmware metadata, active pump, internal SRAM & PSRAM stats |
| `/settings/wifi`, `/wifi` | `POST` | Save `{"ssid": "...", "password": "..."}` (empty clears) and reboot |
| `/settings/forget` | `POST` | Clear saved Wi-Fi credentials and reboot |
| `/settings/reboot` | `POST` | Flush Medtrum state and reboot |
| `/settings/pump` | `POST` | Same as `POST /ypso` (including `pumpSelect`) |
| `/tz` | `GET`, `POST` | Read or update POSIX `TZ` string (stored in NVS; YpsoPump clock follows) |
| `/ypsohistory` | `GET` | YpsoPump event log (newest first, plain text) |
| `/log` | `GET` | Circular RAM log (`?since=N`; `X-Log-Next` header gives next offset) |
| `/ota` | `POST` | Upload raw `.bin` firmware image to inactive OTA slot (auto-rolls back if not up for 60 s) |

### Over-the-air updates & remote log

Once the board is on a trusted network:

```bash
# Read board log
curl -sS "http://<board-ip>/log?since=0"

# Upload firmware image (must be the raw .bin produced by espflash save-image)
espflash save-image --chip esp32s3 \
  firmware/target/xtensa-esp32s3-espidf/release/espsim-firmware \
  /tmp/espsim-s3.bin
curl -X POST --data-binary @/tmp/espsim-s3.bin "http://<board-ip>/ota"
```

You can also use `cargo run -p espsim-config -- ota <board-ip>` or `tools/remote.sh`.

> Anyone on the same network can read `/log` and upload `/ota`; keep the board on a trusted network.

---

## Captive Portal & Wi-Fi Fallback

- **No saved Wi-Fi** → starts SoftAP `ESP-Sim-Pod-XXXX` (password `esp-sim-pod`, configurable via `ESPSIM_AP_PASSWORD`) at `http://192.168.4.1/`.
- **Saved network unreachable for 60 s** (`ESPSIM_WIFI_JOIN_TIMEOUT`) → falls back to SoftAP and retries the saved network every 2 minutes (for up to 20 s) when no clients are attached to the AP.
- **Captive DNS** (UDP port 53) runs while SoftAP is active and answers every `A` query with `192.168.4.1`.
- **OS probes** (handled by `crates/espsim-core/src/portal.rs`, wildcard `/*` registered last):
  - Before dismissal: Apple `/hotspot-detect.html` serves `/setup`; Android `/generate_204`/`/gen_204`, Windows `/connecttest.txt`/`/ncsi.txt`, `/fwlink`, and `/` redirect (`302`) to `/setup`.
  - Dismissal (`POST /setup/dismiss` or valid `POST /setup/wifi`) sets `setup=done; Path=/; Max-Age=604800`.
  - After dismissal or STA join: OS probes get their expected success responses (`Success`, `204`, `Microsoft Connect Test`, `Microsoft NCSI`), `/` serves the panel, and unknown paths return `404`.

---

## USB Serial/JTAG JSON-Lines (`usb-control`)

When built with `--features usb-control` (enabled by default), the board speaks newline-delimited JSON over its built-in USB Serial/JTAG port (`115200 8N1`). Normal log output stays plain text until a host sends `hello`, after which log lines are wrapped as `{"ev":"log","line":"..."}`.

### Example session

```json
{"id":1,"cmd":"hello"}
{"id":2,"cmd":"capabilities"}
{"id":3,"cmd":"wifi.set","params":{"ssid":"MyNetwork","password":"MyPassword"}}
{"id":4,"cmd":"settings.status"}
```

Each request echoes its `id`:

```json
{"id":2,"ok":true,"data":{"chip":"esp32-s3","pumps":["dash","omnipod5","ypsopump","medtrum","tandem"],"cgms":["dexcom","caresens-air"],"virtual_person":true,"display":false,"usb_control":true,"air_replay":false,"firmware_version":"0.1.0"}}
```

### Supported USB commands

`hello`, `capabilities`, `status` / `pod.status`, `pod.command`, `ypso.status`, `ypso.command`, `patch.status`, `patch.command`, `patch.log`, `tandem.status`, `tandem.command`, `cgm.status`, `cgm.command`, `settings.status`, `settings.wifi` / `wifi.set`, `settings.forget` / `forget`, `settings.reboot` / `reboot`, `settings.pump`, `tz.get`, `tz.set`, `log`.
