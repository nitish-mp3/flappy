# Flappy KNX

A KNX service that runs as a Home Assistant add-on, so it keeps running while Home Assistant Core restarts or updates. (A host reboot or power cut stops it too; it takes over again on boot.)

It does three things:

1. **Keeps clients connected to the bus.** Anything that speaks KNXnet/IP tunnelling connects to Flappy's one stable address. Flappy uses the highest-priority interface that answers and switches when it fails.
2. **Creates Home Assistant entities itself** (optional), from an ETS project, over MQTT. Home Assistant's KNX integration is then not needed.
3. **Shows what is happening on the bus**: searchable telegram history, live value per group address, delays, missing replies, loops and overload.

## Layout

| Path | Contents |
| --- | --- |
| `flappy/manager` | Supervises the other processes, health checks, failover, configuration, discovery |
| `flappy/proxy` | The KNXnet/IP tunnel server and backend connections |
| `flappy/engine` | KNX to MQTT entity engine (xknx) |
| `flappy/monitor` | Traffic analysis and telegram history |
| `flappy/ets` | ETS project import |
| `flappy/usb`, `flappy/knxip` | USB HID bridge, protocol frames and KNX IP Secure |
| `flappy/web`, `www` | Ingress API and UI |

## Configuration

Everything is set in the ingress UI and stored atomically in `/data/flappy.json`. If that file is damaged or invalid, Flappy runs on the last configuration that worked and says so in Events. Stored KNX Secure passwords are never returned to the browser; leave a password field empty to keep it.

**Upgrading from 4.x:** the old shell manager is removed. The old `primary_*`, `backup_*`, `knxd_*` and USB options are imported into the ordered interface list and run by the new manager as soon as the add-on starts. Check the order under Interfaces after upgrading. To roll back, restore the add-on from the Home Assistant backup taken before the update.

## Using Flappy only to import ETS

Entities can be created inside Home Assistant's own KNX integration (2026.12 or newer is what this was checked against). No interface, engine or MQTT is needed in Flappy.

1. Set up the KNX integration in Home Assistant.
2. Entities: import the `.knxproj`, review, then **Create in KNX integration**. It shows what it will create before doing anything.

They are then normal UI entities of the KNX integration. Flappy creates each one once and never changes it again, so edits made there are safe. Importing a newer project and creating again adds only new entities; addresses already used by a KNX entity are skipped, and ones you deleted are not brought back unless you ask. An entity handed over this way is no longer published by Flappy's engine.

## Using Flappy instead of the KNX integration

Needs an MQTT broker add-on (for example Mosquitto) and Home Assistant's MQTT integration.

1. Settings: turn on **Create entities in Home Assistant**, save, restart.
2. Entities: **Import ETS project** (`.knxproj`), or add entities by hand.
3. Review entities marked uncertain and the **Not mapped** list. ETS does not record what an address is for, so types are inferred from functions, names and datapoint types. Your edits survive later imports.
4. Remove the KNX integration's configuration for the same devices, so two systems do not control them.

All ETS address styles (three-level, two-level, free) are imported and shown as three-level.

Supported types: light (on/off, brightness), switch, cover, climate (temperatures and setpoint), sensor, binary sensor.

MQTT topics for automations:

| Topic | Payload |
| --- | --- |
| `flappy/telegram` | Published for every bus write: `{"address","source","raw"}`. Use it for keypad presses. |
| `flappy/send` | Write any address: `{"address":"1/2/3","value":21.5,"dpt":"9.001"}` |
| `flappy/read` | A group address such as `1/2/3`, to request its value |
| `flappy/status` | `online` / `offline` |

Commands sent while the bus is down are dropped and counted, not replayed later.

**Not supported yet** (the KNX integration has these): KNX Data Secure, exposing Home Assistant states or time/date to the bus, answering group reads, scene, button, fan, weather and other platforms.

## Rules

Rules run inside the add-on, next to the bus: when a write arrives on an address (optionally only with a given value, from a given device), and the conditions match, send telegrams, at once or after a delay, including toggle. They need the engine turned on, but neither MQTT nor Home Assistant, so they keep working while Core restarts.

- They react to telegrams from the bus and from other clients, not to Flappy's own sends.
- Firing again restarts the rule's delayed actions. Delayed actions are dropped on restart or bus loss, never run late.
- A rule that fires more than 10 times in 10 seconds is paused for 60 seconds.
- A direct button-to-actuator link belongs in ETS, which is faster than any software.

## First start

Install and start the add-on. On a fresh install it searches the network and USB and adds every KNX interface it finds, lowest IP address first; change the order under Interfaces. It keeps looking every minute until it finds one, and never changes a configuration you have saved. KNX IP Secure passwords still have to be typed in.

## Standalone: no Home Assistant integration needed

Open **Control**. Three steps are listed until they are done: an interface (found automatically on a fresh install), your devices (import the `.knxproj`, or add group addresses by hand) and control switched on. Then rooms and devices are operated straight from Flappy, with live state: on/off, dimming, blinds, target temperature and sensor values. No MQTT broker and no KNX integration.

To also have them in Home Assistant, install the Mosquitto broker and choose **Also show in Home Assistant**.

Without an ETS project, click any address under **Group addresses** to name it, set what its value means, or turn it into a device. Devices still have to be commissioned (their group addresses assigned) with ETS beforehand.

## Using the web page

- Entity, rule, interface and settings changes confirm on screen. Removing an interface, deleting a rule and switching entities off offer **Undo**.
- Interface and settings changes wait for **Save**, then **Restart Flappy**. Entities and rules apply at once.
- Keys: `/` search, `Ctrl+S` save, `Space` pause telegrams, `↑` `↓` `Enter` move through and open rows, `Esc` close, `?` list them.

## When something breaks

| Failure | What Flappy does |
| --- | --- |
| A process crashes or stops responding | The manager restarts it, with back-off |
| Configuration, entities or rules file damaged | Uses the previous good copy; a damaged file never empties Home Assistant |
| A bad or wrong ETS file | The import is refused and nothing changes; **Undo last import** restores the one before |
| History or event database damaged | Renames it to `.damaged` and starts a new one |
| MQTT broker gone, or its password changed | Keeps retrying and re-reads the broker settings |
| KNX interface gone | Switches to the next one |

## Failover

Each interface is checked every second by default, marked down after two failures and up after two successes. Automatic failback waits for the configured delay and at least 3 seconds of stability. The client's tunnel is kept while the backend is replaced where possible. Detection and negotiation take time, so zero telegram loss is not guaranteed. A fallback interface on another line only helps if the line couplers pass group telegrams.

The manager restarts the proxy or engine if its process dies or stops updating its status.

## Monitoring

- **Telegrams:** filter by address, `1/2/*`, ETS name, source device, type and time; pin watched addresses; pause.
- **Group addresses:** one row per address with its latest value.
- **Bus health:** confirmation and reply times, missing status replies, repeats, duplicates, loops, overload.
- **Download diagnostics:** one JSON file for support, without passwords.

History keeps the newest 2,000,000 telegrams (environment variable `TELEGRAM_HISTORY`). Flappy only sees traffic that crosses it or reaches an interface set to listen. A keypad that drives an actuator directly on the bus is not delayed or changed by Flappy; it can only be observed.

A loop is 10 identical telegrams within 2 seconds. Alerts are always raised; dropping the copies is off by default (Settings).

## Testing

From this directory, with `requirements.txt` installed:

```sh
python -m unittest discover -s tests -v
```

The tests include an end-to-end run of the engine through the proxy against a simulated gateway. Still to be validated on target hardware before production: the Docker image build, a real Home Assistant and MQTT broker, KNX IP and USB interfaces, Secure gateways, real ETS projects and multi-interface failover.
