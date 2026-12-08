# Udev Inspector

**Expose. Explore. Explain.**

Udev Inspector is a read-only Linux inspector for recorded **udev** device state, properties, symlinks, rules, hardware database sources, configuration and deliberately captured processed udev events.

Current release: **0.0.6**

Repository: <https://github.com/linspectacles/udev-inspector>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/udev-inspector.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/udev-inspector.png"
      alt="Udev Inspector screenshot"
      width="900"
    >
  </a>
</p>

## Overview

Udev Inspector answers: **Which devices does udev currently know about, what properties and links has it recorded, what userspace rules/configuration are on disk, and which processed events are actually captured?**

The inspector explicitly separates acquired udev-database state, the state of source files on disk, compiled hardware-database lookups and a user-started event stream. None of these independently proves how a past rule ran or which daemon configuration is effective right now.

## Highlights

- **Devices** — device records from `udevadm info --export-db`; device path, subsystem, devtype, devnode where reported, driver where reported, initialisation fields, tags and exact properties. **Attributes...** inspects selected device and parent sysfs attributes using `udevadm info --attribute-walk` only when requested.
- **Properties** — global inventory of recorded device property entries; preserves exact keys, values (including `0` and empty strings) and owning device paths.
- **Device Links** — udev-registered symlinks plus **separately timed filesystem verification**: match, missing, points elsewhere, restricted or unverifiable. A registered link is not automatically asserted to exist.
- **Rules Files** — `.rules` files in established directories, including on-disk precedence, shadowing and `/dev/null` masking. This is **not** a report of the daemon's current loaded rules.
- **Rule Statements** — raw logical rule lines from on-disk effective rules, with original source line numbers; no automatic `udevadm test`, rule execution or historical-match inference.
- **Hardware Database** — `.hwdb` source files and on-disk precedence, with separately reported compiled-database availability. **Query Hardware Database...** invokes `systemd-hwdb query` for a supplied modalias only when requested.
- **Configuration** — reported settings from available `udev.conf` and `udev.conf.d` files. No guessed effective daemon values.
- **Udev Events** — `udevadm monitor --udev --property` only after **Start Monitoring**. **Stop Monitoring**, switching views, hiding or closing the applet stops capture. No kernel uevent stream or tracing is silently added.

Every view has its own counter, search and appropriate filter. The current visible row and **Metadata Details** remain synchronised after filtering, sorting and switching views. Previously uncollected views are lazy, rather than scanned merely for an export.

## Data sources and acquisition

- Udev database: `udevadm info --export-db` (a single snapshot shared across Devices, Properties and Device Links). A refresh invalidates the other related cached views rather than presenting them as current.
- Selected sysfs attributes: `udevadm info --attribute-walk --path=<reported path>`.
- On-disk `.rules` files: `/etc/udev/rules.d`, `/run/udev/rules.d`, `/usr/local/lib/udev/rules.d`, `/usr/lib/udev/rules.d` (compatibility-directory aliases deduplicated).
- Hardware database source files: the corresponding `/etc`, `/run`, `/usr/local/lib` and `/usr/lib` `udev/hwdb.d` directories. Compiled database files are examined separately; queries use `systemd-hwdb` only by explicit request.
- Udev configuration: available `udev.conf` and `udev.conf.d` files from supported system locations.
- Events: processed udev monitor stream `udevadm monitor --udev --property`, not raw kernel uevents.

## Interface

Udev Inspector uses the LinSpectacles inventory and Metadata Details interface, with independent view filtering and synchronised selection.

**Options...** has exactly four tabs: **Appearance**, **Sources**, **Export** and **About**. Export supports **Plain Text** (default), **CSV**, **JSON** and **Markdown**. Multi-view exports use only previously acquired datasets and include acquisition states, timestamps and capture losses rather than silently scanning unvisited views.

## Read-only and scope boundaries

The applet runs as an ordinary user, uses no privileged helper, `sudo`, `pkexec`, shell, daemon restart, mutation, trigger or rule re-evaluation. Missing commands and denied or unreadable resources are reported as limitations. Snapshot acquisition uses bounded output and execution times; incomplete or malformed data is marked **Partial** or **Error**, never disguised as a complete inventory. The event buffer is bounded to **2,000 events** and reports discarded or evicted items. No resident monitor is started at launch.

**Data truthfulness:** an actual reported `0` remains zero. Unreported fields remain **Not reported**; a valid empty inventory is different from **Not collected**, **Unavailable**, **Partial**, or **Error**. On-disk files are not historical evidence of rule execution or daemon reloads, and a hardware-database source file is not proof that the compiled database is up to date.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show or hide Metadata Details | `F3` |
| Switch Horizontal/Vertical details layout | `Ctrl+L` |
| Refresh current snapshot view (does not start event capture) | `Shift+F5` |
| Open Options | `Ctrl+/` |

## Running from source

Requirements: **Linux**, **Python 3**, **PyQt6**, and installed `udevadm` for device acquisition/event monitoring. `systemd-hwdb` is used only for an explicitly requested hardware-database query.

The standalone launcher imports the `linspectacles_udev_inspector` package. If your extracted source folder has a different name (for example, `udev-inspector-main` after downloading from GitHub), rename it to `linspectacles_udev_inspector` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_udev_inspector/standalone.py
```

No root execution is required or requested. Distribution-specific paths and tool availability may limit individual views.

## LinSpectacles Hub

The applet runs independently and can also be installed through **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**. In the Hub open **Configuration... → Applets** and add the applet ZIP for user/portable installation, then enable the discovered applet. System-managed installs are discovered from the system applet store and handled by the package manager. Installing this applet does not require modifying the other inspectors.

## Source layout and LinSpectacles integration

```text
linspectacles_udev_inspector/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── udev_inspector/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── event_monitor.py
    ├── hwdb_data.py
    ├── icon.png
    ├── rules_data.py
    └── udev_data.py
```

`applet.json` provides the Hub ID, metadata and `create_applet()` entrypoint. `standalone.py` launches the same applet independently. 

## Configuration

Udev Inspector saves the selected view, per-view column widths, visibility and sorting, and Metadata Details visibility and layout. Acquired evidence is not persisted as an active snapshot.

## Scope

This inspector covers **udev userspace device management**, not hardware-bus topology, kernel modules, block-device mappings, raw kernel uevents or general tracing. These domains remain with their corresponding LinSpectacles inspectors.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/udev-inspector>
- Issues: <https://github.com/linspectacles/udev-inspector/issues>

<p align="center">
  <a href="https://github.com/linspectacles/udev-inspector">
    <img src="udev_inspector/icon.png" alt="Udev Inspector" width="256">
  </a>
</p>
