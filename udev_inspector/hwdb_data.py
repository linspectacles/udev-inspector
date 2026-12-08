"""Independent read-only hardware DB source and compiled-file evidence."""
import os
import stat
from pathlib import Path
from .udev_data import Result, timestamp, run_bounded
from .rules_data import HWDB_DIRS, collect_file_inventory, stamp_of

COMPILED_LOCATIONS = ("/etc/udev/hwdb.bin", "/usr/lib/udev/hwdb.bin",
                      "/usr/local/lib/udev/hwdb.bin", "/lib/udev/hwdb.bin")


def compiled_database():
    """Independently inspect standard compiled locations, without parsing hwdb.bin.

    Only a proved absent path is Empty. A present dangling symlink or denied
    path is recorded as a limitation, never silently counted as absent.
    """
    stamp = timestamp()
    found, observations, warnings, seen = [], [], [], {}
    for location in COMPILED_LOCATIONS:
        p = Path(location)
        observation = {"path": location}
        observations.append(observation)
        try:
            link_info = p.lstat()
        except FileNotFoundError:
            observation["state"] = "Absent (examined)"
            continue
        except PermissionError as exc:
            observation.update(state="Restricted", diagnostic=str(exc))
            warnings.append(f"Permission denied inspecting compiled HWDB {location}: {exc}")
            continue
        except OSError as exc:
            observation.update(state="Error", diagnostic=str(exc))
            warnings.append(f"Cannot inspect compiled HWDB {location}: {exc}")
            continue
        try:
            # lstat proves a symlink is present even if its target is unavailable.
            target_info = p.stat()
            if not stat.S_ISREG(target_info.st_mode):
                observation.update(state="Error", diagnostic="Present path is not a regular file")
                warnings.append(f"Compiled HWDB location is not a regular file: {location}")
                continue
            key = (target_info.st_dev, target_info.st_ino)
            if key in seen:
                found[seen[key]]["observed_aliases"].append(location)
                observation.update(state="Alias", same_file_as=found[seen[key]]["path"])
                continue
            # Successful open demonstrates ordinary-user readability, not that the
            # file is internally valid or currently used by systemd-udevd.
            with p.open("rb") as stream:
                opened_info = os.fstat(stream.fileno())
                stream.read(1)
            if (opened_info.st_dev, opened_info.st_ino) != key:
                raise ValueError("Compiled database path changed between stat and open")
            record = {"path": location, "size": opened_info.st_size,
                      "modified": stamp_of(opened_info.st_mtime),
                      "readable": "Yes (file opened; contents not validated)",
                      "observed_aliases": [location],
                      "symlink_target": (p.readlink().as_posix()
                                         if stat.S_ISLNK(link_info.st_mode) else "Not applicable")}
            seen[key] = len(found)
            found.append(record)
            observation["state"] = "Readable"
        except PermissionError as exc:
            observation.update(state="Restricted", diagnostic=str(exc))
            warnings.append(f"Permission denied reading compiled HWDB {location}: {exc}")
        except FileNotFoundError as exc:
            observation.update(state="Error", diagnostic="Present link/file target vanished or is dangling")
            warnings.append(f"Compiled HWDB path exists but target is missing or changed {location}: {exc}")
        except (OSError, ValueError, RuntimeError) as exc:
            observation.update(state="Error", diagnostic=str(exc))
            warnings.append(f"Cannot read compiled HWDB {location}: {exc}")

    bad = [o for o in observations if o.get("state") in ("Restricted", "Error")]
    if bad:
        state = ("Partial" if found else
                 "Error" if any(o["state"] == "Error" for o in bad) else "Restricted")
    else:
        state = "Collected" if found else "Empty"
    return Result(state, found, stamp,
                  "Standard compiled hwdb.bin filesystem paths (read-only metadata/open)",
                  f"{len(found)} distinct readable compiled file(s); "
                  f"{sum(o.get('state') == 'Absent (examined)' for o in observations)} "
                  f"confirmed absent path(s); {len(bad)} restricted/failed path(s). "
                  "Readable does not establish valid contents, active use or synchronization.",
                  warnings, evidence={"locations": observations})


def _combined_state(source_state, compiled_state):
    """Preserve successful source evidence even when the other component fails."""
    good = {"Collected", "Empty"}
    if source_state in good and compiled_state in good:
        return "Collected" if source_state == "Collected" else "Empty"
    if source_state in good or compiled_state in good:
        return "Partial"
    if source_state == "Partial" or compiled_state == "Partial":
        return "Partial"
    # Neither component supplied conclusive evidence.
    if "Error" in (source_state, compiled_state):
        return "Error"
    if "Restricted" in (source_state, compiled_state):
        return "Restricted"
    return "Unavailable"


def collect_hwdb():
    sources = collect_file_inventory(HWDB_DIRS, ".hwdb", "hwdb.d source files (filesystem only)")
    compiled = compiled_database()
    sources.evidence["source_files_state"] = sources.state
    sources.evidence["compiled"] = compiled
    for row in sources.records:
        if row["on_disk_status"] != "Effective on disk":
            row["source_excerpt"] = ("Not collected (source precedence undetermined)"
                                     if row["on_disk_status"] == "Not determinable on disk"
                                     else "Not applicable (shadowed or masked)")
            continue
        path = Path(row["full_path"])
        try:
            with path.open("rb") as stream:
                data = stream.read(4096)
            content = data.decode("utf-8", "replace")
            if "\ufffd" in content:
                sources.warnings.append(f"Undecodable text in {path} (replacement characters used)")
            row["source_excerpt"] = content[:3000]
            row["source_excerpt_truncated"] = len(content) > 3000 or row["size"] > len(data)
        except (OSError, ValueError) as exc:
            row["source_excerpt"] = "Unavailable: " + str(exc)
            sources.warnings.append(f"HWDB source read limited or failed for {path}: {exc}")
    # Respect the existing source inventory's warnings and partial provenance.
    source_state = sources.evidence["source_files_state"]
    if sources.warnings and source_state in ("Collected", "Empty"):
        source_state = "Partial"
    sources.evidence["source_files_state"] = source_state
    sources.state = _combined_state(source_state, compiled.state)
    for problem in compiled.warnings:
        sources.warnings.append("Compiled HWDB: " + problem)
    sources.message += (f" HWDB source files: {source_state} "
                        f"({len(sources.records)} observed); "
                        f"compiled database: {compiled.state} "
                        f"({len(compiled.records)} distinct readable file(s)). "
                        "File readability does not establish daemon use, data validity or synchronization.")
    return sources


def query_hwdb(modalias):
    modalias = str(modalias)
    if not modalias or len(modalias) > 4096 or "\x00" in modalias or "\n" in modalias:
        raise ValueError("Provide one valid modalias (1–4096 characters; no newline or NUL)")
    return run_bounded(["systemd-hwdb", "query", modalias], timeout=12, max_bytes=2*1024*1024)
