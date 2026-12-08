"""Bounded, read-only acquisition of udev's recorded database and selected attributes.

No sysfs walk or implicit re-evaluation: this module reports the udev export format
that the installed backend actually supplies. It does not infer rule execution.
"""
import errno
import os
import re
import selectors
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_DATABASE_BYTES = 48 * 1024 * 1024
MAX_COMMAND_BYTES = 2 * 1024 * 1024


def timestamp():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


@dataclass
class Result:
    state: str
    records: list = field(default_factory=list)
    acquired: str = ""
    source: str = ""
    message: str = ""
    warnings: list = field(default_factory=list)
    version: str = "Not applicable"
    evidence: dict = field(default_factory=dict)


class CommandFailure(RuntimeError):
    """Nonzero command exit retaining the actual subprocess result."""
    def __init__(self, args, returncode, stdout, stderr):
        self.command = tuple(args)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        diagnostic = stderr.strip() or stdout[:300].strip() or "No error text"
        super().__init__(f"Exit {returncode}: {diagnostic}")


def _permission_failure(error):
    """Recognize established access-denial evidence, not arbitrary nonzero exits."""
    if isinstance(error, PermissionError):
        return True
    if isinstance(error, OSError) and error.errno in (errno.EACCES, errno.EPERM):
        return True
    if isinstance(error, CommandFailure):
        diagnostic = (error.stderr + "\n" + error.stdout[:300]).casefold()
        return any(pattern in diagnostic for pattern in (
            "permission denied", "operation not permitted", "access denied",
            "insufficient privileges", "not authorized", "not authorised"))
    return False


def run_bounded(args, timeout=12, max_bytes=MAX_COMMAND_BYTES):
    """Drain pipes incrementally; terminate on time/output limits, not truncate silently."""
    if not args or not shutil.which(args[0]):
        raise FileNotFoundError(f"Required tool unavailable: {args[0] if args else 'unknown'}")
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, close_fds=True)
    sel = selectors.DefaultSelector()
    out, err = bytearray(), bytearray()
    deadline = time.monotonic() + timeout
    try:
        for pipe, target in ((proc.stdout, out), (proc.stderr, err)):
            os.set_blocking(pipe.fileno(), False)
            sel.register(pipe, selectors.EVENT_READ, target)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"{' '.join(args[:2])} exceeded {timeout}s")
            for key, _ in sel.select(min(remaining, .25)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                key.data.extend(chunk)
                if len(out) + len(err) > max_bytes:
                    raise ValueError(f"Output exceeded {max_bytes} bytes; inventory not complete")
            if proc.poll() is not None and not sel.get_map():
                break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Command timed out")
        returncode = proc.wait(timeout=remaining)
    finally:
        sel.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        proc.stderr.close()
    # Never turn unknown source bytes into a replacement character while reporting
    # a complete database. Both streams are part of this operation's evidence.
    def decode_exact(data, stream):
        try:
            return data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            sample = bytes(data[max(0, exc.start - 8):min(len(data), exc.end + 8)])
            raise ValueError(
                f"Invalid UTF-8 in {stream} at byte {exc.start} "
                f"(surrounding source bytes, hex: {sample.hex()}); "
                "output not accepted as complete"
            ) from exc

    stdout = decode_exact(out, "stdout")
    stderr = decode_exact(err, "stderr")
    if returncode != 0:
        raise CommandFailure(args, returncode, stdout, stderr)
    return stdout


def backend_version():
    try:
        return run_bounded(["udevadm", "--version"], timeout=3, max_bytes=8192).strip() or "Not reported"
    except (OSError, RuntimeError, ValueError, TimeoutError):
        return "Unavailable"


def parse_database(text):
    """Parse record-framed `udevadm info --export-db` with explicit ambiguity.

    Preserve every original source field. Duplicated scalars and disagreement with
    reported equivalent E properties make a record partial; a contradictory
    normalized field is *not* presented as an authoritative winner.
    """
    rows, warnings = [], []
    records = re.split(r"\n[ \t]*\n", text.replace("\r\n", "\n"))
    scalar_keys = {"P": "devpath", "M": "kernel_name", "R": "kernel_number",
                   "J": "device_id", "N": "node", "U": "subsystem",
                   "T": "devtype", "D": "device_number_raw",
                   "L": "link_priority", "I": "network_interface_index",
                   "V": "attached_driver"}

    def normalized_node(value):
        if not value:
            return ""  # An explicitly empty source field is not '/dev/'.
        return os.path.normpath(value if value.startswith("/") else "/dev/" + value)

    for index, raw_record in enumerate(records, 1):
        if not raw_record.strip():
            continue
        fields = {"properties": {}, "symlinks": [], "tags": [], "current_tags": [],
                  "_raw": raw_record, "_fields": [], "_present_fields": [],
                  "_issues": [], "_ambiguous_fields": []}
        seen_scalars, ambiguous, repeated, repeated_properties, issues = {}, set(), set(), {}, []
        invalid = False
        for line in raw_record.splitlines():
            match = re.fullmatch(r"([A-Z]):(?: ?)(.*)", line)
            if match is None:
                invalid = True
                issues.append(f"Malformed source line: {line!r}")
                continue
            tag, value = match.groups()
            fields["_fields"].append((tag, value))
            if tag not in fields["_present_fields"]:
                fields["_present_fields"].append(tag)
            if tag in scalar_keys:
                if tag in seen_scalars:
                    invalid = True
                    repeated.add(tag)
                    issues.append(f"Duplicate scalar {tag} field (all occurrences retained in raw evidence)")
                    if value != seen_scalars[tag]:
                        ambiguous.add(tag)
                    continue
                seen_scalars[tag] = value
                fields[scalar_keys[tag]] = normalized_node(value) if tag == "N" else value
            elif tag == "E":
                if "=" not in value:
                    invalid = True
                    issues.append("Malformed E property (no = delimiter)")
                else:
                    key, val = value.split("=", 1)
                    if not key:
                        invalid = True
                        issues.append("Empty E property key")
                    elif key in fields["properties"]:
                        invalid = True
                        repeated_properties.setdefault(key, [fields["properties"][key]]).append(val)
                        issues.append(f"Repeated E property key: {key!r} (all occurrences retained)")
                    else:
                        fields["properties"][key] = val
            elif tag == "S":
                fields["symlinks"].append(normalized_node(value))
            elif tag == "G":
                fields["tags"].append(value)
            elif tag == "W":
                fields["current_tags"].append(value)
        # Repeated properties are separate source occurrences. If they disagree,
        # related normalized inventory values are not safely determinable.
        property_equivalents = {"DEVPATH": "P", "DEVNAME": "N",
                                "SUBSYSTEM": "U", "DEVTYPE": "T"}
        for key, values in repeated_properties.items():
            if len(set(values)) > 1 and key in property_equivalents:
                ambiguous.add(property_equivalents[key])
                issues.append(f"Contradictory repeated E:{key} values (raw values retained)")
        # Compare source fields to equivalent properties only where both exist.
        # P/DEVPATH and N/DEVNAME are paths; compare normalized paths rather than
        # flagging a relative N: entry that matches an absolute E: DEVNAME.
        props = fields["properties"]
        for tag, prop in (("P", "DEVPATH"), ("N", "DEVNAME"),
                          ("U", "SUBSYSTEM"), ("T", "DEVTYPE")):
            if tag not in seen_scalars or prop not in props:
                continue
            source_value, property_value = seen_scalars[tag], props[prop]
            if tag == "N":
                source_value = normalized_node(source_value)
                property_value = normalized_node(property_value)
            elif tag == "P":
                source_value = os.path.normpath(source_value) if source_value else ""
                property_value = os.path.normpath(property_value) if property_value else ""
            if source_value != property_value:
                ambiguous.add(tag)
                invalid = True
                issues.append(f"Contradictory {tag} / E:{prop} values (both retained in raw evidence)")
        if "P" not in seen_scalars or not seen_scalars["P"]:
            invalid = True
            issues.append("Missing or empty P device path")
        if invalid:
            fields["_partial"] = True
            fields["_issues"] = issues
            warnings.append(f"Record {index}: " + "; ".join(issues))
            if "P" not in seen_scalars or not seen_scalars["P"]:
                continue
        fields["_ambiguous_fields"] = sorted(ambiguous)
        fields["_repeated_fields"] = sorted(repeated)
        fields["_repeated_properties"] = sorted(repeated_properties)
        # Record distinct source values separately; never silently choose the first
        # contradictory scalar as the normalized inventory value.
        for tag in ambiguous:
            fields[scalar_keys[tag]] = "Not determinable"
        fields["subsystem"] = ("Not determinable" if "U" in ambiguous else
                               fields.get("subsystem", props.get("SUBSYSTEM", "Not reported")))
        fields["devtype"] = ("Not determinable" if "T" in ambiguous else
                             fields.get("devtype", props.get("DEVTYPE", "Not reported")))
        fields["devnode"] = ("Not determinable" if "N" in ambiguous else
                              fields.get("node", props.get("DEVNAME", "Not reported")))
        fields["device"] = ("Not determinable" if ("P" in ambiguous or "N" in ambiguous) else
                             props.get("DEVNAME", fields.get("node", fields["devpath"])))
        # V: is the exported database's attached-driver field. E: DRIVER is a
        # separate device property; disagreement is not proof of corruption.
        # Retain each original occurrence, including explicitly empty values.
        driver_properties = [value.split("=", 1)[1]
                             for tag, value in fields["_fields"]
                             if tag == "E" and value.startswith("DRIVER=")]
        if "V" in ambiguous:
            fields["driver"] = "Not determinable"
            fields["_driver_source"] = "V: attached driver (conflicting occurrences)"
        elif "V" in seen_scalars:
            attached = seen_scalars["V"]
            fields["driver"] = attached if attached != "" else "[Reported empty string]"
            fields["_driver_source"] = "V: attached driver"
        elif len(set(driver_properties)) > 1:
            fields["driver"] = "Not determinable"
            fields["_driver_source"] = "E: DRIVER property (conflicting occurrences)"
        elif driver_properties:
            value = driver_properties[0]
            fields["driver"] = value if value != "" else "[Reported empty string]"
            fields["_driver_source"] = "E: DRIVER property"
        else:
            fields["driver"] = "Not reported"
            fields["_driver_source"] = "Not reported"
        fields["_driver_property_occurrences"] = driver_properties
        # USEC_INITIALIZED is a reported monotonic microsecond timestamp, not
        # a wall-clock date or the network-interface index (I:).  Keep every
        # original occurrence, including 0, empty and contradictory values.
        initialization_values = [value.split("=", 1)[1]
                                 for tag, value in fields["_fields"]
                                 if tag == "E" and value.startswith("USEC_INITIALIZED=")]
        fields["_initialization_raw_values"] = initialization_values
        if not initialization_values:
            fields["initialized"] = "Not reported"
            fields["_initialization_interpretation"] = "Initialization timestamp not reported"
        elif len(initialization_values) != 1:
            fields["initialized"] = "Not determinable"
            fields["_initialization_interpretation"] = (
                "Multiple initialization timestamp occurrences; no unambiguous value")
        else:
            reported_timestamp = initialization_values[0]
            if reported_timestamp == "":
                fields["initialized"] = "Not determinable"
                fields["_initialization_interpretation"] = (
                    "Reported empty initialization timestamp; state not determinable")
            elif (re.fullmatch(r"[0-9]{1,20}", reported_timestamp) is None
                  or int(reported_timestamp) > (1 << 64) - 1):
                fields["initialized"] = "Not determinable"
                fields["_initialization_interpretation"] = (
                    "Invalid or out-of-range monotonic microsecond timestamp")
            elif int(reported_timestamp) == 0:
                fields["initialized"] = "Not determinable"
                fields["_initialization_interpretation"] = (
                    "Reported 0 microseconds; initialization cannot be inferred")
            else:
                fields["initialized"] = "Initialized (reported)"
                fields["_initialization_interpretation"] = (
                    "Positive reported monotonic microsecond timestamp since boot; "
                    "not a wall-clock timestamp or proof of current device health")
        fields["_filter_values"] = [fields["subsystem"]]
        rows.append(fields)
    return rows, warnings


def collect_database():
    stamp = timestamp()
    version = backend_version()
    try:
        text = run_bounded(["udevadm", "info", "--export-db"], timeout=22,
                           max_bytes=MAX_DATABASE_BYTES)
        records, warnings = parse_database(text)
        state = "Partial" if warnings else ("Collected" if records else "Empty")
        return Result(state, records, stamp, "udevadm info --export-db",
                      f"{len(records)} device records; {len(warnings)} parsing warning(s)",
                      warnings, version)
    except (OSError, RuntimeError, ValueError, TimeoutError) as e:
        state = ("Unavailable" if isinstance(e, FileNotFoundError) else
                 "Restricted" if _permission_failure(e) else "Error")
        return Result(state, [], stamp, "udevadm info --export-db", str(e), [], version)


def property_records(snapshot):
    rows = []
    for device in snapshot.records:
        # The exported database is an entry stream: retain distinct occurrences
        # instead of silently collapsing duplicate E keys in the Properties view.
        for tag, raw_value in device["_fields"]:
            if tag != "E" or "=" not in raw_value:
                continue
            key, value = raw_value.split("=", 1)
            if not key:
                continue
            rows.append({"device": device["devpath"], "property": key,
                         "value": value, "subsystem": device["subsystem"],
                         "_filter_values": [key], "_owner": device})
    return Result(snapshot.state if rows or snapshot.state != "Collected" else "Empty", rows,
                  snapshot.acquired, snapshot.source, snapshot.message,
                  list(snapshot.warnings), snapshot.version)


def verify_link(link, node):
    """Verify registered-link filesystem evidence independently of DEVNAME.

    Returns (status, evidence, attempted_at, raw_symlink_target). No match is
    asserted without both filesystem identities; racing observations remain
    unverifiable rather than being silently treated as a historical fact.
    """
    import stat
    checked = timestamp()
    raw_target = "Not examined"
    try:
        info = os.lstat(link)
    except FileNotFoundError:
        return "Missing", "Registered link does not exist at inspection time", checked, "Not applicable"
    except PermissionError:
        return "Restricted", "Permission denied examining registered link", checked, raw_target
    except OSError as exc:
        return "Unverifiable", f"Cannot examine registered link: {exc}", checked, raw_target
    if not stat.S_ISLNK(info.st_mode):
        return ("Points elsewhere", "Registered link path exists but is not a symbolic link",
                checked, "Not applicable (not a symlink)")
    try:
        raw_target = os.readlink(link)
        target = os.stat(link)
    except FileNotFoundError:
        return "Unverifiable", (f"Symlink is dangling or changed during verification; "
                                f"observed target: {raw_target}"), checked, raw_target
    except PermissionError:
        return "Restricted", (f"Permission denied resolving symbolic link; "
                              f"observed target: {raw_target}"), checked, raw_target
    except OSError as exc:
        return "Unverifiable", f"Cannot resolve symlink: {exc}", checked, raw_target

    # Verify that the symlink was not replaced or retargeted during inspection.
    try:
        observed = os.lstat(link)
        if ((info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns) !=
                (observed.st_dev, observed.st_ino, observed.st_mtime_ns, observed.st_ctime_ns)
                or os.readlink(link) != raw_target):
            return "Unverifiable", "Symlink changed during inspection", checked, raw_target
    except (OSError, RuntimeError) as exc:
        return "Unverifiable", f"Symlink changed or became inaccessible: {exc}", checked, raw_target

    if node in (None, "", "Not reported", "Not determinable"):
        return ("Unverifiable", f"Symlink examined; target: {raw_target}; "
                "recorded device node not available for comparison", checked, raw_target)
    try:
        device = os.stat(node)
    except FileNotFoundError:
        return ("Unverifiable", f"Symlink target: {raw_target}; "
                f"recorded device node absent at inspection time: {node}", checked, raw_target)
    except PermissionError:
        return ("Restricted", f"Symlink target: {raw_target}; "
                f"permission denied examining recorded device node: {node}", checked, raw_target)
    except OSError as exc:
        return "Unverifiable", f"Recorded device node could not be examined: {exc}", checked, raw_target
    same = (target.st_dev, target.st_ino) == (device.st_dev, device.st_ino)
    return ("Matches recorded device" if same else "Points elsewhere",
            f"Observed symlink target: {raw_target}; filesystem identities "
            + ("match" if same else "differ") + " at inspection time",
            checked, raw_target)


def link_records(snapshot):
    rows = []
    for owner in snapshot.records:
        for link in owner["symlinks"]:
            if not link:  # Explicit empty S entry is not a filesystem path.
                continue
            verification, evidence, verified_at, actual_target = verify_link(link, owner["devnode"])
            rows.append({"link": link, "device_node": owner["devnode"],
                         "device": owner["devpath"], "verification": verification,
                         "verification_evidence": evidence, "verified_at": verified_at,
                         "actual_target": actual_target,
                         "link_priority": owner.get("link_priority", "Not reported"),
                         "_filter_values": [verification], "_owner": owner})
    return Result(snapshot.state if rows or snapshot.state != "Collected" else "Empty", rows,
                  snapshot.acquired, snapshot.source + " + filesystem verification",
                  snapshot.message, list(snapshot.warnings), snapshot.version)


def read_attributes(devpath):
    if not devpath.startswith("/devices/") and devpath != "/devices":
        raise ValueError("Selected record did not report a supported /devices sysfs path")
    return run_bounded(["udevadm", "info", "--attribute-walk", "--path=" + devpath],
                       timeout=12, max_bytes=MAX_COMMAND_BYTES)
