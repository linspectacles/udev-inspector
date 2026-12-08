"""Guarded, ordinary-user inspection of on-disk udev rules and config.

Never equate filesystem precedence with the daemon's currently loaded state.
"""
from collections import defaultdict
from pathlib import Path
import os
import re
import stat as stat_module
from .udev_data import Result, timestamp

RULE_DIRS = ("/etc/udev/rules.d", "/run/udev/rules.d", "/usr/local/lib/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d")
HWDB_DIRS = ("/etc/udev/hwdb.d", "/run/udev/hwdb.d", "/usr/local/lib/udev/hwdb.d", "/usr/lib/udev/hwdb.d", "/lib/udev/hwdb.d")
CONFIG_DIRS = ("/etc/udev/udev.conf.d", "/run/udev/udev.conf.d", "/usr/local/lib/udev/udev.conf.d", "/usr/lib/udev/udev.conf.d", "/lib/udev/udev.conf.d")
CONFIG_FILES = ("/etc/udev/udev.conf", "/run/udev/udev.conf", "/usr/local/lib/udev/udev.conf", "/usr/lib/udev/udev.conf")
MAX_FILE = 2 * 1024 * 1024
MAX_SOURCE_TOTAL = 32 * 1024 * 1024
MAX_DIRECTORY_ENTRIES = 50000  # includes nonmatching filenames, across directories
MAX_INVENTORY_FILES = 20000     # retained source-file candidates
MAX_DIRECTORY_NAME_BYTES = 16 * 1024 * 1024  # bounded entry-name memory
MAX_CONFIG_SETTINGS = 50000
MAX_RULE_STATEMENTS = 50000
MAX_SCAN_WARNINGS = 200


class ScanWarnings(list):
    """Bound individually-sized diagnostics with a visible suppressed count."""
    def __init__(self, values=()):
        super().__init__()
        self.suppressed = 0
        for value in values:
            self.append(value)

    def append(self, value):
        if len(self) < MAX_SCAN_WARNINGS:
            super().append(str(value)[:700])
        else:
            self.suppressed += 1

    def finish(self):
        if self.suppressed:
            super().append(f"{self.suppressed} additional source diagnostics suppressed "
                           f"(retained limit {MAX_SCAN_WARNINGS})")


class EntryBudget:
    """One bounded work budget shared by every directory in an acquisition."""
    def __init__(self):
        self.seen = 0
        self.names_bytes = 0
        self.retained = 0

    def entries(self, directory):
        """Return deterministically ordered bounded entries and completeness.

        No call to list(directory.iterdir()) or unbounded scandir materialization.
        Every entry, including one without the wanted extension, consumes budget.
        """
        found = []
        with os.scandir(directory) as listing:
            for entry in listing:
                byte_count = len(os.fsencode(entry.name)) + len(os.fsencode(str(directory)))
                if (self.seen >= MAX_DIRECTORY_ENTRIES or
                        self.names_bytes + byte_count > MAX_DIRECTORY_NAME_BYTES):
                    return sorted(found, key=lambda path: path.name), False
                self.seen += 1
                self.names_bytes += byte_count
                found.append(Path(entry.path))
        return sorted(found, key=lambda path: path.name), True

    def retain(self):
        if self.retained >= MAX_INVENTORY_FILES:
            return False
        self.retained += 1
        return True




def _read_limited(path, max_size):
    """Read no more than max_size + 1 bytes, even if the file grows after stat."""
    with Path(path).open("rb") as stream:
        data = stream.read(max_size + 1)
    if len(data) > max_size:
        raise ValueError(f"Source exceeds {max_size} byte limit: {path}")
    return data


def _checked_directories_with_priority(paths, warnings):
    """Return known directories AND uncertain priorities without renumbering.

    A missing directory is confirmed absent. An inaccessible, dangling, or
    unenumerable directory could contain a higher-priority matching filename.
    Realpath aliases are visited once at their earliest (highest) priority.
    """
    observed, uncertain, seen = [], set(), set()
    for priority, name in enumerate(paths):
        folder = Path(name)
        try:
            folder.lstat()
        except FileNotFoundError:
            continue  # Checked absent; not an unknown override.
        except OSError as exc:
            warnings.append(f"Cannot inspect source directory {name}: {exc}")
            uncertain.add(priority)
            continue
        try:
            try:
                target_stat = folder.stat()
            except FileNotFoundError:
                warnings.append(f"Unresolved source-directory symlink or target {name}")
                uncertain.add(priority)
                continue
            if not stat_module.S_ISDIR(target_stat.st_mode):
                warnings.append(f"Source location is not a directory: {name}")
                continue
            resolved = str(folder.resolve(strict=True))
            if resolved in seen:
                continue
            seen.add(resolved)
            observed.append((priority, folder))
        except (OSError, RuntimeError) as exc:
            warnings.append(f"Cannot inspect source directory {name}: {exc}")
            uncertain.add(priority)
    return observed, uncertain


def _checked_directories(paths, warnings):
    # Historical helper used by older call sites; priority-safe callers use
    # _checked_directories_with_priority and retain its uncertainty set.
    for _priority, folder in _checked_directories_with_priority(paths, warnings)[0]:
        yield folder


def _file_precedence(group, uncertain_priorities):
    """State only precedence that known evidence actually proves.

    A concrete known higher-priority same-name file is sufficient to prove
    shadowing even if other directories are restricted. Unknown higher-priority
    contents prevent a claim that the apparent winner is effective/masked.
    """
    ordered = sorted(group, key=lambda row: row["_priority"])
    for index, item in enumerate(ordered):
        if index:
            item["on_disk_status"] = "Shadowed on disk"
            item["override"] = ordered[0]["full_path"]
        elif item.get("_precedence_unverifiable") or any(
                priority <= item["_priority"] for priority in uncertain_priorities):
            item["on_disk_status"] = "Not determinable on disk"
            item["override"] = "Not determinable"
        else:
            item["on_disk_status"] = "Masked on disk" if item["_masked"] else "Effective on disk"
            item["override"] = "Not applicable"
        item["_filter_values"] = [item["on_disk_status"]]


def _safe_directories(paths):
    """Deduplicate only directory aliases, not distinct same-name files."""
    seen = set()
    for loc in paths:
        path = Path(loc)
        try:
            real = path.resolve(strict=True)
            if not path.is_dir() or str(real) in seen:
                continue
            seen.add(str(real))
            yield path
        except (OSError, RuntimeError):
            continue


def collect_file_inventory(directories, suffix, source_name):
    stamp, rows, warnings = timestamp(), [], ScanWarnings()
    groups = defaultdict(list)
    budget = EntryBudget()
    available, unknown_dirs = _checked_directories_with_priority(directories, warnings)
    unknown_names = defaultdict(set)
    for priority, directory in available:
        try:
            entries, complete = budget.entries(directory)
        except OSError as exc:
            warnings.append(f"Unable to enumerate {directory}: {exc}")
            unknown_dirs.add(priority)
            continue
        if not complete:
            warnings.append(f"Directory enumeration limit reached at {directory}: "
                            f"maximum {MAX_DIRECTORY_ENTRIES} examined entries / "
                            f"{MAX_DIRECTORY_NAME_BYTES} name bytes across source directories; "
                            "inventory incomplete")
            unknown_dirs.add(priority)
        for path in entries:
            if not path.name.endswith(suffix):
                continue
            if not budget.retain():
                unknown_dirs.add(priority)
                warnings.append(f"Source-file inventory limit {MAX_INVENTORY_FILES} "
                                f"reached in {directory}; precedence incomplete")
                break
            try:
                stat = path.lstat()
                if not (stat_module.S_ISREG(stat.st_mode) or stat_module.S_ISLNK(stat.st_mode)):
                    continue
                is_link = stat_module.S_ISLNK(stat.st_mode)
                target = os.readlink(path) if is_link else None
                mask_uncertain = False
                try:
                    masked = is_link and path.resolve(strict=False) == Path("/dev/null")
                except (OSError, RuntimeError) as exc:
                    masked = False
                    mask_uncertain = True
                    warnings.append(f"Cannot resolve file link {path}: {exc}")
                record = {"file": path.name, "location": str(directory), "full_path": str(path),
                          "on_disk_status": "Not determined", "override": "Not reported",
                          "size": stat.st_size, "modified": stamp_of(stat.st_mtime),
                          "symlink_target": target if is_link else "Not applicable",
                          "_priority": priority, "_masked": masked,
                          "_precedence_unverifiable": mask_uncertain}
                rows.append(record)
                groups[path.name].append(record)
            except PermissionError as exc:
                warnings.append(f"Permission denied for {path}: {exc}")
                unknown_names[path.name].add(priority)
            except (OSError, RuntimeError) as exc:
                warnings.append(f"Cannot inspect {path}: {exc}")
                unknown_names[path.name].add(priority)
    for name, group in groups.items():
        _file_precedence(group, unknown_dirs | unknown_names[name])
        for item in group:
            if item["on_disk_status"] == "Not determinable on disk":
                warnings.append(f"Precedence cannot be proven for {item['full_path']}: "
                                "source precedence or link target could not be inspected")
    rows.sort(key=lambda x: (x["file"].casefold(), x["_priority"]))
    state = "Partial" if warnings or warnings.suppressed else ("Collected" if rows else "Empty")
    warnings.finish()
    return Result(state, rows, stamp, source_name,
                  "On-disk precedence only; running daemon load state not determinable.", warnings)


def stamp_of(seconds):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(seconds, tz=timezone.utc).astimezone().isoformat(timespec="seconds")


def collect_rules():
    return collect_file_inventory(RULE_DIRS, ".rules", "udev rules.d directories (filesystem only)")


def collect_rule_statements(files_result):
    stamp = timestamp()
    rows, warnings = [], ScanWarnings(files_result.warnings)
    total_bytes = 0
    statements_limit_hit = False
    for file in files_result.records:
        if file["on_disk_status"] != "Effective on disk":
            continue
        path = Path(file["full_path"])
        try:
            stat = path.stat()
            if stat.st_size > MAX_FILE or total_bytes + stat.st_size > MAX_SOURCE_TOTAL:
                warnings.append(f"Rule source exceeds inspection limit: {path}")
                continue
            data = _read_limited(path, min(MAX_FILE, MAX_SOURCE_TOTAL - total_bytes))
            total_bytes += len(data)
            text = data.decode("utf-8", errors="replace")
            if "\ufffd" in text:
                warnings.append(f"Undecodable UTF-8 bytes in {path}; replacement characters visible")
            if len(data) > MAX_FILE or total_bytes > MAX_SOURCE_TOTAL:
                warnings.append(f"Rule source grew beyond inspection limit while read: {path}")
                continue
        except (OSError, UnicodeError, ValueError) as exc:
            warnings.append(f"Cannot read effective rule source {path}: {exc}")
            continue
        buffer = []
        start = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(rows) >= MAX_RULE_STATEMENTS:
                warnings.append(f"Rule statement limit {MAX_RULE_STATEMENTS} reached; "
                                "remaining source statements not collected")
                statements_limit_hit = True
                break
            stripped = line.strip()
            if not buffer and (not stripped or stripped.startswith("#")):
                continue
            if not buffer:
                start = lineno
            buffer.append(line)
            # odd number of terminal backslashes means continuation
            trailing = len(line.rstrip()) - len(line.rstrip().rstrip("\\"))
            if trailing % 2 == 1:
                continue
            statement = "\n".join(buffer)
            rows.append({"file": file["file"], "line": start,
                         "statement": statement, "file_status": file["on_disk_status"],
                         "parse_status": "Raw source (not execution evidence)",
                         "full_path": str(path), "_filter_values": [file["file"]],
                         "_raw_lines": list(buffer)})
            buffer = []
        if statements_limit_hit:
            break
        if buffer:
            if len(rows) >= MAX_RULE_STATEMENTS:
                warnings.append(f"Rule statement limit {MAX_RULE_STATEMENTS} reached")
                break
            warnings.append(f"Unterminated continuation at {path}:{start}")
            rows.append({"file": file["file"], "line": start,
                         "statement": "\n".join(buffer), "file_status": file["on_disk_status"],
                         "parse_status": "Incomplete source statement",
                         "full_path": str(path), "_filter_values": [file["file"]]})
    state = "Partial" if warnings else ("Collected" if rows else "Empty")
    if files_result.state in {"Unavailable", "Error"}:
        state = files_result.state
    warnings.finish()
    return Result(state, rows, stamp, "Effective on-disk .rules file contents",
                  "Raw statements: no rule matching, execution or simulation performed.", warnings)


def collect_configuration():
    """Inventory written settings, preserving uncertainty in on-disk precedence."""
    import stat as stat_module
    stamp, rows, warnings = timestamp(), [], ScanWarnings()
    budget = EntryBudget()
    candidates, unknown_main = [], set()
    for priority, name in enumerate(CONFIG_FILES):
        path = Path(name)
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            warnings.append(f"Cannot inspect configuration source {path}: {exc}")
            unknown_main.add(priority)
            continue
        if stat_module.S_ISREG(st.st_mode) or stat_module.S_ISLNK(st.st_mode):
            if budget.retain():
                candidates.append(("main", priority, path))
            else:
                unknown_main.add(priority)
                warnings.append(f"Configuration file inventory limit {MAX_INVENTORY_FILES} reached")
    available, unknown_dropins = _checked_directories_with_priority(CONFIG_DIRS, warnings)
    unknown_names = defaultdict(set)
    for priority, root in available:
        try:
            entries, complete = budget.entries(root)
            if not complete:
                unknown_dropins.add(priority)
                warnings.append(f"Configuration directory enumeration limit reached at {root}: "
                                f"{MAX_DIRECTORY_ENTRIES} entries / "
                                f"{MAX_DIRECTORY_NAME_BYTES} name bytes, inventory incomplete")
        except OSError as exc:
            warnings.append(f"Cannot list configuration source directory {root}: {exc}")
            unknown_dropins.add(priority)
            continue
        for path in entries:
            if not path.name.endswith(".conf"):
                continue
            try:
                st = path.lstat()
                if stat_module.S_ISREG(st.st_mode) or stat_module.S_ISLNK(st.st_mode):
                    if budget.retain():
                        candidates.append(("dropin", priority, path))
                    else:
                        unknown_dropins.add(priority)
                        warnings.append(f"Configuration file inventory limit "
                                        f"{MAX_INVENTORY_FILES} reached at {root}")
                        break
            except OSError as exc:
                warnings.append(f"Cannot inspect configuration file {path}: {exc}")
                unknown_names[path.name].add(priority)
    groups = defaultdict(list)
    for kind, priority, path in candidates:
        groups[(kind, path.name)].append((priority, path))
    details, masked_files = {}, []
    for (kind, name), group in groups.items():
        evidence = []
        for priority, path in group:
            mask_uncertain = False
            try:
                masked = path.is_symlink() and path.resolve(strict=False) == Path("/dev/null")
            except (OSError, RuntimeError) as exc:
                warnings.append(f"Cannot resolve configuration link {path}: {exc}")
                masked, mask_uncertain = False, True
            evidence.append({"_priority": priority, "full_path": str(path),
                             "_masked": masked, "_precedence_unverifiable": mask_uncertain})
        uncertain = unknown_main if kind == "main" else unknown_dropins | unknown_names[name]
        _file_precedence(evidence, uncertain)
        for item in evidence:
            details[item["full_path"]] = (item["on_disk_status"], item["override"])
            if item["on_disk_status"] == "Masked on disk":
                masked_files.append(item["full_path"])
            if item["on_disk_status"] == "Not determinable on disk":
                warnings.append(f"Configuration file precedence cannot be proven for "
                                f"{item['full_path']}")
    total = 0
    for kind, priority, path in candidates:
        status, higher = details[str(path)]
        try:
            if path.is_symlink() and path.resolve(strict=False) == Path("/dev/null"):
                continue
            stat = path.stat()
            if stat.st_size > MAX_FILE or total + stat.st_size > MAX_SOURCE_TOTAL:
                warnings.append(f"Configuration file over inspection limit: {path}")
                continue
            data = _read_limited(path, min(MAX_FILE, MAX_SOURCE_TOTAL-total))
            total += len(data)
            text = data.decode("utf-8", "replace")
            if "\ufffd" in text:
                warnings.append(f"Undecodable bytes in {path}; replacement characters visible")
        except (OSError, ValueError, RuntimeError) as exc:
            warnings.append(f"Cannot read {path}: {exc}")
            continue
        section = "Global"
        for lineno, raw in enumerate(text.splitlines(), 1):
            if len(rows) >= MAX_CONFIG_SETTINGS:
                warnings.append(f"Configuration settings limit {MAX_CONFIG_SETTINGS} "
                                "reached; source results incomplete")
                break
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if "=" not in line:
                warnings.append(f"Unparsed line {lineno} of {path} preserved but not interpreted")
                key, value = "Unparsed source", raw
            else:
                key, value = line.split("=", 1)
                key, value = key.strip(), value.strip()
                if not key:
                    warnings.append(f"Empty setting key at {path}:{lineno}")
            rows.append({"file": str(path), "setting": key, "value": value,
                         "scope": section, "line": lineno, "raw": raw,
                         "file_status": status, "file_override": higher,
                         "effective_runtime": "Not determinable", "_filter_values": [section]})
        if len(rows) >= MAX_CONFIG_SETTINGS:
            warnings.append(f"Configuration settings limit {MAX_CONFIG_SETTINGS} reached; "
                            "remaining file contents and subsequent files not established")
            break
    state = "Partial" if warnings or warnings.suppressed else ("Collected" if rows else "Empty")
    warnings.finish()
    message = "Reported file settings and on-disk file precedence only; running daemon configuration not determinable."
    if masked_files:
        message += " Masked on-disk files: " + "; ".join(masked_files)
    return Result(state, rows, stamp, "Present udev.conf / udev.conf.d files", message, warnings)
