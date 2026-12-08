"""Bounded framing of explicitly received, processed-udev monitor events.

Only a blank-line terminator commits a frame. A header or unterminated final
chunk never becomes a complete event on stop/exit. This module has no Qt usage.
"""
import re
from .udev_data import timestamp

MAX_EVENTS = 2000
MAX_EVENT_BYTES = 16384
MAX_LINE_BYTES = 16384
MAX_MONITOR_READ_BYTES = 65536
MAX_ERRORS = 64
MAX_ERROR_CHARS = 300

# Example: UDEV  [1668.525111] add /devices/... (usb)
HEADER = re.compile(r"^UDEV\s+\[([^\]\r\n]+)\]\s+(\S+)\s+(\S+)(?:\s+\(([^)\r\n]*)\))?$")


def decode_event(lines):
    """Validate a complete UDEV frame's header; caller owns terminator proof."""
    if not lines:
        return None
    match = HEADER.fullmatch(lines[0])
    if not match:
        return None
    monotonic, action, devpath, subsystem = match.groups()
    props = {}
    for line in lines[1:]:
        if "=" not in line:
            return None  # Invalid property framing is not complete evidence.
        key, val = line.split("=", 1)
        if not key:
            return None
        if key in props and props[key] != val:
            return None  # Conflicting repeated property is ambiguous evidence.
        props[key] = val
    return {"time": monotonic, "action": props.get("ACTION", action),
            "subsystem": props.get("SUBSYSTEM", subsystem or "Not reported"),
            "device": props.get("DEVPATH", devpath),
            "sequence": props.get("SEQNUM", "Not reported"),
            "properties": props, "raw_event": "\n".join(lines),
            "received_at": timestamp(), "_filter_values": [props.get("ACTION", action)]}


class EventStream:
    """Incremental byte framer, explicit complete events and bounded diagnostics.

    feed() returns (complete_events, diagnostic_strings). `finish()` discards
    unfinished bytes/frames and returns diagnostic strings, never an event.
    """
    def __init__(self):
        self.pending = bytearray()
        self.lines = []
        self.frame_bytes = 0
        self.discard_line = False
        self.discard_frame = False

    def _problem(self, reason, diagnostics):
        diagnostics.append(reason)
        self.lines.clear()
        self.frame_bytes = 0
        self.discard_frame = True

    def _line(self, data, events, diagnostics):
        if data.endswith(b"\r"):
            data = data[:-1]
        if self.discard_frame:
            if not data:
                self.discard_frame = False
            elif data.startswith(b"UDEV "):
                # Re-synchronize at the next UDEV header, without accepting the
                # abandoned frame's tail as an independent event.
                self.discard_frame = False
            else:
                return
        try:
            line = data.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            self._problem(f"Invalid UTF-8 in monitor frame at byte {exc.start}; "
                          "frame discarded", diagnostics)
            return
        if not line:
            if self.lines:
                event = decode_event(self.lines)
                if event is None:
                    diagnostics.append("Malformed processed-udev event discarded")
                else:
                    events.append(event)
                self.lines.clear()
                self.frame_bytes = 0
            return
        if line.startswith("UDEV "):
            if self.lines:
                diagnostics.append("Unterminated processed-udev frame before next header; discarded")
            self.lines = [line]
            self.frame_bytes = len(data)
        elif line.startswith("KERNEL "):
            if self.lines:
                diagnostics.append("Unterminated processed-udev frame before kernel header; discarded")
                self.lines.clear()
                self.frame_bytes = 0
            # A kernel event is not a dropped processed-udev event.
            return
        elif self.lines:
            self.lines.append(line)
            self.frame_bytes += len(data) + 1
        else:
            # udevadm startup comments and kernel-only/non-event text ignored.
            return
        if self.frame_bytes > MAX_EVENT_BYTES:
            self._problem("Oversized processed-udev frame discarded", diagnostics)

    def feed(self, raw):
        events, diagnostics = [], []
        for byte in raw:
            if byte == 10:  # A line is only known complete upon newline.
                if self.discard_line:
                    self.discard_line = False
                    self.pending.clear()
                else:
                    self._line(bytes(self.pending), events, diagnostics)
                    self.pending.clear()
            elif not self.discard_line:
                if len(self.pending) >= MAX_LINE_BYTES:
                    self.pending.clear()
                    self.discard_line = True
                    self._problem("Oversized monitor line discarded", diagnostics)
                else:
                    self.pending.append(byte)
        return events, diagnostics

    def finish(self):
        diagnostics = []
        if self.lines or self.pending or self.discard_frame or self.discard_line:
            # An unfinished kernel-only header is not evidence of a lost
            # processed-udev event. Startup/banner text is also not an event.
            if self.lines or self.pending.startswith(b"UDEV"):
                diagnostics.append("Unterminated processed-udev event/frame at capture end; discarded")
            # The underlying overflow already received a diagnostic when first detected.
        self.pending.clear()
        self.lines.clear()
        self.frame_bytes = 0
        self.discard_line = False
        self.discard_frame = False
        return diagnostics
