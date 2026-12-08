#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles Udev Inspector — GPL-3.0-or-later
# Copyright (C) 2026 brunonlinespace

APPLET_ID = "linspectacles-udev-inspector"
APPLET_NAME = "Udev Inspector"
APPLET_VERSION = "0.0.8"
APPLET_AUTHOR = APPLET_EDITOR = APPLET_PUBLISHER = "brunonlinespace"
APPLET_ORGANIZATION_ID = "linspectacles"
APPLET_ORGANIZATION_URL = "https://github.com/linspectacles/"
APPLET_REPOSITORY = "https://github.com/linspectacles/udev-inspector"

from pathlib import Path
import codecs
from PyQt6.QtCore import QProcess, QSettings, Qt, QUrl
from PyQt6.QtGui import QColor, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QHBoxLayout,
    QLabel, QLineEdit, QMessageBox, QPushButton, QTableWidgetItem,
    QTabWidget, QTextEdit, QVBoxLayout, QWidget, QInputDialog,
)
from ._support import BaseInspectorTab, export_records_dialog, metadata_font_qss
from . import udev_data, rules_data, hwdb_data, event_monitor

_VIEW_ORDER = ("devices", "properties", "links", "rules", "statements", "hwdb", "configuration", "events")
_VIEW_SPECS = {
    "devices": {"label": "Devices", "counter": "Total Devices", "filter_label": "Subsystem:",
        "filter_all": "All Subsystems", "columns": [
            ("device", "Device", 235, "left"), ("subsystem", "Subsystem", 115, "left"),
            ("devtype", "Device Type", 120, "left"), ("devnode", "Devnode", 180, "left"),
            ("driver", "Driver", 135, "left"), ("initialized", "Initialized", 100, "left")], "numeric": set()},
    "properties": {"label": "Properties", "counter": "Total Properties", "filter_label": "Property:",
        "filter_all": "All Properties", "columns": [
            ("device", "Device", 265, "left"), ("property", "Property", 155, "left"),
            ("value", "Value", 300, "left"), ("subsystem", "Subsystem", 125, "left")], "numeric": set()},
    "links": {"label": "Device Links", "counter": "Total Registered Links", "filter_label": "Verification:",
        "filter_all": "All Verifications", "columns": [
            ("link", "Link", 240, "left"), ("device_node", "Device Node", 165, "left"),
            ("device", "Device", 200, "left"), ("verification", "Verification", 155, "left")], "numeric": set()},
    "rules": {"label": "Rules Files", "counter": "Total Rules Files", "filter_label": "Status:",
        "filter_all": "All Statuses", "columns": [
            ("file", "File", 230, "left"), ("location", "Location", 220, "left"),
            ("on_disk_status", "On-Disk Status", 160, "left"),
            ("override", "Override", 240, "left"), ("size", "Size", 90, "right")], "numeric": {"size"}},
    "statements": {"label": "Rule Statements", "counter": "Total Rule Statements", "filter_label": "File:",
        "filter_all": "All Files", "columns": [
            ("file", "File", 180, "left"), ("line", "Line", 70, "right"),
            ("statement", "Statement", 400, "left"), ("file_status", "File Status", 170, "left")], "numeric": {"line"}},
    "hwdb": {"label": "Hardware Database", "counter": "Total HWDB Source Files", "filter_label": "Status:",
        "filter_all": "All Statuses", "columns": [
            ("file", "File", 245, "left"), ("location", "Location", 260, "left"),
            ("on_disk_status", "On-Disk Status", 150, "left"), ("size", "Size", 100, "right")], "numeric": {"size"}},
    "configuration": {"label": "Configuration", "counter": "Total Configuration Settings", "filter_label": "Scope:",
        "filter_all": "All Scopes", "columns": [
            ("file", "File", 250, "left"), ("setting", "Setting", 175, "left"),
            ("value", "Value", 250, "left"), ("scope", "Scope", 120, "left")], "numeric": set()},
    "events": {"label": "Udev Events", "counter": "Total Captured Events", "filter_label": "Action:",
        "filter_all": "All Actions", "columns": [
            ("time", "Time (uptime)", 130, "left"), ("action", "Action", 110, "left"),
            ("subsystem", "Subsystem", 125, "left"), ("device", "Device", 310, "left"),
            ("sequence", "Sequence", 110, "right")], "numeric": {"sequence"}},
}

def _populate_sources_canvas(canvas, content):
    """Apply the Journal-family Sources treatment without altering source text."""
    source_heading = QTextCharFormat()
    source_heading.setForeground(QColor("#9cdcfe"))
    source_heading.setFontWeight(600)
    source_body = QTextCharFormat()
    source_body.setForeground(QColor("#dcdcdc"))
    source_body.setFontWeight(400)

    canvas.clear()
    cursor = canvas.textCursor()
    cursor.movePosition(QTextCursor.MoveOperation.End)
    for line in content.splitlines(keepends=True):
        # Keep the existing descriptions and their indentation byte-for-byte.
        # Non-indented section/source headings use the family blue treatment.
        fmt = source_heading if line.strip() and not line[:1].isspace() else source_body
        cursor.insertText(line, fmt)
    cursor.movePosition(QTextCursor.MoveOperation.Start)
    canvas.setTextCursor(cursor)
    canvas.verticalScrollBar().setValue(0)


class UdevInspectorOptionsDialog(QDialog):
    """Established LinSpectacles Options treatment for Udev Inspector."""

    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.setWindowTitle("Options — Udev Inspector")
        self.resize(980, 720)

        root = QVBoxLayout(self)
        tabs = QTabWidget()
        root.addWidget(tabs, 1)

        # Appearance
        appearance_page = QWidget()
        appearance_layout = QVBoxLayout(appearance_page)
        appearance_layout.setContentsMargins(12, 12, 12, 12)
        appearance_layout.setSpacing(10)

        heading = QLabel("Record details")
        heading_font = heading.font()
        heading_font.setBold(True)
        heading.setFont(heading_font)
        appearance_layout.addWidget(heading)

        note = QLabel(
            "Choose how the udev inventory and Metadata Details are arranged."
        )
        note.setWordWrap(True)
        appearance_layout.addWidget(note)

        layout_row = QHBoxLayout()
        layout_row.addWidget(QLabel("Record details layout:"))
        self.layout_combo = QComboBox()
        self.layout_combo.addItems(["Horizontal", "Vertical"])
        self.layout_combo.setCurrentText(owner.details_orientation.title())
        self.layout_combo.currentTextChanged.connect(self._layout_changed)
        layout_row.addWidget(self.layout_combo)
        layout_row.addStretch(1)
        appearance_layout.addLayout(layout_row)

        self.show_metadata_panel = QCheckBox("Show Metadata Details panel (F3)")
        self.show_metadata_panel.setChecked(owner.metadata_panel_visible)
        self.show_metadata_panel.toggled.connect(self._metadata_panel_changed)
        appearance_layout.addWidget(self.show_metadata_panel)

        shortcut_note = QLabel(
            "Shortcuts: F3 hides/restores Metadata Details; "
            "Ctrl+L toggles Horizontal/Vertical layout; "
            "Shift+F5 refreshes the active udev inventory; "
            "Ctrl+/ opens Options."
        )
        shortcut_note.setWordWrap(True)
        appearance_layout.addWidget(shortcut_note)
        appearance_layout.addStretch(1)
        tabs.addTab(appearance_page, "Appearance")

        # Sources
        sources_page = QWidget()
        sources_layout = QVBoxLayout(sources_page)
        sources_layout.setContentsMargins(12, 12, 12, 12)
        sources_layout.setSpacing(10)

        sources_heading = QLabel("Data Sources")
        sources_heading_font = sources_heading.font()
        sources_heading_font.setBold(True)
        sources_heading_font.setPointSize(max(sources_heading_font.pointSize(), 11))
        sources_heading.setFont(sources_heading_font)
        sources_layout.addWidget(sources_heading)

        sources_note = QLabel(
            "Linux interfaces used by this read-only Udev Inspector."
        )
        sources_note.setWordWrap(True)
        sources_layout.addWidget(sources_note)

        sources_text = QTextEdit()
        sources_text.setReadOnly(True)
        sources_text.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        chosen_font = getattr(owner, "_metadata_font", None)
        font_rule = metadata_font_qss(chosen_font) if chosen_font is not None else ""
        if chosen_font is not None:
            sources_text.setFont(chosen_font)
            sources_text.document().setDefaultFont(chosen_font)
            sources_text.setCurrentFont(chosen_font)
        sources_text.setStyleSheet(
            "QTextEdit { background: #151719; color: #dcdcdc; border: 1px solid #333333; "
            f"{font_rule} "
            "}"
        )
        _populate_sources_canvas(sources_text, owner.sources_text())
        sources_layout.addWidget(sources_text, 1)
        tabs.addTab(sources_page, "Sources")

        # Export
        export_page = QWidget()
        export_layout = QVBoxLayout(export_page)
        export_layout.setContentsMargins(12, 12, 12, 12)
        export_layout.setSpacing(10)

        export_heading = QLabel("Export")
        export_heading_font = export_heading.font()
        export_heading_font.setBold(True)
        export_heading.setFont(export_heading_font)
        export_layout.addWidget(export_heading)

        export_note = QLabel(
            "Choose collected Udev Inspector views to include in one export. "
            "Export uses data already collected in this session; uncollected, failed and empty views are distinguished rather than silently scanned."
        )
        export_note.setWordWrap(True)
        export_layout.addWidget(export_note)

        self.export_view_checks = {}
        for key, label in owner.export_view_specs():
            checkbox = QCheckBox(label)
            checkbox.setChecked(True)
            self.export_view_checks[key] = checkbox
            export_layout.addWidget(checkbox)

        self.export_metadata = QCheckBox("Metadata Details")
        self.export_metadata.setChecked(False)
        export_layout.addWidget(self.export_metadata)
        export_layout.addStretch(1)

        export_row = QHBoxLayout()
        export_row.addStretch(1)
        export_button = QPushButton("Export Selected Views...")
        export_button.clicked.connect(self._export_selected)
        export_row.addWidget(export_button)
        export_layout.addLayout(export_row)
        tabs.addTab(export_page, "Export")

        # About
        about_page = QWidget()
        about_layout = QVBoxLayout(about_page)
        about_layout.setContentsMargins(24, 20, 24, 18)
        about_layout.setSpacing(8)

        icon_label = QLabel()
        icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_label.setFixedSize(112, 112)
        icon_path = Path(__file__).resolve().parent / "icon.png"
        if icon_path.is_file():
            pixmap = QPixmap(str(icon_path))
            if not pixmap.isNull():
                icon_label.setPixmap(
                    pixmap.scaled(
                        112,
                        112,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    )
                )
        about_layout.addWidget(icon_label, alignment=Qt.AlignmentFlag.AlignHCenter)

        name = QLabel("<h2 style='margin:0'>Udev Inspector</h2>")
        name.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(name)

        version = QLabel(f"Version {APPLET_VERSION}")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(version)

        slogan = QLabel("<b>Expose. Explore. Explain.</b>")
        slogan.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(slogan)

        description = QLabel(
            "Read-only inspection of the udev device database, recorded properties and links, "
            "on-disk rules, hardware database sources, configuration and explicitly captured events."
        )
        description.setWordWrap(True)
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(description)

        details = QLabel(
            "<b>Build:</b> Standalone LinSpectacles applet<br>"
            "<b>Organisation ID:</b> "
            f"<a href='{APPLET_ORGANIZATION_URL}'>{APPLET_ORGANIZATION_ID}</a><br>"
            f"<b>Applet ID:</b> {APPLET_ID}"
        )
        details.setWordWrap(True)
        details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
            | Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details.setOpenExternalLinks(True)
        details.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(details)

        copyright_label = QLabel(
            "Copyright © 2026 "
            "<a href='https://github.com/brunonlinespace'>brunonlinespace</a>"
        )
        copyright_label.setOpenExternalLinks(True)
        copyright_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(copyright_label)

        license_label = QLabel("Licensed under GNU GPLv3 or later.")
        license_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(license_label)

        root_dir = Path(__file__).resolve().parent.parent
        readme_url = QUrl.fromLocalFile(str(root_dir / "README.md")).toString()
        license_url = QUrl.fromLocalFile(str(root_dir / "LICENSE")).toString()
        links = QLabel(
            f"<a href='{readme_url}'>README</a> "
            "&nbsp;·&nbsp; "
            f"<a href='{license_url}'>License</a> "
            "&nbsp;·&nbsp; "
            f"<a href='{APPLET_REPOSITORY}'>Repository</a>"
        )
        links.setOpenExternalLinks(True)
        links.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(links)
        about_layout.addStretch(1)
        tabs.addTab(about_page, "About")

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _layout_changed(self, text):
        self.owner.set_details_orientation(str(text).strip().lower(), persist=True)

    def _metadata_panel_changed(self, visible):
        self.owner.set_metadata_panel_visible(bool(visible), persist=True)

    def _export_selected(self):
        selected = [
            key for key, checkbox in self.export_view_checks.items()
            if checkbox.isChecked()
        ]
        self.owner.export_selected_views(
            selected,
            include_metadata=self.export_metadata.isChecked(),
            parent=self,
        )



class UdevInspectorTab(BaseInspectorTab):
    """Kernel Modules shell plus Hardware Topology's multi-view selection discipline."""

    NUMERIC_COLUMNS = set()

    def __init__(self, parent=None):
        initial = _VIEW_SPECS["devices"]
        super().__init__(initial["counter"], initial["columns"], [initial["filter_all"]], parent)
        self.export_title = APPLET_NAME
        self._settings = QSettings("brunonlinespace", "Udev Inspector")
        self._datasets = {key: [] for key in _VIEW_ORDER}
        self._results = {}
        self._loaded_views = set()
        self._database = None
        self._current_view = "devices"
        self._host_column_callback = None
        self._host_hidden_all = set()
        self._sort_state = {}
        self._changing_view = False
        self._monitor = None
        self._monitor_stream = event_monitor.EventStream()
        self._monitor_stderr_decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self._monitor_stderr_text = ""
        self._monitor_stopping = False
        self._monitor_incomplete = 0
        self._monitor_errors_suppressed = 0
        self._monitor_started = ""
        self._monitor_stopped = ""
        self._monitor_errors = []
        self._event_records = []
        self._event_evicted = 0
        self._event_state = "Not Captured"

        self.view_label = QLabel("View:")
        self.view_label.setStyleSheet("font-weight: 600;")
        self.view_combo = QComboBox()
        self.view_combo.addItems([_VIEW_SPECS[k]["label"] for k in _VIEW_ORDER])
        self.view_combo.setMinimumWidth(170)
        refresh_index = self.dash_layout.indexOf(self.refresh_btn)
        self.dash_layout.insertWidget(refresh_index, self.view_label)
        self.dash_layout.insertWidget(refresh_index + 1, self.view_combo)

        self.attributes_btn = QPushButton("Attributes...")
        self.attributes_btn.clicked.connect(self.show_attributes)
        self.hwdb_btn = QPushButton("Query Hardware Database...")
        self.hwdb_btn.clicked.connect(self.show_hwdb_query)
        self.start_btn = QPushButton("Start Monitoring")
        self.start_btn.clicked.connect(self.start_monitoring)
        self.stop_btn = QPushButton("Stop Monitoring")
        self.stop_btn.clicked.connect(self.stop_monitoring)
        for button in (self.attributes_btn, self.hwdb_btn, self.start_btn, self.stop_btn):
            self.dash_layout.insertWidget(self.dash_layout.indexOf(self.refresh_btn), button)
        self.export_btn.setText("Options...")
        self.export_btn.clicked.disconnect()
        self.export_btn.clicked.connect(self.show_options)
        self.export_btn.setEnabled(True)

        self.details_orientation = "horizontal"
        self._load_details_orientation()
        self.metadata_panel_visible = True
        self._load_metadata_panel_visibility()
        self._shortcuts = []
        self._install_shortcuts()

        # Do not use Qt's implicit sort; the record list remains authoritative.
        self.table.horizontalHeader().sectionResized.connect(self._store_width)
        saved_view = str(self._settings.value("current_view", "devices"))
        if saved_view not in _VIEW_ORDER:
            saved_view = "devices"
        self._configure_view(saved_view)
        self.view_combo.setCurrentText(_VIEW_SPECS[saved_view]["label"])
        self.view_combo.currentTextChanged.connect(self._view_changed)
        self.load_modules()

    def apply_host_settings(self, settings=None, column_visibility_callback=None):
        settings = settings or {}
        super().apply_host_settings(
            {"metadata_font": settings.get("metadata_font", ""), "hidden_columns": []}, None)
        self._host_column_callback = (column_visibility_callback
                                      if callable(column_visibility_callback) else None)
        self._host_hidden_all = {str(x) for x in settings.get("hidden_columns", [])}
        self.column_visibility.set_changed_callback(self._column_visibility_changed)
        self._apply_view_hidden_columns()

    def _apply_view_hidden_columns(self):
        prefix = self._current_view + ":"
        saved = self._settings.value("hidden/" + self._current_view, [])
        if isinstance(saved, str):
            saved = [saved] if saved else []
        hidden = {x.split(":", 1)[1] for x in self._host_hidden_all if x.startswith(prefix)}
        hidden.update(str(x) for x in (saved or []))
        self.column_visibility.columns = list(self.columns)
        self.column_visibility.apply_hidden(hidden)

    def _column_visibility_changed(self, hidden):
        key = self._current_view
        self._settings.setValue("hidden/" + key, hidden)
        prefix = key + ":"
        self._host_hidden_all = {s for s in self._host_hidden_all if not s.startswith(prefix)}
        self._host_hidden_all.update(prefix + s for s in hidden)
        if callable(self._host_column_callback):
            self._host_column_callback(sorted(self._host_hidden_all))

    def _store_width(self, section, _old, size):
        if self._changing_view or not 0 <= section < len(self.columns):
            return
        self._settings.setValue(f"width/{self._current_view}/{self.columns[section][0]}", size)

    def _view_changed(self, label):
        key = next((k for k in _VIEW_ORDER if _VIEW_SPECS[k]["label"] == label), "devices")
        # Stop when leaving the explicitly monitored view.
        if self._current_view == "events" and key != "events":
            self.stop_monitoring()
            if self._monitor is not None and self._monitor.state() != QProcess.ProcessState.NotRunning:
                # Do not leave an explicitly monitored view while its child is still live.
                self.view_combo.blockSignals(True)
                self.view_combo.setCurrentText(_VIEW_SPECS["events"]["label"])
                self.view_combo.blockSignals(False)
                self.set_status(self._event_status())
                return
        self._configure_view(key)
        self._settings.setValue("current_view", key)
        if key not in self._loaded_views:
            self._acquire_view(key, force=False)
        else:
            self._show_cached(key)

    def _configure_view(self, key):
        self._changing_view = True
        try:
            self._current_view = key
            spec = _VIEW_SPECS[key]
            self.total_label_text = spec["counter"]
            self.columns = list(spec["columns"])
            self.NUMERIC_COLUMNS = set(spec["numeric"])
            self.table.setSortingEnabled(False)
            self.table.clearContents()
            self.table.setRowCount(0)
            self.table.setColumnCount(len(self.columns))
            self.table.setHorizontalHeaderLabels([c[1] for c in self.columns])
            for idx, (field, _label, width, _align) in enumerate(self.columns):
                stored = self._settings.value(f"width/{key}/{field}")
                try:
                    width = max(40, int(stored)) if stored is not None else width
                except (TypeError, ValueError):
                    pass
                self.table.setColumnWidth(idx, width)
            self._apply_view_hidden_columns()
            if key not in self._sort_state:
                saved_sort = str(self._settings.value("sort/" + key, ""))
                if "|" in saved_sort:
                    field, order = saved_sort.split("|", 1)
                    if field in {col[0] for col in self.columns} and order in ("asc", "desc"):
                        self._sort_state[key] = (field, order == "desc")
            self.stats_label.setText(f"{self.total_label_text}: Not collected")
            self.category_label.setText(spec["filter_label"] or "Category:")
            self.category_label.setVisible(bool(spec["filter_label"]))
            self.category_dropdown.setVisible(bool(spec["filter_label"]))
            self.search_entry.setPlaceholderText(f"Search {spec['label'].lower()}...")
            self.clear_info()
            self._reset_details_to_top()
            self._show_context_buttons()
        finally:
            self._changing_view = False

    def _show_context_buttons(self):
        key = self._current_view
        self.attributes_btn.setVisible(key == "devices")
        self.hwdb_btn.setVisible(key == "hwdb")
        self.start_btn.setVisible(key == "events")
        self.stop_btn.setVisible(key == "events")
        self.start_btn.setEnabled(self._monitor is None)
        self.stop_btn.setEnabled(self._monitor is not None)
        self.refresh_btn.setEnabled(key != "events")

    def _populate_filter_choices(self):
        spec = _VIEW_SPECS[self._current_view]
        self.category_dropdown.blockSignals(True)
        self.category_dropdown.clear()
        if spec["filter_label"]:
            self.category_dropdown.addItem(spec["filter_all"])
            values = sorted({str(val) for row in self.modules_data
                             for val in row.get("_filter_values", [])}, key=str.casefold)
            self.category_dropdown.addItems(values)
            self.category_dropdown.setCurrentIndex(0)
        self.category_dropdown.blockSignals(False)

    def _database_for_view(self, force=False):
        if force or self._database is None:
            self._database = udev_data.collect_database()
            # Other views based on the old DB snapshot are no longer current.
            for key in ("devices", "properties", "links"):
                self._datasets[key] = []
                self._loaded_views.discard(key)
                self._results.pop(key, None)
        return self._database

    def load_modules(self):
        if self._current_view == "events":
            self.set_status("Events are captured only with Start Monitoring; Refresh List does not start capture.")
            return
        self._acquire_view(self._current_view, force=True)

    def _acquire_view(self, key, *, force):
        if key == "events":
            self._loaded_views.add(key)
            self._datasets[key] = list(self._event_records)
            self._show_cached(key)
            return
        if key in ("devices", "properties", "links"):
            snapshot = self._database_for_view(force)
            result = (snapshot if key == "devices" else
                      udev_data.property_records(snapshot) if key == "properties"
                      else udev_data.link_records(snapshot))
        elif key == "rules":
            result = rules_data.collect_rules()
        elif key == "statements":
            # Source listing is a dependency, not an implicit exportable Rules Files scan.
            file_inventory = rules_data.collect_rules()
            result = rules_data.collect_rule_statements(file_inventory)
        elif key == "hwdb":
            result = hwdb_data.collect_hwdb()
        elif key == "configuration":
            result = rules_data.collect_configuration()
        else:
            raise KeyError(key)
        self._results[key] = result
        self._datasets[key] = list(result.records)
        self._loaded_views.add(key)
        self._show_cached(key)
        if result.state in ("Error", "Unavailable", "Partial", "Restricted"):
            note = result.message
            if result.warnings:
                note += f" ({len(result.warnings)} warning(s); first: {result.warnings[0]})"
            self.set_status(f"{spec_label(key)}: {result.state} — {note}")
        elif result.state == "Empty":
            self.set_status(f"{spec_label(key)}: 0 records in successfully collected scope ({result.acquired}). {result.message}")
        else:
            self.set_status(f"Successfully refreshed {spec_label(key)}: {len(result.records)} records ({result.acquired}).")

    def _show_cached(self, key):
        if key == "events":
            self.modules_data = list(self._event_records)
        else:
            self.modules_data = list(self._datasets[key])
        self._populate_filter_choices()
        self.filter_modules()
        if key == "events":
            self.set_status(self._event_status())
        elif key in self._results:
            result = self._results[key]
            self.set_status(f"{spec_label(key)}: {result.state} snapshot acquired {result.acquired}; {len(result.records)} records.")
        else:
            self.set_status(f"{spec_label(key)}: Not collected.")

    def _sorted_records(self, rows):
        state = self._sort_state.get(self._current_view)
        if not state:
            return rows
        key, reverse = state
        if key in self.NUMERIC_COLUMNS:
            # Distinguish reported numbers, malformed source values and absent
            # fields. Only the valid numeric group reverses; malformed/missing
            # evidence remains at the end in either sort direction.
            numeric, malformed, missing = [], [], []
            for record in rows:
                value = record.get(key)
                if value is None or value == "Not reported":
                    missing.append(record)
                    continue
                raw = str(value).strip()
                try:
                    if isinstance(value, bool) or not raw or not (
                        raw.isascii() and
                        (raw.isdecimal() or
                         (raw[0] in "+-" and len(raw) > 1 and raw[1:].isdecimal()))
                    ):
                        raise ValueError("Not a decimal integer")
                    number = int(raw, 10)
                except (TypeError, ValueError, OverflowError):
                    malformed.append((raw.casefold(), record))
                else:
                    numeric.append((number, record))
            numeric.sort(key=lambda pair: pair[0], reverse=reverse)
            malformed.sort(key=lambda pair: pair[0])
            return ([record for _number, record in numeric] +
                    [record for _text, record in malformed] + missing)

        def normalized(record):
            value = record.get(key)
            if value is None or value == "Not reported":
                return (1, "")
            return (0, str(value).casefold())
        return sorted(rows, key=normalized, reverse=reverse)

    def filter_modules(self, *_):
        query = self.search_entry.text().strip().casefold()
        spec = _VIEW_SPECS[self._current_view]
        selected = self.category_dropdown.currentText() if spec["filter_label"] else None
        matched = []
        for row in self.modules_data:
            categories = [str(v) for v in row.get("_filter_values", [])]
            if selected not in (None, spec["filter_all"]) and selected not in categories:
                continue
            if query and not any(query in str(value).casefold()
                                 for field, value in row.items()
                                 if not field.startswith("_") and not isinstance(value, (dict, list))):
                continue
            matched.append(row)
        matched = self._sorted_records(matched)
        blocked = self.table.blockSignals(True)
        try:
            self.table.setSortingEnabled(False)
            self.table.clearSelection()
            self.table.setRowCount(len(matched))
            for row_index, record in enumerate(matched):
                for index, (key, _title, _width, alignment) in enumerate(self.columns):
                    value = record.get(key, "Not reported")
                    item = QTableWidgetItem(str(value))
                    if index == 0:
                        item.setData(Qt.ItemDataRole.UserRole, record)
                    item.setTextAlignment((Qt.AlignmentFlag.AlignRight if alignment == "right"
                                           else Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignVCenter)
                    self.table.setItem(row_index, index, item)
        finally:
            self.table.blockSignals(blocked)
        self._synchronize_details_after_rebuild(matched)
        active = self._current_view in self._loaded_views
        result = self._results.get(self._current_view)
        if self._current_view == "events":
            if self._event_state == "Not Captured":
                counter = "Not Captured"
            elif self._event_state in ("Unavailable", "Error") and not self._event_records:
                counter = self._event_state
            elif self._event_state in ("Partial", "Error", "Unavailable") or self._event_evicted or self._monitor_incomplete:
                condition = ("Partial" if self._event_evicted or self._monitor_incomplete else self._event_state)
                counter = f"{len(self._event_records)} captured ({condition})"
            elif self._event_state in ("Starting",):
                counter = "Starting"
            else:
                counter = str(len(self._event_records))
            incomplete_subset = bool(self._event_state in ("Partial", "Error", "Unavailable") or
                                     self._event_evicted or self._monitor_incomplete)
        elif not active or result is None:
            counter = "Not collected"
            incomplete_subset = False
        elif result.state in ("Partial", "Restricted", "Error", "Unavailable"):
            count = len(self.modules_data)
            counter = (f"{count} acquired ({result.state})" if count else
                       "Unavailable" if result.state == "Unavailable" else
                       f"{result.state} (0 acquired)")
            incomplete_subset = True
        else:
            counter = str(len(self.modules_data))
            incomplete_subset = False
        self.stats_label.setText(f"{spec['counter']}: {counter}")
        if query or (selected and selected != spec["filter_all"]):
            if incomplete_subset:
                self.filter_status_lbl.setText(
                    f"(Showing {len(matched)} of {len(self.modules_data)} acquired records)")
            else:
                self.filter_status_lbl.setText(
                    f"(Showing {len(matched)} of {len(self.modules_data)} {spec['label'].lower()} records)")
        else:
            self.filter_status_lbl.clear()
        self.export_btn.setEnabled(True)

    def _synchronize_details_after_rebuild(self, matches):
        self.clear_info()
        blocked = self.table.blockSignals(True)
        try:
            self.table.clearSelection()
            if matches:
                self.table.setCurrentCell(0, 0)
                self.table.selectRow(0)
            else:
                self.table.setCurrentCell(-1, -1)
        finally:
            self.table.blockSignals(blocked)
        if matches:
            self._render_record_details(matches[0], self._current_view)
        elif (not self.modules_data and not self.search_entry.text().strip() and
              self.category_dropdown.currentText() ==
              _VIEW_SPECS[self._current_view]["filter_all"]):
            result = self._results.get(self._current_view)
            if self._current_view == "hwdb" and result is not None:
                self._render_hwdb_view_evidence(result)
            elif result is not None and result.state in ("Restricted", "Error", "Unavailable", "Partial"):
                self.append_info("VIEW ACQUISITION (NO RECORD SELECTED)\n")
                self.append_key_value("Source", result.source)
                self.append_key_value("State", result.state)
                self.append_key_value("Acquired", result.acquired)
                self.append_key_value("Limitation", result.message)
                if result.warnings:
                    self.append_key_value("Warnings", format_data(result.warnings))
        self._reset_details_to_top()

    def _reset_details_to_top(self):
        cursor = self.info_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.Start)
        self.info_text.setTextCursor(cursor)
        self.info_text.verticalScrollBar().setValue(0)

    def sort_by(self, column_id):
        previous = self._sort_state.get(self._current_view)
        reverse = (not previous[1]) if previous and previous[0] == column_id else False
        self._sort_state[self._current_view] = (column_id, reverse)
        self._settings.setValue("sort/" + self._current_view, f"{column_id}|{'desc' if reverse else 'asc'}")
        self.filter_modules()

    def on_module_select(self):
        record = self.current_record()
        if record is None:
            self.clear_info()
            return
        self._render_record_details(record, self._current_view)
        self._reset_details_to_top()
        self.set_status(f"Inspecting {spec_label(self._current_view)} record.")

    def _append_compiled_hwdb_evidence(self, result):
        """Compiled evidence belongs to the view snapshot, not to source-file rows."""
        self.append_info("\nCOMPILED DATABASE (INDEPENDENT EVIDENCE)\n")
        compiled = result.evidence.get("compiled")
        if compiled is None:
            self.append_info("Not collected.\n")
            return
        self.append_key_value("Compiled inspection", compiled.state)
        self.append_key_value("Inspected", compiled.acquired)
        self.append_key_value("Provenance", compiled.source)
        self.append_key_value("Limitations", compiled.message)
        if compiled.warnings:
            self.append_key_value("Warnings", format_data(compiled.warnings))
        for entry in compiled.records:
            self.append_key_value("Compiled path", entry["path"])
            self.append_key_value("File size", entry.get("size", "Not reported"))
            self.append_key_value("Modified", entry.get("modified", "Not reported"))
            self.append_key_value("Readable", entry.get("readable", "Not reported"))
            self.append_key_value("Observed aliases", format_data(entry.get("observed_aliases", [])))
            self.append_key_value("Link target", entry.get("symlink_target", "Not reported"))
        for observation in compiled.evidence.get("locations", []):
            if observation.get("state") != "Readable":
                self.append_key_value("Examined compiled location", observation["path"])
                self.append_key_value("Observation", observation.get("state", "Not reported"))
                if observation.get("same_file_as"):
                    self.append_key_value("Alias of", observation["same_file_as"])
                if observation.get("diagnostic"):
                    self.append_key_value("Diagnostic", observation["diagnostic"])
        self.append_info("A readable file is not evidence of database validity, daemon use or source synchronization.\n")

    def _render_hwdb_view_evidence(self, result):
        """Show independent compiled evidence when source-file inventory is empty."""
        self.append_info("HARDWARE DATABASE — VIEW EVIDENCE (NO SOURCE FILE SELECTED)\n")
        self.append_key_value("Source-file inventory", result.evidence.get("source_files_state", result.state))
        self.append_key_value("Source files observed", len(result.records))
        self._append_compiled_hwdb_evidence(result)
        self.append_info("\nSOURCE\n")
        self.append_key_value("Source", result.source)
        self.append_key_value("Acquired", result.acquired)
        self.append_key_value("Acquisition", result.state)
        self.append_key_value("Backend version", result.version)
        self.append_key_value("Limitations", result.message)
        if result.warnings:
            self.append_key_value("Warnings", format_data(result.warnings))

    def _render_record_details(self, record, view):
        self.clear_info()
        result = self._results.get(view)
        self.append_info("IDENTITY / RECORD\n")
        for cid, label, *_ in _VIEW_SPECS[view]["columns"]:
            self.append_key_value(label, record.get(cid, "Not reported"))
        if view == "devices":
            # The inventory Driver field prioritizes V: attached-driver evidence.
            # The independent E: DRIVER property remains visible even if it differs.
            self.append_info("\nDRIVER EVIDENCE\n")
            attached = record.get("attached_driver", "Not reported")
            if "V" in record.get("_present_fields", ()) and attached == "":
                attached = "[Reported empty string]"
            self.append_key_value("Attached driver (V:)", attached)
            properties = record.get("_driver_property_occurrences", [])
            if not properties:
                self.append_key_value("DRIVER property (E:)", "Not reported")
            else:
                for value in properties:
                    self.append_key_value("DRIVER property (E:)",
                                          value if value != "" else "[Reported empty string]")
            self.append_key_value("Driver column source", record.get("_driver_source", "Not reported"))
            self.append_info("\nUDEV STATE\n")
            for field, label in (("devpath", "Udev device path"), ("kernel_name", "Kernel device name"),
                                 ("kernel_number", "Kernel device number"), ("device_id", "Database device ID"),
                                 ("link_priority", "Link priority"),
                                 ("device_number_raw", "Device node major/minor (raw)"),
                                 ("network_interface_index", "Network interface index (raw)"),
                                 ("symlinks", "Registered symlinks"), ("tags", "Tags"),
                                 ("current_tags", "Current tags")):
                value = (format_reported_collection(record, field)
                         if field in {"symlinks", "tags", "current_tags"}
                         else format_data(record.get(field, "Not reported")))
                self.append_key_value(label, value)
            reported_timestamps = record.get("_initialization_raw_values", [])
            if reported_timestamps:
                for reported_timestamp in reported_timestamps:
                    self.append_key_value(
                        "Initialization timestamp (reported, monotonic µs)",
                        reported_timestamp if reported_timestamp != ""
                        else "[Reported empty string]")
            else:
                self.append_key_value("Initialization timestamp (reported, monotonic µs)",
                                      "Not reported")
            self.append_key_value(
                "Initialization interpretation",
                record.get("_initialization_interpretation", "Not reported"))
            if record.get("_partial"):
                self.append_info("\nRECORD INTEGRITY (PARTIAL EVIDENCE)\n")
                for issue in record.get("_issues", []):
                    self.append_key_value("Source issue", issue)
                related_properties = {"P": "DEVPATH", "N": "DEVNAME",
                                      "U": "SUBSYSTEM", "T": "DEVTYPE"}
                disputed = set(record.get("_ambiguous_fields", [])) | set(record.get("_repeated_fields", []))
                for tag in sorted(disputed):
                    self.append_info(f"Reported values for {tag} (original evidence)\n")
                    for raw_tag, raw_value in record.get("_fields", []):
                        if raw_tag == tag or (raw_tag == "E" and
                                raw_value.startswith(related_properties.get(tag, "\0") + "=")):
                            self.append_key_value(f"Source {raw_tag}", raw_value)
                for key in record.get("_repeated_properties", []):
                    self.append_info(f"Reported E:{key} entries (original evidence)\n")
                    for raw_tag, raw_value in record.get("_fields", []):
                        if raw_tag == "E" and raw_value.startswith(key + "="):
                            self.append_key_value("Source E", raw_value)
                self.append_info("Original field occurrences are retained without choosing a contradictory winner.\n")
            self.append_info("\nPROPERTIES (recorded exactly)\n")
            self._properties_section(record.get("properties", {}))
            self.append_info("\nADDITIONAL DATABASE FIELDS\n")
            for key, value in record.get("_fields", []):
                if key not in {"P", "N", "S", "E", "G", "W", "L", "I", "U", "D"}:
                    self.append_key_value(key, value)
        elif view == "properties":
            self.append_info("\nRECORDED PROPERTY\n")
            self.append_key_value("Exact value", record["value"] if record["value"] else "[Reported empty string]")
            self.append_key_value("Owning device path", record["device"])
        elif view == "links":
            self.append_info("\nREGISTERED LINK\n")
            self.append_key_value("Recorded link priority", record.get("link_priority", "Not reported"))
            self.append_key_value("Actual observed symlink target", record.get("actual_target", "Not examined"))
            self.append_info("\nFILESYSTEM VERIFICATION\n")
            self.append_key_value("Checked", record["verified_at"])
            self.append_key_value("Evidence", record["verification_evidence"])
            self.append_info("Registration in udev does not prove the link currently exists.\n")
        elif view in ("rules", "hwdb"):
            self.append_info("\nSOURCE FILE (ON DISK)\n")
            for field, label in (("full_path", "Path"), ("modified", "Modified"),
                                 ("symlink_target", "Symlink target")):
                self.append_key_value(label, record.get(field, "Not reported"))
            self.append_key_value("Size semantics", "Symbolic link length (lstat)" if record.get("symlink_target") != "Not applicable" else "File size (lstat)")
            self.append_info("On-disk precedence is not evidence that the running daemon loaded this version.\n")
            if view == "hwdb":
                self.append_info("\nSOURCE CONTENT (ACQUIRED PREVIEW)\n")
                self.append_info(record.get("source_excerpt", "Not collected") + "\n")
                if record.get("source_excerpt_truncated"):
                    self.append_info("Preview limited to first 3,000 characters; not the complete file.\n")
                if result is not None:
                    self._append_compiled_hwdb_evidence(result)
        elif view == "statements":
            self.append_info("\nRULE SOURCE\n")
            self.append_key_value("Path", record["full_path"])
            self.append_key_value("Parse status", record.get("parse_status", "Not reported"))
            self.append_info("\nEXACT REPORTED SOURCE\n")
            self.append_info(record["statement"] + "\n")
            self.append_info("No claim of historical rule matching, action or execution.\n")
        elif view == "configuration":
            self.append_info("\nFILE-REPORTED SETTING\n")
            self.append_key_value("Line", record["line"])
            self.append_key_value("Raw source", record["raw"])
            self.append_key_value("File precedence (on disk)", record.get("file_status", "Not determinable"))
            self.append_key_value("Shadowed by", record.get("file_override", "Not applicable"))
            self.append_key_value("Effective running daemon value", "Not determinable")
        elif view == "events":
            self.append_info("\nACTUALLY RECEIVED EVENT\n")
            self.append_key_value("Received at", record.get("received_at", "Not reported"))
            self._properties_section(record.get("properties", {}))
            self.append_info("\nRAW MONITOR EVENT\n")
            self.append_info(record.get("raw_event", "") + "\n")
        self.append_info("\nSOURCE\n")
        if view == "events":
            self.append_key_value("Stream", "udevadm monitor --udev --property")
            self.append_key_value("Capture interval", self._monitor_started or "Not Captured")
            self.append_key_value("Capture end", self._monitor_stopped or "Monitoring")
            self.append_key_value("Evicted buffered events", self._event_evicted)
            self.append_key_value("Incomplete / rejected frames", self._monitor_incomplete)
            self.append_key_value("Suppressed monitor diagnostics", self._monitor_errors_suppressed)
            self.append_key_value("Errors", format_data(self._monitor_errors))
        elif result is not None:
            self.append_key_value("Source", result.source)
            self.append_key_value("Acquired", result.acquired)
            self.append_key_value("Acquisition", result.state)
            self.append_key_value("Backend version", result.version)
            self.append_key_value("Limitations", result.message)
            if result.warnings:
                self.append_key_value("Warnings", format_data(result.warnings))
        self._reset_details_to_top()

    def _properties_section(self, values):
        if not values:
            self.append_info("No properties were reported in this record.\n")
        for key, value in values.items():
            self.append_key_value(key, value if value != "" else "[Reported empty string]")

    def sources_text(self):
        text = (
            "Udev Inspector — ordinary-user, read-only evidence\n\n"
            "Udev database (Devices, Properties, registered Device Links)\n"
            "  udevadm info --export-db\n"
            "  One captured snapshot serves these views; properties, devnodes and registered links are not inferred.\n"
            "  Link filesystem verification is a separate, later operation and may race with device changes.\n\n"
            "Selected device Attributes...\n"
            "  udevadm info --attribute-walk --path=<reported-devpath>\n"
            "  Shows selected device and parent attributes; no claim of a matching historical rule.\n\n"
            "Rules Files and Rule Statements\n"
            "  /etc/udev/rules.d; /run/udev/rules.d; /usr/local/lib/udev/rules.d; /usr/lib/udev/rules.d\n"
            "  Effective/shadowed/masked means on-disk precedence, NOT loaded by running daemon.\n"
            "  Rule statements are raw file text, NOT a report of execution. No udevadm test.\n\n"
            "Hardware Database\n"
            "  /etc/udev/hwdb.d; /run/udev/hwdb.d; /usr/local/lib/udev/hwdb.d; /usr/lib/udev/hwdb.d\n"
            "  Compiled hwdb.bin is separate evidence; source files may not match the compiled DB.\n"
            "  systemd-hwdb query <explicit-modalias> only when requested. No update.\n\n"
            "Configuration\n"
            "  Present udev.conf and udev.conf.d files; contents do not prove effective daemon settings.\n\n"
            "Udev Events\n"
            "  udevadm monitor --udev --property\n"
            "  Starts ONLY with Start Monitoring; stops on Stop, hide, view change or close.\n"
            "  Captures processed udev events, not raw kernel uevents. Buffer bounded to 2000 events.\n\n"
            "Restrictions and reliability\n"
            "  Ordinary-user only; no sudo/pkexec, mutating commands, device triggers or daemon changes.\n"
            "  Missing tools, denied files, malformed records, caps, timeouts, errors and partial results are reported.\n"
            "  Failed collections are not displayed as valid zero-record inventories.\n"
            "  No source view or uncollected export triggers hidden inspection."
        )
        # Status and warnings are part of the Sources tab, including zero-row failures.
        lines = ["", "ACQUISITION STATES IN THIS SESSION (already collected; no new scan)"]
        for key in _VIEW_ORDER:
            result = self._results.get(key)
            if key == "events":
                lines.append(f"  {spec_label(key)}: {self._event_state}; start={self._monitor_started or 'Not Captured'}; end={self._monitor_stopped or 'Not Captured'}; evicted={self._event_evicted}; incomplete/rejected={self._monitor_incomplete}; suppressed diagnostics={self._monitor_errors_suppressed}")
                lines.extend("    Warning: " + warning for warning in self._monitor_errors)
            elif result is None:
                lines.append(f"  {spec_label(key)}: Not collected")
            else:
                lines.append(f"  {spec_label(key)}: {result.state}; acquired={result.acquired}; records={len(result.records)}")
                lines.append("    Source: " + result.source)
                lines.append("    Limitation: " + result.message)
                lines.extend("    Warning: " + warning for warning in result.warnings)
                if key == "hwdb":
                    compiled = result.evidence.get("compiled")
                    if compiled is not None:
                        lines.append(f"    HWDB source files: {result.evidence.get('source_files_state', 'Not collected')}")
                        lines.append(f"    Compiled HWDB: {compiled.state}; examined={compiled.acquired}; distinct readable files={len(compiled.records)}")
                        lines.append("    Compiled limitations: " + compiled.message)
                        for entry in compiled.records:
                            lines.append("      Readable compiled file: " + entry["path"])
                        for observation in compiled.evidence.get("locations", []):
                            lines.append(f"      {observation['path']}: {observation.get('state', 'Not reported')}")
                        lines.extend("      Compiled warning: " + warning for warning in compiled.warnings)
        return text + "\n".join(lines)

    def show_options(self):
        UdevInspectorOptionsDialog(self).exec()

    def _add_shortcut(self, sequence, callback):
        shortcut = QShortcut(QKeySequence(sequence), self)
        shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        shortcut.activated.connect(callback)
        self._shortcuts.append(shortcut)

    def _install_shortcuts(self):
        self._add_shortcut("F3", self.toggle_metadata_panel)
        self._add_shortcut("Ctrl+L", self.toggle_details_orientation)
        self._add_shortcut("Shift+F5", self.load_modules)
        self._add_shortcut("Ctrl+/", self.show_options)

    def _load_details_orientation(self):
        value = str(self._settings.value("details_orientation", "horizontal")).lower()
        self.set_details_orientation(value if value in ("horizontal", "vertical") else "horizontal", persist=False)

    def _load_metadata_panel_visibility(self):
        value = self._settings.value("metadata_panel_visible", True)
        visible = value.strip().lower() not in {"0", "false", "no", "off"} if isinstance(value, str) else bool(value)
        self.set_metadata_panel_visible(visible, persist=False)

    def toggle_details_orientation(self):
        self.set_details_orientation("vertical" if self.details_orientation == "horizontal" else "horizontal")

    def set_details_orientation(self, orientation, *, persist=True):
        self.details_orientation = orientation if orientation in ("horizontal", "vertical") else "horizontal"
        panel = self.splitter.widget(1)
        layout = panel.layout() if panel is not None else None
        if self.details_orientation == "vertical":
            self.splitter.setOrientation(Qt.Orientation.Vertical)
            if layout: layout.setContentsMargins(0, 8, 0, 0)
            self.splitter.setSizes([430, 330])
        else:
            self.splitter.setOrientation(Qt.Orientation.Horizontal)
            if layout: layout.setContentsMargins(8, 0, 0, 0)
            self.splitter.setSizes([480, 700])
        if persist:
            self._settings.setValue("details_orientation", self.details_orientation)

    def set_metadata_panel_visible(self, visible, *, persist=True):
        self.metadata_panel_visible = bool(visible)
        panel = self.splitter.widget(1)
        if panel is not None:
            panel.setVisible(self.metadata_panel_visible)
        if self.metadata_panel_visible:
            self.set_details_orientation(self.details_orientation, persist=False)
        if persist:
            self._settings.setValue("metadata_panel_visible", self.metadata_panel_visible)

    def toggle_metadata_panel(self):
        self.set_metadata_panel_visible(not self.metadata_panel_visible)

    def show_attributes(self):
        if self._current_view != "devices":
            return
        record = self.current_record()
        if not record:
            QMessageBox.information(self, "Attributes", "Select a current device record first.")
            return
        try:
            text = udev_data.read_attributes(record["devpath"])
        except (OSError, RuntimeError, TimeoutError, ValueError) as exc:
            QMessageBox.warning(self, "Attributes", f"Selected device attributes were not acquired:\n{exc}")
            return
        self._show_text_dialog("Attributes — " + record["devpath"],
                               "Selected device and its parent sysfs attributes as reported by udevadm. "
                               "This is not evidence that any rule matched or executed.", text)

    def show_hwdb_query(self):
        if self._current_view != "hwdb":
            return
        modalias, accepted = QInputDialog.getText(self, "Query Hardware Database",
            "Exact modalias (explicit compiled-database lookup):")
        if not accepted:
            return
        try:
            output = hwdb_data.query_hwdb(modalias)
        except (OSError, RuntimeError, ValueError, TimeoutError) as exc:
            QMessageBox.warning(self, "Hardware Database Query", f"Query failed; no result asserted:\n{exc}")
            return
        self._show_text_dialog("Hardware Database Query", f"Lookup: {modalias}\n"
             "Compiled database lookup only; no source-file attribution or synchronization claim.",
             output if output.strip() else "No properties returned by this successful query.")

    def _show_text_dialog(self, title, note, content):
        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.resize(930, 690)
        layout = QVBoxLayout(dlg)
        info = QLabel(note)
        info.setWordWrap(True)
        layout.addWidget(info)
        display = QTextEdit()
        display.setReadOnly(True)
        display.setFont(self.info_text.font())
        # Match the authoritative Options -> Sources data-canvas colours.
        display.setStyleSheet(
            "QTextEdit { background: #151719; color: #dcdcdc; "
            "border: 1px solid #333333; }"
        )
        display.setPlainText(content)
        layout.addWidget(display, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)
        dlg.exec()

    def _event_status(self):
        if self._event_state == "Not Captured":
            return "Udev Events: Not Captured. Select Start Monitoring to begin explicit capture."
        start = self._monitor_started or "Not reported"
        interval = f"{start} to {self._monitor_stopped or 'now'}"
        text = (f"Udev Events: {len(self._event_records)} buffered events, "
                f"{self._event_evicted} evicted, {self._monitor_incomplete} "
                f"incomplete/rejected; interval {interval}; {self._event_state}.")
        if self._monitor_errors:
            text += " Errors: " + "; ".join(self._monitor_errors[-2:])
        if self._monitor_errors_suppressed:
            text += f" ({self._monitor_errors_suppressed} additional diagnostics suppressed.)"
        return text

    def _note_monitor_error(self, message, *, partial=True, incomplete=False):
        if len(self._monitor_errors) < event_monitor.MAX_ERRORS:
            self._monitor_errors.append(str(message)[:event_monitor.MAX_ERROR_CHARS])
        else:
            self._monitor_errors_suppressed += 1
        if incomplete:
            self._monitor_incomplete += 1
        if partial and self._event_state not in ("Unavailable", "Error"):
            self._event_state = "Partial"

    def start_monitoring(self):
        if self._current_view != "events" or self._monitor is not None:
            return
        from shutil import which
        if not which("udevadm"):
            self._event_state = "Unavailable"
            self._monitor_errors = ["udevadm executable not installed"]
            self.set_status(self._event_status())
            return
        self._monitor_errors = []
        self._monitor_errors_suppressed = 0
        self._monitor_incomplete = 0
        self._event_records = []
        self._event_evicted = 0
        self._monitor_stream = event_monitor.EventStream()
        self._monitor_stderr_decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self._monitor_stderr_text = ""
        self._monitor_started = ""
        self._monitor_stopped = ""
        self._monitor_stopping = False
        self._event_state = "Starting"
        proc = QProcess(self)
        proc.setProgram("udevadm")
        proc.setArguments(["monitor", "--udev", "--property"])
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        proc.readyReadStandardOutput.connect(self._read_monitor)
        proc.readyReadStandardError.connect(self._read_monitor_error)
        proc.finished.connect(self._monitor_finished)
        proc.errorOccurred.connect(self._monitor_error)
        self._monitor = proc
        proc.start()
        if not proc.waitForStarted(3000):
            self._note_monitor_error(proc.errorString(), partial=False)
            self._event_state = "Error"
            if proc.state() != QProcess.ProcessState.NotRunning:
                proc.kill()
                if not proc.waitForFinished(1000):
                    self._note_monitor_error("Monitor startup did not confirm termination", partial=False)
                    self._show_context_buttons()
                    self.set_status(self._event_status())
                    return  # Keep the live child owned/trackable.
            if self._monitor is proc:
                self._monitor = None
                proc.deleteLater()
            self._show_context_buttons()
            self.set_status(self._event_status())
            return
        self._monitor_started = udev_data.timestamp()
        if self._event_state == "Starting":
            self._event_state = "Monitoring"
        self._loaded_views.add("events")
        self._show_context_buttons()
        self._show_cached("events")

    def _read_monitor(self):
        proc = self._monitor
        if proc is None:
            return
        proc.setReadChannel(QProcess.ProcessChannel.StandardOutput)
        changed = False
        while proc.bytesAvailable() > 0:
            raw = bytes(proc.read(min(event_monitor.MAX_MONITOR_READ_BYTES, proc.bytesAvailable())))
            if not raw:
                break
            events, diagnostics = self._monitor_stream.feed(raw)
            for diagnostic in diagnostics:
                self._note_monitor_error(diagnostic, incomplete=True)
            for observed in events:
                self._event_records.append(observed)
                if len(self._event_records) > event_monitor.MAX_EVENTS:
                    self._event_records.pop(0)
                    self._event_evicted += 1
            changed = changed or bool(events or diagnostics)
        if changed and self._current_view == "events":
            self._show_cached("events")

    def _read_monitor_error(self):
        proc = self._monitor
        if proc is None:
            return
        proc.setReadChannel(QProcess.ProcessChannel.StandardError)
        changed = False
        while proc.bytesAvailable() > 0:
            raw = bytes(proc.read(min(event_monitor.MAX_MONITOR_READ_BYTES, proc.bytesAvailable())))
            if not raw:
                break
            try:
                text = self._monitor_stderr_decoder.decode(raw)
            except UnicodeDecodeError:
                self._note_monitor_error("Invalid UTF-8 in monitor stderr; evidence not decoded exactly")
                self._monitor_stderr_decoder.reset()
                self._monitor_stderr_text = ""
                changed = True
                continue
            self._monitor_stderr_text += text
            while "\n" in self._monitor_stderr_text:
                line, self._monitor_stderr_text = self._monitor_stderr_text.split("\n", 1)
                if line.strip():
                    self._note_monitor_error("Monitor stderr: " + line.strip())
                    changed = True
            if len(self._monitor_stderr_text) > event_monitor.MAX_ERROR_CHARS:
                self._note_monitor_error("Oversized stderr diagnostic; remainder discarded")
                self._monitor_stderr_text = ""
                changed = True
        if changed and self._current_view == "events":
            self.set_status(self._event_status())

    def _monitor_error(self, _error):
        if self._monitor:
            self._note_monitor_error(self._monitor.errorString(), partial=False)
            self._event_state = "Error"
            if not self._monitor_stopping:
                self.stop_monitoring()  # An errored monitor must not remain active.
            self.set_status(self._event_status())

    def _finalize_monitor(self, proc, *, unexpected=False):
        if self._monitor is not proc:
            return  # The finished signal and synchronous stop may both arrive.
        self._read_monitor()
        self._read_monitor_error()
        for message in self._monitor_stream.finish():
            self._note_monitor_error(message, incomplete=True)
        try:
            tail = self._monitor_stderr_decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            self._note_monitor_error("Unterminated UTF-8 sequence in monitor stderr")
            tail = ""
        if self._monitor_stderr_text or tail:
            self._note_monitor_error("Monitor stderr: " + (self._monitor_stderr_text + tail))
        self._monitor_stderr_text = ""
        if unexpected:
            self._note_monitor_error("Monitor exited unexpectedly", partial=False)
            self._event_state = "Error"
        elif self._event_state in ("Starting", "Monitoring"):
            self._event_state = "Stopped"
        self._monitor_stopped = udev_data.timestamp()
        self._monitor = None
        self._monitor_stopping = False
        proc.deleteLater()
        self._show_context_buttons()
        if self._current_view == "events":
            self._show_cached("events")

    def _monitor_finished(self, exitcode, exit_status):
        proc = self._monitor
        if proc is None:
            return
        unexpected = not self._monitor_stopping
        if unexpected:
            self._note_monitor_error(f"Monitor exited with code {exitcode}", partial=False)
        self._finalize_monitor(proc, unexpected=unexpected)

    def stop_monitoring(self):
        proc = self._monitor
        if proc is None:
            return
        self._monitor_stopping = True
        if proc.state() != QProcess.ProcessState.NotRunning:
            proc.terminate()
            if not proc.waitForFinished(1500):
                proc.kill()
                if not proc.waitForFinished(1000):
                    self._note_monitor_error("Monitor process did not confirm termination",
                                             partial=False)
                    self._event_state = "Error"
                    self._show_context_buttons()
                    self.set_status(self._event_status())
                    return  # Keep QProcess tracked; never claim it stopped.
        self._finalize_monitor(proc)

    def hideEvent(self, event):
        self.stop_monitoring()
        super().hideEvent(event)

    def closeEvent(self, event):
        self.stop_monitoring()
        if (self._monitor is not None and
                self._monitor.state() != QProcess.ProcessState.NotRunning):
            event.ignore()  # Cannot claim that a still-live monitor has stopped.
            return
        super().closeEvent(event)

    def export_view_specs(self):
        return [(k, _VIEW_SPECS[k]["label"]) for k in _VIEW_ORDER]

    def metadata_details_for_export(self, view, record):
        previous = self.info_text
        temporary = QTextEdit()
        self.info_text = temporary
        try:
            self._render_record_details(record, view)
            return temporary.toPlainText()
        finally:
            self.info_text = previous

    def export_selected_views(self, selected, *, include_metadata=False, parent=None):
        selected = [key for key in _VIEW_ORDER if key in set(selected)]
        if not selected:
            QMessageBox.information(parent or self, "Export", "Select at least one Udev Inspector view.")
            return
        flattened = []
        for key in selected:
            label = spec_label(key)
            result = self._results.get(key)
            if key == "events":
                status = self._event_state
                records = self._event_records if self._event_state != "Not Captured" else []
                details = f"Started: {self._monitor_started or 'Not Captured'}; ended: {self._monitor_stopped or 'Monitoring' if self._monitor_started else 'Not Captured'}; evicted: {self._event_evicted}; incomplete/rejected: {self._monitor_incomplete}; suppressed diagnostics: {self._monitor_errors_suppressed}; errors: {format_data(self._monitor_errors)}"
                acquired = self._monitor_started or "Not Captured"
                provider = ("udevadm monitor --udev --property (processed udev events)"
                            if self._monitor_started else
                            "Not Captured (configured provider: udevadm monitor --udev --property)")
                backend = "Not collected"  # No implicit version query during export.
            else:
                status = result.state if result is not None else "Not collected"
                records = result.records if result is not None else []
                acquired = result.acquired if result else "Not collected"
                provider = result.source if result else "Not collected"
                backend = result.version if result else "Not collected"
                details = ((result.message + " " + format_data(result.warnings)) if result else "No acquisition has been performed")
            def put(number, field, value):
                flattened.append({"view": label, "record": number, "field": field, "value": value})
            put("", "Acquisition state", status)
            put("", "Source / provider", provider)
            put("", "Backend version", backend)
            put("", "Acquired / capture start", acquired)
            put("", "Limitations / interval", details)
            if key == "events":
                put("", "Capture end", self._monitor_stopped or
                    ("Monitoring" if self._monitor_started else "Not Captured"))
                put("", "Retained event count", len(records))
                put("", "Evicted buffered events", self._event_evicted)
                put("", "Incomplete / rejected frames", self._monitor_incomplete)
                put("", "Suppressed monitor diagnostics", self._monitor_errors_suppressed)
                if (status in ("Error", "Unavailable", "Not Captured", "Partial") or
                    self._event_evicted or self._monitor_incomplete):
                    put("", "Capture completeness", "Not established")
            else:
                put("", "Acquired record count", len(records))
                if status in ("Error", "Unavailable", "Restricted", "Not collected", "Partial"):
                    put("", "Complete source inventory", "Not established")
            if key == "links" and result is not None:
                put("", "Link verification source", "Filesystem checks during Device Links acquisition")
                put("", "Link verification timing", "Individual verification timestamps in selected-record Metadata Details")
            if key == "hwdb" and result is not None:
                put("", "HWDB source-file acquisition", result.evidence.get("source_files_state", "Not collected"))
                compiled = result.evidence.get("compiled")
                if compiled is not None:
                    put("", "Compiled HWDB acquisition", compiled.state)
                    put("", "Compiled HWDB source / provider", compiled.source)
                    put("", "Compiled HWDB backend version", compiled.version)
                    put("", "Compiled HWDB inspected", compiled.acquired)
                    put("", "Compiled HWDB limitations", compiled.message)
                    for observation in compiled.evidence.get("locations", []):
                        put("", "Compiled location inspected", observation["path"])
                        put("", "Compiled location observation", observation.get("state", "Not reported"))
                        if observation.get("diagnostic"):
                            put("", "Compiled location diagnostic", observation["diagnostic"])
                    for item in compiled.records:
                        put("", "Compiled HWDB readable path", item["path"])
                        put("", "Compiled HWDB size", item["size"])
                        put("", "Compiled HWDB modified", item["modified"])
            for i, record in enumerate(records, 1):
                for field, title, *_ in _VIEW_SPECS[key]["columns"]:
                    put(i, title, record.get(field, "Not reported"))
                if include_metadata:
                    put(i, "Metadata Details", self.metadata_details_for_export(key, record))
        path = export_records_dialog(parent or self, APPLET_NAME, flattened,
                columns=[("view", "View"), ("record", "Record"), ("field", "Field"), ("value", "Value")])
        if path:
            self.set_status(f"Exported already-acquired Udev Inspector evidence to {path}")


def spec_label(key):
    return _VIEW_SPECS[key]["label"]


def format_reported_collection(record, field):
    """An absent S/G/W field family is not an explicitly reported empty list."""
    tag = {"symlinks": "S", "tags": "G", "current_tags": "W"}[field]
    if tag not in record.get("_present_fields", []):
        return "Not reported"
    values = record.get(field, [])
    if not values:
        return "[Reported empty list]"
    return ", ".join("[Reported empty entry]" if item == "" else str(item)
                     for item in values)


def format_data(value):
    if isinstance(value, (list, tuple)):
        return ", ".join(map(str, value)) if value else "[Reported empty list]"
    return str(value)


def create_applet(parent=None):
    return UdevInspectorTab(parent=parent)


def run_standalone():
    import sys
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QApplication, QMainWindow
    from ._support import STANDALONE_STYLESHEET
    app = QApplication(sys.argv)
    app.setApplicationName(APPLET_NAME)
    app.setOrganizationName(APPLET_ORGANIZATION_ID)
    icon = Path(__file__).resolve().parent / "icon.png"
    if icon.is_file():
        app.setWindowIcon(QIcon(str(icon)))
    # Kernel Modules 1.0.7 shell authority; the native Qt chooser model is unmodified.
    window = QMainWindow()
    window.setStyleSheet(STANDALONE_STYLESHEET)
    if icon.is_file():
        window.setWindowIcon(QIcon(str(icon)))
    window.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet")
    window.resize(1200, 780)
    inspector = create_applet()
    window.setCentralWidget(inspector)
    app.aboutToQuit.connect(inspector.stop_monitoring)
    window.show()
    return app.exec()
