# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
"""
Inspector Rabbit - Bluetooth & Tracker Detection Widget
Nearby Bluetooth devices, item-tracker detection and "is something following me" alerts.
"""

import json
import os
import time

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QCheckBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QMessageBox, QProgressBar, QPushButton,
    QSpinBox, QSplitter, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)

from ..modules import bt_scanner
from .components import apply_page_header_style
from .scan_common import (
    LookupWorker, banner, esc, log_box, make_table, section_label, separator, show_banner, stat_row,
)

ACCENT = "#60a5fa"


def _bars(rssi) -> str:
    if rssi is None:
        return "—"
    n = 4 if rssi >= -55 else 3 if rssi >= -70 else 2 if rssi >= -85 else 1
    return "▮" * n + "▯" * (4 - n) + f"  {rssi}"


class BluetoothWidget(QWidget):
    status_message = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker = None
        self._result = None
        self._settings = {}
        self._rounds = 0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._start)
        self._setup_ui()
        self._refresh_adapter()

    # ── UI ───────────────────────────────────────────────────────────────────

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._topbar())
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(self._left_panel())
        body.addWidget(self._right_panel(), 1)
        root.addLayout(body, 1)

    def _topbar(self) -> QFrame:
        bar = QFrame()
        apply_page_header_style(bar, ACCENT)
        bar.setFixedHeight(64)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(24, 12, 24, 12)
        icon = QLabel("📶")
        icon.setFont(QFont("Ubuntu", 22))
        icon.setStyleSheet("border: none; background: transparent;")
        bl.addWidget(icon)
        vl = QVBoxLayout()
        vl.setSpacing(0)
        t1 = QLabel("Bluetooth & Trackers")
        t1.setFont(QFont("Ubuntu", 15, QFont.Weight.Bold))
        t1.setStyleSheet("color: #e6edf3; border: none; background: transparent;")
        t2 = QLabel("Nearby devices · AirTag, SmartTag, Tile, Chipolo & Find Hub detection · follow alerts")
        t2.setStyleSheet("color: #8b949e; font-size: 11px; border: none; background: transparent;")
        vl.addWidget(t1)
        vl.addWidget(t2)
        bl.addLayout(vl)
        bl.addStretch()
        return bar

    def _left_panel(self) -> QFrame:
        panel = QFrame()
        panel.setFixedWidth(310)
        panel.setStyleSheet("QFrame { background: #010409; border-right: 1px solid #21262d; }")
        lay = QVBoxLayout(panel)
        lay.setContentsMargins(16, 18, 16, 18)
        lay.setSpacing(10)

        lay.addWidget(section_label("SCAN"))
        row = QHBoxLayout()
        lbl = QLabel("Scan length")
        lbl.setStyleSheet("color: #e6edf3; font-size: 12px; border: none;")
        self.dur_spin = QSpinBox()
        self.dur_spin.setRange(5, 60)
        self.dur_spin.setValue(12)
        self.dur_spin.setSuffix(" s")
        self.dur_spin.setFixedHeight(32)
        row.addWidget(lbl)
        row.addStretch()
        row.addWidget(self.dur_spin)
        lay.addLayout(row)

        self.scan_btn = QPushButton("📶  Scan Now")
        self.scan_btn.setObjectName("primaryBtn")
        self.scan_btn.setFixedHeight(42)
        self.scan_btn.setFont(QFont("Ubuntu", 12, QFont.Weight.Bold))
        self.scan_btn.clicked.connect(self._start)
        lay.addWidget(self.scan_btn)

        wrow = QHBoxLayout()
        self.cb_watch = QCheckBox("Watch: repeat every")
        self.cb_watch.setStyleSheet("color: #e6edf3; font-size: 12px; border: none;")
        self.cb_watch.toggled.connect(self._toggle_watch)
        self.every_spin = QSpinBox()
        self.every_spin.setRange(1, 30)
        self.every_spin.setValue(2)
        self.every_spin.setSuffix(" min")
        self.every_spin.setFixedHeight(32)
        wrow.addWidget(self.cb_watch)
        wrow.addStretch()
        wrow.addWidget(self.every_spin)
        lay.addLayout(wrow)
        hint = QLabel("Leave Watch on while you move around (car, café, office). A tracker that keeps "
                      "showing up is flagged as possibly following you.")
        hint.setWordWrap(True)
        hint.setStyleSheet("color: #8b949e; font-size: 11px; border: none;")
        lay.addWidget(hint)

        self.stop_btn = QPushButton("⛔  Stop")
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setFixedHeight(34)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop)
        lay.addWidget(self.stop_btn)
        self.progress = QProgressBar()
        self.progress.setFixedHeight(6)
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        lay.addWidget(self.progress)

        lay.addWidget(separator())
        lay.addWidget(section_label("SUMMARY"))
        self.s_devices = stat_row("Devices", lay, ACCENT)
        self.s_trackers = stat_row("Trackers", lay, "#e3b341")
        self.s_alerts = stat_row("Follow alerts", lay, "#f85149")
        self.s_rounds = stat_row("Scans", lay, "#8b949e")

        lay.addWidget(separator())
        lay.addWidget(section_label("ADAPTER"))
        self.adapter_lbl = QLabel()
        self.adapter_lbl.setWordWrap(True)
        self.adapter_lbl.setStyleSheet("color: #8b949e; font-size: 11px; border: none;")
        lay.addWidget(self.adapter_lbl)

        brow = QHBoxLayout()
        self.export_btn = QPushButton("💾 Export")
        self.export_btn.clicked.connect(self._export)
        self.forget_btn = QPushButton("↺ Clear history")
        self.forget_btn.setToolTip("Forget past tracker sightings")
        self.forget_btn.clicked.connect(self._forget)
        for b in (self.export_btn, self.forget_btn):
            b.setFixedHeight(32)
            brow.addWidget(b)
        lay.addLayout(brow)

        lay.addWidget(section_label("LOG"))
        self.log = log_box()
        lay.addWidget(self.log, 1)
        return panel

    def _right_panel(self) -> QWidget:
        panel = QWidget()
        panel.setStyleSheet("background: #0d1117;")
        lay = QVBoxLayout(panel)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)
        self.alert_banner = banner()
        self.tracker_banner = banner()
        lay.addWidget(self.alert_banner)
        lay.addWidget(self.tracker_banner)
        split = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(["Signal", "~Distance", "Name", "What it is", "Maker", "Address"], stretch_col=3)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.table.setColumnWidth(4, 200)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.itemSelectionChanged.connect(self._show_detail)
        split.addWidget(self.table)
        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setStyleSheet("QTextEdit { background: #010409; border: 1px solid #21262d; border-radius: 8px;"
                                  " color: #e6edf3; font-size: 12px; padding: 6px; }")
        self.detail.setHtml(
            "<p style='color:#8b949e'>Press <b>Scan Now</b>. Random-looking addresses are normal: phones and "
            "trackers rotate them for privacy. Distance is a rough estimate from signal strength.</p>")
        split.addWidget(self.detail)
        split.setSizes([480, 180])
        lay.addWidget(split, 1)
        return panel

    # ── state ───────────────────────────────────────────────────────────────

    def _refresh_adapter(self):
        a = bt_scanner.adapter_status()
        if not a['present']:
            self.adapter_lbl.setText("✖ No Bluetooth adapter found")
        elif a['powered'] is False:
            self.adapter_lbl.setText("✖ Adapter is off. Turn it on: bluetoothctl power on")
        else:
            self.adapter_lbl.setText(f"✔ {a.get('name') or 'Adapter'} {a.get('address', '')}  ·  ready")

    def apply_settings(self, settings: dict):
        self._settings = dict(settings or {})
        if self._settings.get('bt_duration'):
            self.dur_spin.setValue(int(self._settings['bt_duration']))

    # ── actions ─────────────────────────────────────────────────────────────

    def _toggle_watch(self, on: bool):
        if on:
            self._timer.start(self.every_spin.value() * 60_000)
            self.log.append(f"Watch mode on: scanning every {self.every_spin.value()} min.")
            self.stop_btn.setEnabled(True)
            self._start()
        else:
            self._timer.stop()
            self.log.append("Watch mode off.")
            if not (self._worker and self._worker.isRunning()):
                self.stop_btn.setEnabled(False)

    def _start(self):
        if self._worker and self._worker.isRunning():
            return
        s = dict(self._settings)
        s['bt_duration'] = self.dur_spin.value()
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress.setVisible(True)
        self.progress.setRange(0, self.dur_spin.value())
        self.progress.setValue(0)
        self._live = 0
        self._worker = LookupWorker('bluetooth', str(self.dur_spin.value()), s, self)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_ok.connect(self._on_result)
        self._worker.failed.connect(self._on_failed)
        self._worker.finished.connect(self._on_done)
        self._worker.start()
        self.status_message.emit("Bluetooth scan started")

    def _stop(self):
        if self.cb_watch.isChecked():
            self.cb_watch.setChecked(False)
        if self._worker and self._worker.isRunning():
            self._worker.stop()
            self.log.append("Stopping…")
        else:
            self.stop_btn.setEnabled(False)

    def _on_progress(self, ev: dict):
        if ev.get('type') == 'progress':
            self.progress.setValue(ev.get('done', 0))
        elif ev.get('type') == 'hit':
            self._live += 1
            self.s_devices.setText(str(self._live))
        elif ev.get('type') == 'log':
            self.log.append(ev.get('message', ''))

    def _on_failed(self, msg: str):
        self.log.append(f"✖ {msg}")
        show_banner(self.alert_banner, msg, "#f85149")
        self._refresh_adapter()
        self.status_message.emit(f"Bluetooth scan failed: {msg}")

    def _on_done(self):
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(self.cb_watch.isChecked())
        self.progress.setVisible(False)

    def _on_result(self, r: dict):
        self._result = r
        self._rounds += 1
        real = [t for t in r.get('trackers', []) if t['confidence'] == 'high']
        self.s_devices.setText(str(r.get('total', 0)))
        self.s_trackers.setText(str(len(real)))
        self.s_alerts.setText(str(len(r.get('alerts', []))))
        self.s_rounds.setText(str(self._rounds))
        self.log.append(f"[{time.strftime('%H:%M:%S')}] {r.get('total', 0)} device(s), {len(real)} tracker(s)")

        alerts = r.get('alerts', [])
        if alerts:
            show_banner(self.alert_banner, "⚠ " + "\n⚠ ".join(a['message'] for a in alerts)
                        + "\nLook through your bag, car and clothing. On iPhone or Android you can also "
                          "use the built-in tracker scan.", "#f85149")
            self.status_message.emit(f"⚠ Possible tracker following you: {alerts[0]['type']}")
        else:
            show_banner(self.alert_banner, "", ACCENT)
        if real:
            show_banner(self.tracker_banner, f"{len(real)} item tracker(s) nearby: "
                        + ', '.join(f"{t['type']} (~{t.get('distance_m') or '?'} m, seen {t['seen_count']}×)"
                                    for t in real[:4])
                        + ". Nearby trackers are common (other people's keys and bags); repeated sightings "
                          "while you move are what matter. Turn on Watch.", "#e3b341")
        elif not alerts:
            show_banner(self.tracker_banner, f"✔ No item trackers detected nearby ({r.get('total', 0)} devices checked).",
                        "#3fb950")
        else:
            show_banner(self.tracker_banner, "", ACCENT)
        self._fill(r.get('devices', []))
        if not alerts:
            self.status_message.emit(f"Bluetooth scan complete: {r.get('total', 0)} devices, {len(real)} trackers")

    def _fill(self, devices):
        self.table.setRowCount(0)
        for d in devices:
            row = self.table.rowCount()
            self.table.insertRow(row)
            trk = d.get('tracker')
            hot = trk and trk['confidence'] == 'high'
            kind = d.get('kind') or ', '.join(d.get('services', [])[:2]) or '—'
            dist = f"{d['distance_m']} m" if d.get('distance_m') is not None else "far"
            vals = [_bars(d.get('rssi')), dist, d.get('name') or '—', ("🏷️ " if hot else "") + kind,
                    d.get('manufacturer') or '—', d['address']]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                it.setData(Qt.ItemDataRole.UserRole, d)
                if c == 0:
                    it.setForeground(QColor(ACCENT))
                    it.setFont(QFont("Ubuntu Mono", 10))
                elif c == 5:
                    it.setFont(QFont("Ubuntu Mono", 10))
                    it.setForeground(QColor("#8b949e"))
                if hot and c in (2, 3):
                    it.setForeground(QColor("#f85149" if d.get('following') else "#e3b341"))
                    it.setFont(QFont("Ubuntu", 10, QFont.Weight.Bold))
                self.table.setItem(row, c, it)

    def _show_detail(self):
        items = self.table.selectedItems()
        if not items:
            return
        d = items[0].data(Qt.ItemDataRole.UserRole) or {}
        rows = [("Address", d.get('address')), ("Name", d.get('name')), ("What it is", d.get('kind')),
                ("Maker", d.get('manufacturer')),
                ("Signal", f"{d.get('rssi')} dBm ({d.get('signal')}), strongest {d.get('max_rssi')} dBm"
                 if d.get('rssi') is not None else ''),
                ("Distance", f"~{d['distance_m']} m (rough)" if d.get('distance_m') is not None else 'more than ~30 m'),
                ("Services", ', '.join(d.get('services', []))),
                ("Maker data", ', '.join(f"{k}: {v[:40]}" for k, v in (d.get('manufacturer_data') or {}).items()))]
        html = ["<table cellpadding='3'>"]
        for k, v in rows:
            if v:
                html.append(f"<tr><td style='color:#8b949e;padding-right:16px'>{k}</td><td>{esc(v)}</td></tr>")
        html.append("</table>")
        t = d.get('tracker')
        if t:
            col = '#f85149' if d.get('following') else ('#e3b341' if t['confidence'] == 'high' else '#8b949e')
            html.append(f"<p style='color:{col};margin-top:8px'><b>{esc(t['type'])}</b>: {esc(t['note'])}</p>")
        self.detail.setHtml(''.join(html))

    def _export(self):
        if not self._result:
            self.log.append("Nothing to export yet.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export scan", os.path.expanduser(
            f"~/bluetooth_{time.strftime('%Y%m%d_%H%M')}.json"), "JSON (*.json)")
        if path:
            with open(path, 'w', encoding='utf-8') as fh:
                json.dump(self._result, fh, indent=2, default=str)
            self.log.append(f"Saved {path}")

    def _forget(self):
        if QMessageBox.question(self, "Clear history", "Forget all past tracker sightings?") \
                == QMessageBox.StandardButton.Yes:
            bt_scanner.forget_history()
            self.log.append("Sighting history cleared.")
