# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
"""
Inspector Rabbit - Network Scanner Widget
Devices on your own networks, their services, new-device alerts and tailnet peers.
"""

import json
import os
import time

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox,
    QProgressBar, QPushButton, QSplitter, QTableWidgetItem, QTabWidget, QTextEdit, QVBoxLayout, QWidget,
)

from ..modules import net_scanner
from .components import apply_page_header_style
from .scan_common import (
    LookupWorker, banner, esc, log_box, make_table, section_label, separator, show_banner, stat_row,
)

ACCENT = "#22d3ee"

PORT_CHOICES = [
    ("Quick · top 20 ports", "quick"),
    ("Standard · top 100 + versions", "standard"),
    ("Deep · top 1000 + versions + OS", "deep"),
    ("Devices only · no port scan", "none"),
]


class NetworkScannerWidget(QWidget):
    send_to_graph = pyqtSignal(dict)
    status_message = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker = None
        self._result = None
        self._settings = {}
        self._setup_ui()
        self._refresh_networks()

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
        icon = QLabel("📡")
        icon.setFont(QFont("Ubuntu", 22))
        icon.setStyleSheet("border: none; background: transparent;")
        bl.addWidget(icon)
        vl = QVBoxLayout()
        vl.setSpacing(0)
        t1 = QLabel("Network Scanner")
        t1.setFont(QFont("Ubuntu", 15, QFont.Weight.Bold))
        t1.setStyleSheet("color: #e6edf3; border: none; background: transparent;")
        t2 = QLabel("Every device on your networks · open services & versions · new-device alerts · tailnet")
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

        lay.addWidget(section_label("NETWORK"))
        self.net_combo = QComboBox()
        self.net_combo.setFixedHeight(36)
        self.net_combo.currentIndexChanged.connect(self._on_net_changed)
        lay.addWidget(self.net_combo)
        self.custom_input = QLineEdit()
        self.custom_input.setPlaceholderText("192.168.1.0/24 · 10.0.0.5 · 192.168.1.10-50")
        self.custom_input.setFixedHeight(36)
        self.custom_input.setVisible(False)
        self.custom_input.returnPressed.connect(self._start)
        lay.addWidget(self.custom_input)

        lay.addWidget(section_label("SERVICE SCAN"))
        self.ports_combo = QComboBox()
        self.ports_combo.setFixedHeight(36)
        for label, _ in PORT_CHOICES:
            self.ports_combo.addItem(label)
        lay.addWidget(self.ports_combo)

        self.cb_tailnet = QCheckBox("Include Tailscale devices")
        self.cb_tailnet.setChecked(True)
        self.cb_public = QCheckBox("Allow public targets (authorised only)")
        for cb in (self.cb_tailnet, self.cb_public):
            cb.setStyleSheet("color: #e6edf3; font-size: 12px; border: none;")
            lay.addWidget(cb)

        self.scan_btn = QPushButton("📡  Scan Network")
        self.scan_btn.setObjectName("primaryBtn")
        self.scan_btn.setFixedHeight(42)
        self.scan_btn.setFont(QFont("Ubuntu", 12, QFont.Weight.Bold))
        self.scan_btn.clicked.connect(self._start)
        lay.addWidget(self.scan_btn)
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
        self.s_new = stat_row("New devices", lay, "#f85149")
        self.s_ports = stat_row("Open ports", lay, ACCENT)
        self.s_risks = stat_row("Risks", lay, "#e3b341")
        self.s_time = stat_row("Duration", lay, "#8b949e")

        lay.addWidget(separator())
        lay.addWidget(section_label("TOOLS"))
        self.caps_lbl = QLabel()
        self.caps_lbl.setWordWrap(True)
        self.caps_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.caps_lbl.setStyleSheet("color: #8b949e; font-size: 11px; border: none; background: transparent;")
        lay.addWidget(self.caps_lbl)

        row = QHBoxLayout()
        self.export_btn = QPushButton("💾 Export")
        self.export_btn.clicked.connect(self._export)
        self.reset_btn = QPushButton("↺ Reset baseline")
        self.reset_btn.setToolTip("Forget known devices; the next scan becomes the new baseline")
        self.reset_btn.clicked.connect(self._reset_baseline)
        for b in (self.export_btn, self.reset_btn):
            b.setFixedHeight(32)
            row.addWidget(b)
        lay.addLayout(row)
        self.graph_btn = QPushButton("🕸️ Send devices to Graph")
        self.graph_btn.setFixedHeight(32)
        self.graph_btn.clicked.connect(self._send_graph)
        lay.addWidget(self.graph_btn)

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
        self.banner = banner()
        lay.addWidget(self.banner)

        self.tabs = QTabWidget()
        dev_tab = QWidget()
        dl = QVBoxLayout(dev_tab)
        dl.setContentsMargins(0, 8, 0, 0)
        split = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(["", "IP address", "Name", "Vendor", "MAC address", "Open ports"], stretch_col=5)
        hh = self.table.horizontalHeader()
        for col, width in ((2, 230), (3, 220)):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
            self.table.setColumnWidth(col, width)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.itemSelectionChanged.connect(self._show_detail)
        split.addWidget(self.table)
        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setStyleSheet("QTextEdit { background: #010409; border: 1px solid #21262d; border-radius: 8px;"
                                  " color: #e6edf3; font-size: 12px; padding: 6px; }")
        self.detail.setHtml("<p style='color:#8b949e'>Select a device to see its services.</p>")
        split.addWidget(self.detail)
        split.setSizes([460, 200])
        dl.addWidget(split)
        self.tabs.addTab(dev_tab, "Devices")

        self.tail_table = make_table(["", "Device", "Tailscale IP", "OS", "Last seen"], stretch_col=1)
        self.tabs.addTab(self.tail_table, "Tailnet")
        lay.addWidget(self.tabs, 1)
        return panel

    # ── state ───────────────────────────────────────────────────────────────

    def _refresh_networks(self):
        self.net_combo.blockSignals(True)
        self.net_combo.clear()
        self.net_combo.addItem("All my networks", "auto")
        try:
            nets = net_scanner.local_networks()
        except Exception:
            nets = []
        for n in nets:
            if not n['scannable'] or n['kind'] == 'virtual':
                continue
            kind = {'wifi': 'Wi-Fi', 'ethernet': 'Ethernet'}.get(n['kind'], n['kind'])
            self.net_combo.addItem(f"{n['cidr']} · {kind} ({n['iface']})" + (" ★" if n['default'] else ""),
                                   n['cidr'])
        self.net_combo.addItem("Custom target…", "custom")
        self.net_combo.blockSignals(False)
        caps = net_scanner.capabilities()

        def mark(ok, name, hint=''):
            c = '#3fb950' if ok else '#e3b341'
            return f"<span style='color:{c}'>{'✔' if ok else '✖'}</span> {name}" + (f" <i>{hint}</i>" if hint and not ok else '')
        parts = [mark(caps['arp_scan'], 'arp-scan (fast layer-2 sweep)'),
                 mark(caps['nmap'], 'nmap'),
                 mark(caps['nmap_raw'], 'nmap raw sockets (SYN / OS scan)', 'run: ' + caps['setcap_hint']),
                 mark(caps['avahi'], 'mDNS names')]
        self.caps_lbl.setText('<br>'.join(parts))

    def _on_net_changed(self):
        self.custom_input.setVisible(self.net_combo.currentData() == "custom")

    def apply_settings(self, settings: dict):
        self._settings = dict(settings or {})
        depth = self._settings.get('netscan_ports')
        for i, (_, key) in enumerate(PORT_CHOICES):
            if key == depth:
                self.ports_combo.setCurrentIndex(i)

    # ── actions ─────────────────────────────────────────────────────────────

    def _target(self) -> str:
        data = self.net_combo.currentData()
        return self.custom_input.text().strip() if data == "custom" else data

    def _start(self):
        if self._worker and self._worker.isRunning():
            return
        target = self._target()
        if not target:
            self.log.append("Enter a network or address.")
            return
        s = dict(self._settings)
        s['netscan_ports'] = PORT_CHOICES[self.ports_combo.currentIndex()][1]
        s['netscan_allow_public'] = self.cb_public.isChecked()
        s['netscan_tailnet'] = self.cb_tailnet.isChecked()
        self.table.setRowCount(0)
        self.tail_table.setRowCount(0)
        self.detail.setHtml("<p style='color:#8b949e'>Scanning…</p>")
        show_banner(self.banner, "", ACCENT)
        self.log.clear()
        for w in (self.s_devices, self.s_new, self.s_ports, self.s_risks, self.s_time):
            w.setText("…")
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        self._started = time.time()
        self._live = 0
        self._worker = LookupWorker('netscan', target, s, self)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_ok.connect(self._on_result)
        self._worker.failed.connect(self._on_failed)
        self._worker.finished.connect(self._on_done)
        self._worker.start()
        self.status_message.emit(f"Network scan started: {target}")

    def _stop(self):
        if self._worker:
            self._worker.stop()
            self.log.append("Stopping…")

    def _on_progress(self, ev: dict):
        t = ev.get('type')
        if t == 'log':
            self.log.append(ev.get('message', ''))
        elif t == 'hit':
            self._live += 1
            self.s_devices.setText(str(self._live))
        elif t == 'progress' and ev.get('total'):
            self.progress.setRange(0, ev['total'])
            self.progress.setValue(ev.get('done', 0))

    def _on_failed(self, msg: str):
        self.log.append(f"✖ {msg}")
        show_banner(self.banner, msg, "#f85149")
        self.detail.setHtml("")
        self.status_message.emit(f"Network scan failed: {msg}")

    def _on_done(self):
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress.setVisible(False)

    def _on_result(self, r: dict):
        self._result = r
        self.s_devices.setText(str(r.get('total', 0)))
        self.s_new.setText(str(len(r.get('new_devices', []))))
        self.s_ports.setText(str(r.get('open_ports', 0)))
        self.s_risks.setText(str(len(r.get('risks', []))))
        self.s_time.setText(f"{r.get('duration', 0)} s")
        self._fill_devices(r.get('hosts', []))
        self._fill_tailnet(r.get('tailnet', []))
        for w in r.get('warnings', []):
            self.log.append(f"! {w}")

        msgs, color = [], ACCENT
        new = r.get('new_devices', [])
        if new:
            color = "#f85149"
            names = ', '.join(f"{d['ip']} ({d.get('vendor') or d.get('hostname') or 'unknown'})" for d in new[:4])
            msgs.append(f"⚠ {len(new)} new device(s) since the last scan: {names}" + (" …" if len(new) > 4 else ""))
        if r.get('risks'):
            color = color if new else "#e3b341"
            msgs.append(f"{len(r['risks'])} risky service(s) exposed; select a device to see why.")
        if any(n.get('first_scan') for n in r.get('networks', [])):
            msgs.append("First scan of this network saved as the baseline; new devices will be flagged from now on.")
        show_banner(self.banner, "\n".join(msgs), color)
        if r.get('stopped'):
            self.log.append("Stopped: results are partial.")
        self.detail.setHtml("<p style='color:#8b949e'>Select a device to see its services.</p>")
        self.status_message.emit(f"Network scan complete: {r.get('total', 0)} devices, "
                                 f"{len(new)} new, {len(r.get('risks', []))} risks")

    def _fill_devices(self, hosts):
        self.table.setRowCount(0)
        for h in hosts:
            row = self.table.rowCount()
            self.table.insertRow(row)
            tag, tag_col = "", "#8b949e"
            if h.get('new'):
                tag, tag_col = "NEW", "#f85149"
            elif h.get('is_gateway'):
                tag, tag_col = "ROUTER", "#e3b341"
            elif h.get('is_self'):
                tag, tag_col = "THIS PC", ACCENT
            risky = any(p.get('risk') for p in h.get('ports', []))
            ports = ', '.join(f"{p['port']} {p.get('service', '')}".strip() for p in h.get('ports', []))
            vals = [tag, h['ip'], h.get('hostname') or '—', h.get('vendor') or '—', h.get('mac') or '—',
                    ports or '—']
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if c == 0:
                    it.setForeground(QColor(tag_col))
                    it.setFont(QFont("Ubuntu", 9, QFont.Weight.Bold))
                elif c == 1:
                    it.setForeground(QColor(ACCENT))
                    it.setFont(QFont("Ubuntu Mono", 10, QFont.Weight.Bold))
                elif c == 4:
                    it.setFont(QFont("Ubuntu Mono", 10))
                    it.setForeground(QColor("#8b949e"))
                elif c == 5 and risky:
                    it.setForeground(QColor("#e3b341"))
                it.setData(Qt.ItemDataRole.UserRole, h)
                self.table.setItem(row, c, it)

    def _fill_tailnet(self, peers):
        self.tail_table.setRowCount(0)
        for p in peers:
            row = self.tail_table.rowCount()
            self.tail_table.insertRow(row)
            vals = ["●" if p['online'] else "○", p['hostname'] + (" · exit node" if p.get('exit_node') else ''),
                    p['ip'], p.get('os', ''), "online" if p['online'] else (p.get('last_seen') or '')[:16].replace('T', ' ')]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if c == 0:
                    it.setForeground(QColor("#3fb950" if p['online'] else "#6e7681"))
                self.tail_table.setItem(row, c, it)
        self.tabs.setTabText(1, f"Tailnet ({len(peers)})" if peers else "Tailnet")

    def _show_detail(self):
        items = self.table.selectedItems()
        if not items:
            return
        h = items[0].data(Qt.ItemDataRole.UserRole) or {}
        rows = [("IP address", h.get('ip')), ("Name", h.get('hostname')), ("Vendor", h.get('vendor')),
                ("MAC address", (h.get('mac') or '') + (" (randomised for privacy)" if h.get('randomized_mac') else '')),
                ("Operating system", h.get('os')), ("Network", h.get('network')),
                ("First seen", time.strftime('%Y-%m-%d %H:%M', time.localtime(h['first_seen'])) if h.get('first_seen') else '')]
        html = ["<table cellspacing='0' cellpadding='3'>"]
        for k, v in rows:
            if v:
                html.append(f"<tr><td style='color:#8b949e;padding-right:16px'>{k}</td><td>{esc(v)}</td></tr>")
        html.append("</table>")
        ports = h.get('ports', [])
        if ports:
            html.append("<p style='color:#8b949e;margin-top:10px'><b>OPEN SERVICES</b></p><table cellpadding='3'>")
            for p in ports:
                extra = ''
                if p.get('risk'):
                    extra = f"<span style='color:#e3b341'>⚠ {esc(p['risk'])}</span>"
                elif p.get('note'):
                    extra = f"<span style='color:#8b949e'>{esc(p['note'])}</span>"
                html.append(f"<tr><td style='color:{ACCENT}'><b>{p['port']}/{p.get('proto', 'tcp')}</b></td>"
                            f"<td>{esc(p.get('service', ''))}</td><td style='color:#8b949e'>{esc(p.get('product', ''))}</td>"
                            f"<td>{extra}</td></tr>")
            html.append("</table>")
        else:
            html.append("<p style='color:#8b949e'>No open ports found"
                        + (" (port scan was off)." if self._result and self._result.get('ports') == 'none' else ".")
                        + "</p>")
        self.detail.setHtml(''.join(html))

    def _export(self):
        if not self._result:
            self.log.append("Nothing to export yet.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export scan", os.path.expanduser(
            f"~/netscan_{time.strftime('%Y%m%d_%H%M')}.json"), "JSON (*.json)")
        if path:
            with open(path, 'w', encoding='utf-8') as fh:
                json.dump(self._result, fh, indent=2, default=str)
            self.log.append(f"Saved {path}")

    def _reset_baseline(self):
        if QMessageBox.question(self, "Reset baseline",
                                "Forget every known device? The next scan becomes the new baseline.") \
                == QMessageBox.StandardButton.Yes:
            net_scanner.forget_baseline()
            self.log.append("Baseline cleared.")

    def _send_graph(self):
        if not self._result:
            return
        for n in self._result.get('networks', []):
            self.send_to_graph.emit({'type': 'domain', 'id': f"net_{n['cidr']}", 'label': n['cidr']})
        for h in self._result.get('hosts', []):
            label = h['ip'] + (f"\n{h['hostname']}" if h.get('hostname') else (f"\n{h['vendor']}" if h.get('vendor') else ''))
            self.send_to_graph.emit({'type': 'ip', 'id': f"ip_{h['ip']}", 'label': label,
                                     'parent': f"net_{h.get('network')}", 'edge_label': 'device'})
        self.status_message.emit(f"Sent {len(self._result.get('hosts', []))} devices to the graph")
