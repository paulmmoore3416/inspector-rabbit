"""
Inspector Rabbit - Client Audit Report
One form for a client's identifiers and optional network / Bluetooth sweeps;
produces a risk-ranked, client-ready report (HTML, PDF, JSON).
"""

import json
import re

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit,
    QProgressBar, QPushButton, QScrollArea, QSpinBox, QSplitter, QTextBrowser, QVBoxLayout, QWidget,
)

from ..modules import audit_report
from ..modules.config import load_settings, save_settings
from .components import apply_page_header_style
from .scan_common import esc, log_box, section_label

ACCENT = "#f59e0b"


class AuditWorker(QThread):
    event = pyqtSignal(dict)
    finished_ok = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, client: dict, settings: dict, parent=None):
        super().__init__(parent)
        self.client, self.settings = client, settings
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        try:
            self.finished_ok.emit(audit_report.run_audit(self.client, self.settings,
                                                         should_stop=lambda: self._stop,
                                                         on_progress=self.event.emit))
        except Exception as e:
            self.failed.emit(str(e) or type(e).__name__)


def _lines(box: QPlainTextEdit):
    return [x.strip() for x in re.split(r'[\n,;]+', box.toPlainText()) if x.strip()]


class AuditWidget(QWidget):
    status_message = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker = None
        self._audit = None
        self._html = ''
        self._settings = load_settings()
        self._setup_ui()

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        bar = QFrame()
        apply_page_header_style(bar, ACCENT)
        bar.setFixedHeight(64)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(24, 12, 24, 12)
        icon = QLabel("📋")
        icon.setFont(QFont("Ubuntu", 22))
        icon.setStyleSheet("border: none; background: transparent;")
        bl.addWidget(icon)
        vl = QVBoxLayout()
        vl.setSpacing(0)
        t1 = QLabel("Client Audit Report")
        t1.setFont(QFont("Ubuntu", 15, QFont.Weight.Bold))
        t1.setStyleSheet("color: #e6edf3; border: none; background: transparent;")
        t2 = QLabel("Footprint, breaches, business domain, network and tracker sweep → one risk-ranked client report")
        t2.setStyleSheet("color: #8b949e; font-size: 11px; border: none; background: transparent;")
        vl.addWidget(t1)
        vl.addWidget(t2)
        bl.addLayout(vl)
        bl.addStretch()
        root.addWidget(bar)

        split = QSplitter()
        split.addWidget(self._form())
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(16, 16, 20, 16)
        self.preview = QTextBrowser()
        self.preview.setOpenLinks(False)
        self.preview.setStyleSheet("QTextBrowser { background: #ffffff; color: #111; border-radius: 8px; }")
        self.preview.setHtml("<div style='color:#555; padding:40px; font-family:sans-serif;'>"
                             "<h2>No report yet</h2><p>Fill in the client details on the left and press "
                             "<b>Run audit</b>. The finished report appears here, ready to export.</p></div>")
        rl.addWidget(self.preview, 1)
        ex = QHBoxLayout()
        self.btn_html = QPushButton("💾  Export HTML")
        self.btn_pdf = QPushButton("📄  Export PDF")
        self.btn_json = QPushButton("{ }  Export data (JSON)")
        for b, fn in ((self.btn_html, self._export_html), (self.btn_pdf, self._export_pdf),
                      (self.btn_json, self._export_json)):
            b.setEnabled(False)
            b.clicked.connect(fn)
            ex.addWidget(b)
        ex.addStretch()
        rl.addLayout(ex)
        split.addWidget(right)
        split.setSizes([440, 760])
        root.addWidget(split, 1)

    def _form(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setMinimumWidth(420)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        w = QWidget()
        w.setObjectName("auditForm")
        w.setStyleSheet("QWidget#auditForm { background: #010409; }")
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(6)

        def line(label, placeholder='', value=''):
            lay.addWidget(section_label(label))
            e = QLineEdit(value)
            e.setPlaceholderText(placeholder)
            e.setFixedHeight(32)
            lay.addWidget(e)
            return e

        def box(label, placeholder):
            lay.addWidget(section_label(label))
            b = QPlainTextEdit()
            b.setPlaceholderText(placeholder)
            b.setFixedHeight(54)
            b.setStyleSheet("QPlainTextEdit { background: #0d1117; border: 1px solid #30363d; border-radius: 6px;"
                            " color: #c9d1d9; }")
            lay.addWidget(b)
            return b

        self.client = line("CLIENT NAME", "Jane Example")
        self.auth = line("AUTHORISATION REFERENCE", "e.g. signed scope form AUTH-2026-001")
        self.prepared = line("PREPARED BY", "Your name", self._settings.get('auditor_name', ''))
        self.business = line("BUSINESS", "Your business name (optional)", self._settings.get('auditor_business', ''))
        self.emails = box("EMAIL ADDRESSES", "one per line")
        self.usernames = box("USERNAMES", "one per line")
        self.phones = box("PHONE NUMBERS", "one per line, with country code")
        self.domains = box("BUSINESS DOMAINS", "example.com")
        lay.addWidget(section_label("ON-SITE CHECKS"))
        nr = QHBoxLayout()
        self.do_net = QCheckBox("Network scan")
        nr.addWidget(self.do_net)
        self.net_ports = QComboBox()
        for label, val in (("quick ports", "quick"), ("standard ports", "standard"), ("deep (OS detection)", "deep")):
            self.net_ports.addItem(label, val)
        self.net_ports.setCurrentIndex(1)
        nr.addWidget(self.net_ports)
        lay.addLayout(nr)
        br = QHBoxLayout()
        self.do_bt = QCheckBox("Bluetooth tracker sweep")
        br.addWidget(self.do_bt)
        self.bt_secs = QSpinBox()
        self.bt_secs.setRange(5, 120)
        self.bt_secs.setValue(20)
        self.bt_secs.setSuffix(" s")
        br.addWidget(self.bt_secs)
        lay.addLayout(br)
        self.confirm = QCheckBox("I have signed written authorisation covering every person,\n"
                                 "network and device in this audit")
        self.confirm.setStyleSheet("color: #f0b429; font-weight: 600;")
        lay.addWidget(self.confirm)
        rb = QHBoxLayout()
        self.run_btn = QPushButton("▶  Run audit")
        self.run_btn.setObjectName("primaryBtn")
        self.run_btn.clicked.connect(self._run)
        self.stop_btn = QPushButton("■  Stop")
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(lambda: self._worker and self._worker.stop())
        rb.addWidget(self.run_btn)
        rb.addWidget(self.stop_btn)
        lay.addLayout(rb)
        self.progress = QProgressBar()
        self.progress.setFixedHeight(6)
        self.progress.setTextVisible(False)
        lay.addWidget(self.progress)
        self.log = log_box()
        lay.addWidget(self.log)
        lay.addStretch()
        scroll.setWidget(w)
        return scroll

    # ── Run ──────────────────────────────────────────────────────────────────

    def _run(self):
        client = {'name': self.client.text().strip(), 'authorisation': self.auth.text().strip(),
                  'emails': _lines(self.emails), 'usernames': _lines(self.usernames),
                  'phones': _lines(self.phones), 'domains': _lines(self.domains),
                  'netscan': self.do_net.isChecked(), 'netscan_ports': self.net_ports.currentData(),
                  'bluetooth': self.do_bt.isChecked(), 'bt_duration': self.bt_secs.value()}
        if not client['name']:
            return QMessageBox.information(self, "Audit", "Enter the client's name.")
        if not any(client[k] for k in ('emails', 'usernames', 'phones', 'domains', 'netscan', 'bluetooth')):
            return QMessageBox.information(self, "Audit", "Add at least one identifier or on-site check.")
        if not self.confirm.isChecked() or not client['authorisation']:
            return QMessageBox.warning(self, "Audit", "Record the authorisation reference and confirm you hold "
                                       "signed written authorisation before running an audit.")
        s = load_settings()
        s['auditor_name'], s['auditor_business'] = self.prepared.text().strip(), self.business.text().strip()
        try:
            save_settings(s)
        except OSError:
            pass
        self.log.clear()
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._worker = AuditWorker(client, s, self)
        self._worker.event.connect(self._on_event)
        self._worker.finished_ok.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()
        self.status_message.emit(f"Audit started for {client['name']}")

    def _on_event(self, e: dict):
        if e.get('type') == 'log':
            self.log.append(esc(e.get('message', '')))
        elif e.get('type') == 'progress':
            self.progress.setRange(0, max(1, e.get('total', 1)))
            self.progress.setValue(e.get('done', 0))

    def _on_done(self, audit: dict):
        self._audit = audit
        self._html = audit_report.render_html(audit, self.prepared.text().strip(), self.business.text().strip())
        self.preview.setHtml(self._html)
        for b in (self.btn_html, self.btn_pdf, self.btn_json):
            b.setEnabled(True)
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        n = sum(1 for f in audit['findings'] if f['severity'] in ('high', 'medium'))
        self.log.append(f"Done: {len(audit['findings'])} finding(s), {n} high/medium.")
        self.status_message.emit("Audit report ready")

    def _on_failed(self, msg: str):
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.log.append(f"✗ {esc(msg)}")

    # ── Export ───────────────────────────────────────────────────────────────

    def _name(self, ext):
        base = re.sub(r'[^A-Za-z0-9]+', '-', (self._audit or {}).get('client', {}).get('name', 'client')).strip('-')
        return f"audit-{base or 'client'}-{(self._audit or {}).get('finished', '')[:10]}.{ext}"

    def _save_path(self, ext, filt):
        path, _ = QFileDialog.getSaveFileName(self, "Export audit report", self._name(ext), filt)
        return path

    def _export_html(self):
        p = self._save_path('html', 'HTML (*.html)')
        if p:
            with open(p, 'w', encoding='utf-8') as f:
                f.write(self._html)
            self.status_message.emit(f"Saved {p}")

    def _export_pdf(self):
        p = self._save_path('pdf', 'PDF (*.pdf)')
        if p:
            audit_report.html_to_pdf(self._html, p)
            self.status_message.emit(f"Saved {p}")

    def _export_json(self):
        p = self._save_path('json', 'JSON (*.json)')
        if p:
            with open(p, 'w', encoding='utf-8') as f:
                json.dump(self._audit, f, indent=2, default=str)
            self.status_message.emit(f"Saved {p}")

    def apply_settings(self, settings: dict):
        self._settings = dict(settings or {})
