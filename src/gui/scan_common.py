# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
"""
Inspector Rabbit - shared pieces for the Network Scanner and Bluetooth pages:
a background worker around the headless lookups and a few styled widgets.
"""

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFrame, QHBoxLayout, QHeaderView, QLabel, QTableWidget, QTextEdit,
)

from ..modules.lookups import run_lookup


class LookupWorker(QThread):
    """Runs one headless lookup off the UI thread and streams its progress events."""
    progress = pyqtSignal(dict)
    finished_ok = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, module: str, target: str, settings: dict, parent=None):
        super().__init__(parent)
        self.module, self.target, self.settings = module, target, dict(settings or {})
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        try:
            res = run_lookup(self.module, self.target, self.settings,
                             should_stop=lambda: self._stop, on_progress=self.progress.emit)
            self.finished_ok.emit(res)
        except Exception as e:          # surface every failure in the UI
            self.failed.emit(str(e) or type(e).__name__)


def section_label(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setStyleSheet("color: #8b949e; font-size: 10px; font-weight: 700; letter-spacing: 1px;"
                      " border: none; background: transparent;")
    return lbl


def separator() -> QFrame:
    f = QFrame()
    f.setFrameShape(QFrame.Shape.HLine)
    f.setStyleSheet("background: #21262d; max-height: 1px; border: none;")
    return f


def stat_row(label: str, layout, accent: str) -> QLabel:
    row = QHBoxLayout()
    lbl = QLabel(label)
    lbl.setStyleSheet("color: #8b949e; font-size: 11px; border: none; background: transparent;")
    lbl.setFixedWidth(104)
    val = QLabel("—")
    val.setFont(QFont("Ubuntu Mono", 10))
    val.setStyleSheet(f"color: {accent}; font-size: 12px; font-weight: 700; border: none; background: transparent;")
    row.addWidget(lbl)
    row.addWidget(val, 1)
    layout.addLayout(row)
    return val


def make_table(headers, stretch_col: int = -1) -> QTableWidget:
    t = QTableWidget()
    t.setColumnCount(len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setAlternatingRowColors(True)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    t.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    t.verticalHeader().setVisible(False)
    t.setSortingEnabled(False)
    t.setFont(QFont("Ubuntu", 10))
    hh = t.horizontalHeader()
    hh.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    if stretch_col >= 0:
        hh.setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
    t.setStyleSheet("""
        QTableWidget { background: #0d1117; alternate-background-color: #111722; border: 1px solid #21262d;
                       color: #e6edf3; gridline-color: #21262d; selection-background-color: #1f3a5f; }
        QHeaderView::section { background: #010409; color: #8b949e; border: none;
                               border-bottom: 1px solid #21262d; padding: 6px; font-weight: 600; }
    """)
    return t


def log_box() -> QTextEdit:
    box = QTextEdit()
    box.setReadOnly(True)
    box.setFont(QFont("Ubuntu Mono", 10))
    box.setStyleSheet("QTextEdit { background: #010409; border: 1px solid #21262d; border-radius: 8px;"
                      " color: #8b949e; font-size: 11px; }")
    box.setMinimumHeight(90)
    return box


def banner() -> QLabel:
    lbl = QLabel()
    lbl.setWordWrap(True)
    lbl.setVisible(False)
    return lbl


def show_banner(lbl: QLabel, text: str, color: str) -> None:
    if not text:
        lbl.setVisible(False)
        return
    r, g, b = int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)
    lbl.setStyleSheet(f"color: {color}; background: rgba({r},{g},{b},34); border: 1px solid rgba({r},{g},{b},110);"
                      " border-radius: 8px; padding: 10px 14px; font-size: 12px; font-weight: 600;")
    lbl.setText(text)
    lbl.setVisible(True)


def esc(text) -> str:
    return str(text).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
