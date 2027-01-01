"""
Inspector Rabbit - Onion Search
Your own dark-web search engine: a big search bar over a private full-text index
of onion services, plus the crawler that builds it (isolated in Podman when
available, otherwise in-app through Inspector Rabbit's private Tor).
"""

import json
import shutil
import signal
import subprocess
import time
from pathlib import Path

from PyQt6.QtCore import QThread, QUrl, pyqtSignal
from PyQt6.QtGui import QFont, QGuiApplication
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QProgressBar,
    QPushButton, QSpinBox, QSplitter, QTextBrowser, QVBoxLayout, QWidget,
)

from ..modules import onion_engine as oe
from .components import apply_page_header_style
from .scan_common import banner, esc, log_box, section_label, separator, show_banner, stat_row

ACCENT = "#a78bfa"
CRAWL_SH = Path(__file__).resolve().parents[2] / 'deploy' / 'onion-search' / 'crawl.sh'
PAGE_SIZE = 20


def podman_available() -> bool:
    return bool(shutil.which('podman')) and CRAWL_SH.exists()


class CrawlWorker(QThread):
    """Runs a crawl, either in the isolated Podman containers or in-app over the private Tor."""
    event = pyqtSignal(dict)
    finished_ok = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, mode: str, opts: dict, parent=None):
        super().__init__(parent)
        self.mode, self.opts = mode, opts
        self._stop = False
        self._proc = None

    def stop(self):
        self._stop = True
        if self._proc and self._proc.poll() is None:
            self._proc.send_signal(signal.SIGTERM)

    def run(self):
        try:
            (self._run_podman if self.mode == 'podman' else self._run_inapp)()
        except Exception as e:
            self.failed.emit(str(e) or type(e).__name__)

    def _run_podman(self):
        o = self.opts
        args = [str(CRAWL_SH), '--max-pages', str(o['max_pages']), '--max-sites', str(o['max_sites']),
                '--per-site', str(o['per_site']), '--depth', str(o['depth'])]
        if not o['use_ahmia']:
            args.append('--no-ahmia')
        for s in o['seeds']:
            args += ['--seed', s]
        self.event.emit({'type': 'log', 'message': 'Starting the isolated crawler (first run builds two small images)…'})
        self._proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        result = None
        for line in self._proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                if not line.startswith(('[notice]', 'STEP', '-->')):
                    self.event.emit({'type': 'log', 'message': line[:300]})
                continue
            if e.get('type') == 'done':
                result = e.get('result') or {}
            elif e.get('type') == 'error':
                self.failed.emit(e.get('message', 'crawl failed'))
                return
            else:
                self.event.emit(e)
        code = self._proc.wait()
        if result is not None:
            self.finished_ok.emit(result)
        elif self._stop:
            self.finished_ok.emit({'stopped': True})
        else:
            self.failed.emit(f'crawler exited with code {code}')

    def _run_inapp(self):
        from ..modules import tor_manager
        o = self.opts
        self.event.emit({'type': 'log', 'message': 'Starting Inspector Rabbit\'s private Tor…'})
        port = tor_manager.ensure_running(lambda p: self.event.emit({'type': 'log', 'message': f'Tor {p}%'}))
        r = oe.Crawler(f'127.0.0.1:{port}', per_site=o['per_site'], depth=o['depth'], max_pages=o['max_pages'],
                       max_sites=o['max_sites'], on_progress=self.event.emit,
                       should_stop=lambda: self._stop).run(o['seeds'], o['use_ahmia'])
        self.finished_ok.emit(r)


class OnionSearchWidget(QWidget):
    status_message = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker = None
        self._index = None
        self._query = ''
        self._offset = 0
        self._settings = {}
        self._setup_ui()
        self._refresh_stats()

    # ── UI ───────────────────────────────────────────────────────────────────

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._topbar())
        split = QSplitter()
        split.addWidget(self._search_panel())
        split.addWidget(self._crawler_panel())
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        split.setSizes([900, 340])
        root.addWidget(split, 1)

    def _topbar(self) -> QFrame:
        bar = QFrame()
        apply_page_header_style(bar, ACCENT)
        bar.setFixedHeight(64)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(24, 12, 24, 12)
        icon = QLabel("🧅")
        icon.setFont(QFont("Ubuntu", 22))
        icon.setStyleSheet("border: none; background: transparent;")
        bl.addWidget(icon)
        vl = QVBoxLayout()
        vl.setSpacing(0)
        t1 = QLabel("Onion Search")
        t1.setFont(QFont("Ubuntu", 15, QFont.Weight.Bold))
        t1.setStyleSheet("color: #e6edf3; border: none; background: transparent;")
        t2 = QLabel("Your own dark-web search engine · private index · Tor only · text only · abuse filter on")
        t2.setStyleSheet("color: #8b949e; font-size: 11px; border: none; background: transparent;")
        vl.addWidget(t1)
        vl.addWidget(t2)
        bl.addLayout(vl)
        bl.addStretch()
        self.tor_label = QLabel("")
        self.tor_label.setStyleSheet("color: #8b949e; font-size: 11px; border: none; background: transparent;")
        bl.addWidget(self.tor_label)
        return bar

    def _search_panel(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(28, 22, 20, 16)
        lay.setSpacing(10)
        row = QHBoxLayout()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText('Search the onion index…   e.g.  ransomware leak   "exact phrase"   crypt*')
        self.search_box.setFixedHeight(48)
        self.search_box.setStyleSheet(
            f"QLineEdit {{ background: #0d1117; border: 2px solid #30363d; border-radius: 24px; padding: 0 20px;"
            f" color: #e6edf3; font-size: 15px; }} QLineEdit:focus {{ border-color: {ACCENT}; }}")
        self.search_box.returnPressed.connect(self._search)
        row.addWidget(self.search_box, 1)
        self.search_btn = QPushButton("🔍  Search")
        self.search_btn.setObjectName("primaryBtn")
        self.search_btn.setFixedHeight(48)
        self.search_btn.setMinimumWidth(120)
        self.search_btn.clicked.connect(self._search)
        row.addWidget(self.search_btn)
        lay.addLayout(row)

        self.meta = QLabel("")
        self.meta.setStyleSheet("color: #8b949e; font-size: 11px; padding-left: 20px;")
        lay.addWidget(self.meta)
        self.notice = banner()
        lay.addWidget(self.notice)

        self.results = QTextBrowser()
        self.results.setOpenLinks(False)
        self.results.anchorClicked.connect(self._anchor)
        self.results.setStyleSheet("QTextBrowser { background: #0d1117; border: 1px solid #21262d;"
                                   " border-radius: 10px; padding: 8px; color: #c9d1d9; }")
        lay.addWidget(self.results, 1)

        safety = QLabel("🛡️  Results are untrusted text from anonymous sites. Addresses are only copied, never opened. "
                        "Open them in Tor Browser if you must, and never enter personal details, log in, download "
                        "files or buy anything.")
        safety.setWordWrap(True)
        safety.setStyleSheet("color: #8b949e; font-size: 11px;")
        lay.addWidget(safety)
        self._welcome()
        return w

    def _crawler_panel(self) -> QWidget:
        w = QWidget()
        w.setMinimumWidth(300)
        w.setObjectName("crawlPanel")
        w.setStyleSheet("QWidget#crawlPanel { background: #010409; }")
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 18, 16, 16)
        lay.setSpacing(8)
        lay.addWidget(section_label("INDEX"))
        self.st_pages = stat_row("Pages", lay, ACCENT)
        self.st_sites = stat_row("Sites", lay, "#3fb950")
        self.st_blocked = stat_row("Blocked sites", lay, "#f85149")
        self.st_last = stat_row("Last crawl", lay, "#8b949e")
        lay.addWidget(separator())
        lay.addWidget(section_label("CRAWLER"))

        self.mode = QComboBox()
        if podman_available():
            self.mode.addItem("🔒 Isolated (Podman, recommended)", "podman")
        self.mode.addItem("In-app (private Tor)", "inapp")
        lay.addWidget(self.mode)

        def spin(label, lo, hi, val):
            r = QHBoxLayout()
            lb = QLabel(label)
            lb.setStyleSheet("color: #8b949e; font-size: 11px;")
            r.addWidget(lb)
            sp = QSpinBox()
            sp.setRange(lo, hi)
            sp.setValue(val)
            sp.setFixedWidth(90)
            r.addStretch()
            r.addWidget(sp)
            lay.addLayout(r)
            return sp
        self.max_pages = spin("Pages this run", 10, 20000, 400)
        self.max_sites = spin("Sites this run", 1, 5000, 120)
        self.per_site = spin("Pages per site", 1, 200, 12)
        self.depth = spin("Link depth", 0, 5, 2)
        self.use_ahmia = QCheckBox("Discover sites from Ahmia's directory")
        self.use_ahmia.setChecked(True)
        lay.addWidget(self.use_ahmia)
        self.seeds = QPlainTextEdit()
        self.seeds.setPlaceholderText("Extra start addresses, one per line (http://…onion/)")
        self.seeds.setFixedHeight(70)
        self.seeds.setStyleSheet("QPlainTextEdit { background: #0d1117; border: 1px solid #30363d;"
                                 " border-radius: 6px; color: #c9d1d9; font-size: 11px; }")
        lay.addWidget(self.seeds)

        btns = QHBoxLayout()
        self.crawl_btn = QPushButton("▶  Crawl")
        self.crawl_btn.setObjectName("successBtn")
        self.crawl_btn.clicked.connect(self._start_crawl)
        self.stop_btn = QPushButton("■  Stop")
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_crawl)
        btns.addWidget(self.crawl_btn)
        btns.addWidget(self.stop_btn)
        lay.addLayout(btns)
        self.progress = QProgressBar()
        self.progress.setFixedHeight(6)
        self.progress.setTextVisible(False)
        lay.addWidget(self.progress)
        self.log = log_box()
        lay.addWidget(self.log, 1)
        clear = QPushButton("Clear index")
        clear.clicked.connect(self._clear_index)
        lay.addWidget(clear)
        return w

    # ── Search ───────────────────────────────────────────────────────────────

    def _idx(self):
        if self._index is None:
            self._index = oe.Index()
        return self._index

    def _welcome(self):
        self.results.setHtml(
            "<div style='color:#8b949e; padding:30px; text-align:center;'>"
            "<p style='font-size:30px;'>🧅</p><p style='font-size:15px; color:#e6edf3;'>Search your private onion index</p>"
            "<p>Build or grow the index with <b>Crawl</b> on the right. Searches run locally and instantly; "
            "nothing you type here leaves your computer.</p></div>")

    def _search(self, more: bool = False):
        q = self.search_box.text().strip()
        if not q:
            return
        if not more:
            self._query, self._offset, self._parts, self._urls = q, 0, [], {}
        try:
            r = self._idx().search(self._query, PAGE_SIZE, self._offset)
        except Exception as e:
            show_banner(self.notice, f"Search failed: {e}", "#f85149")
            return
        if r.get('refused'):
            show_banner(self.notice, "⛔ Search refused. " + r['message'], "#f85149")
            self.results.setHtml("")
            self.meta.setText("")
            return
        show_banner(self.notice, "", "")
        total = r['total']
        self.meta.setText(f"{total:,} result(s) · {r.get('ms', 0)} ms" if total else "No results")
        if not total:
            self.results.setHtml("<p style='color:#8b949e; padding:20px;'>No pages match. Try fewer words, "
                                 "a trailing * for prefixes, or crawl more sites.</p>")
            return
        html = []
        for i, res in enumerate(r['results'], self._offset + 1):
            snippet = esc(res['snippet'] or res['description'])
            snippet = snippet.replace('[', f"<b style='color:{ACCENT};'>").replace(']', '</b>')
            when = time.strftime('%Y-%m-%d', time.localtime(res['fetched'])) if res.get('fetched') else ''
            html.append(
                f"<div style='margin:6px 4px 16px 4px;'>"
                f"<div style='font-size:14px; color:#e6edf3; font-weight:600;'>{esc(res['title'][:140])}</div>"
                f"<div style='font-family:monospace; font-size:11px; color:#3fb950;'>{esc(res['url'][:120])}"
                f" &nbsp;<a href='copy:{i}' style='color:#58a6ff;'>copy</a></div>"
                f"<div style='font-size:12px; color:#c9d1d9;'>{snippet}</div>"
                f"<div style='font-size:10px; color:#6e7681;'>indexed {when}</div></div>")
            self._urls[i] = res['url']
        self._parts.extend(html)
        shown = self._offset + len(r['results'])
        self._offset = shown
        more_link = (f"<p><a href='more:' style='color:#58a6ff;'>More results ({total - shown:,} left)</a></p>"
                     if shown < total else '')
        self.results.setHtml(''.join(self._parts) + more_link)

    def _anchor(self, url: QUrl):
        s = url.toString()
        if s.startswith('copy:'):
            u = getattr(self, '_urls', {}).get(int(s[5:] or 0))
            if u:
                QGuiApplication.clipboard().setText(u)
                self.status_message.emit("Onion address copied. Open it only in Tor Browser.")
        elif s.startswith('more:'):
            self._search(more=True)

    # ── Crawl ────────────────────────────────────────────────────────────────

    def _start_crawl(self):
        from ..modules import sources
        seeds = [s.strip() for s in self.seeds.toPlainText().splitlines() if s.strip()]
        bad = [s for s in seeds if not oe.onion_host(s if '://' in s else f'http://{s}')]
        if bad:
            QMessageBox.warning(self, "Onion Search", "These aren't onion addresses:\n" + "\n".join(bad[:5]))
            return
        use_ahmia = self.use_ahmia.isChecked()
        if use_ahmia and not sources.allowed('ahmia'):
            use_ahmia = False
            self._log("Commercial use mode: Ahmia's directory is off until you mark it checked in Settings.")
        if not seeds and not use_ahmia:
            QMessageBox.information(self, "Onion Search", "Add start addresses or enable Ahmia's directory.")
            return
        opts = {'seeds': seeds, 'use_ahmia': use_ahmia, 'max_pages': self.max_pages.value(),
                'max_sites': self.max_sites.value(), 'per_site': self.per_site.value(), 'depth': self.depth.value()}
        self.log.clear()
        self.progress.setRange(0, 0)
        self.crawl_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._worker = CrawlWorker(self.mode.currentData(), opts, self)
        self._worker.event.connect(self._on_event)
        self._worker.finished_ok.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()
        self.status_message.emit("Onion crawl started")

    def _stop_crawl(self):
        if self._worker:
            self._worker.stop()
            self._log("Stopping…")

    def _log(self, msg: str):
        self.log.append(esc(msg))

    def _on_event(self, e: dict):
        t = e.get('type')
        if t == 'log':
            self._log(e.get('message', ''))
            if 'Tor confirmed' in e.get('message', ''):
                self.tor_label.setText("🟢 Tor connected")
        elif t == 'hit':
            self._log(f"+ {e.get('site', '')[:70]}")
        elif t == 'progress':
            self.progress.setRange(0, max(1, e.get('total', 1)))
            self.progress.setValue(e.get('done', 0))
            if e.get('done', 0) % 5 == 0:
                self._refresh_stats()

    def _on_done(self, r: dict):
        self._reset_buttons()
        if r.get('stopped') and 'indexed' not in r:
            self._log("Stopped.")
        else:
            self._log(f"Done: {r.get('indexed', 0)} page(s) indexed, {r.get('blocked', 0)} blocked, "
                      f"{r.get('errors', 0)} error(s) in {r.get('duration', 0)} s")
        self._refresh_stats()
        self.status_message.emit("Onion crawl finished")

    def _on_failed(self, msg: str):
        self._reset_buttons()
        self._log(f"✗ {msg}")
        self.tor_label.setText("🔴 Tor not connected")
        QMessageBox.warning(self, "Onion Search", msg)

    def _reset_buttons(self):
        self.crawl_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress.setRange(0, 1)
        self.progress.setValue(1)

    def _refresh_stats(self):
        try:
            s = self._idx().stats()
        except Exception:
            return
        self.st_pages.setText(f"{s['pages']:,}")
        self.st_sites.setText(f"{s['sites']:,}  ({s['sites_tried']:,} tried)")
        self.st_blocked.setText(f"{s['blocked_sites']:,}")
        self.st_last.setText(time.strftime('%Y-%m-%d %H:%M', time.localtime(s['last_crawl']))
                             if s['last_crawl'] else "never")

    def _clear_index(self):
        if QMessageBox.question(self, "Onion Search", "Delete every indexed page? The blocklist is kept.") \
                != QMessageBox.StandardButton.Yes:
            return
        self._idx().clear()
        self._refresh_stats()
        self._welcome()

    def apply_settings(self, settings: dict):
        self._settings = dict(settings or {})
