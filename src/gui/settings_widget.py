"""
Inspector Rabbit - Settings Widget
API keys, preferences, and configuration
"""

import json
import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QLineEdit, QFrame, QScrollArea, QGroupBox, QSpinBox,
    QDoubleSpinBox, QCheckBox, QComboBox, QTextEdit,
    QFileDialog, QMessageBox
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont
from .components import apply_page_header_style


from ..modules.config import SETTINGS_FILE, DEFAULT_SETTINGS, load_settings, save_settings  # noqa: F401
from ..modules import net
from PyQt6.QtCore import QThread


class _ExitCheckThread(QThread):
    done = pyqtSignal(dict)

    def run(self):
        self.done.emit(net.exit_ip_check())


class _SearxCheckThread(QThread):
    done = pyqtSignal(dict)

    def __init__(self, url: str):
        super().__init__()
        self.url = url

    def run(self):
        from ..modules.dorks_engine import searxng_status
        try:
            self.done.emit(searxng_status(self.url))
        except Exception as e:  # never let a worker exception escape into Qt
            self.done.emit({'ok': False, 'results': 0, 'engines': [], 'error': str(e)})


class ApiKeyField(QFrame):
    def __init__(self, label: str, placeholder: str, help_url: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setStyleSheet("""
            QFrame#card {
                background: #161b22;
                border: 1px solid #21262d;
                border-radius: 10px;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)

        lbl_row = QHBoxLayout()
        lbl = QLabel(label)
        lbl.setFont(QFont("Ubuntu", 11, QFont.Weight.Bold))
        lbl.setStyleSheet("color: #e6edf3; border: none; background: transparent;")
        lbl_row.addWidget(lbl)
        lbl_row.addStretch()
        if help_url:
            help_lbl = QLabel(f'<a href="{help_url}" style="color:#58a6ff; font-size:11px;">Get API Key →</a>')
            help_lbl.setOpenExternalLinks(True)
            help_lbl.setStyleSheet("border: none; background: transparent;")
            lbl_row.addWidget(help_lbl)
        layout.addLayout(lbl_row)

        self.input = QLineEdit()
        self.input.setPlaceholderText(placeholder)
        self.input.setFixedHeight(38)
        self.input.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.input)

        toggle_btn = QPushButton("👁 Show")
        toggle_btn.setFixedHeight(28)
        toggle_btn.setFixedWidth(72)
        toggle_btn.setStyleSheet("""
            QPushButton {
                background: #21262d;
                border: 1px solid #30363d;
                border-radius: 6px;
                color: #8b949e;
                font-size: 11px;
            }
            QPushButton:hover { color: #c9d1d9; }
        """)
        toggle_btn.clicked.connect(self._toggle_visibility)
        layout.addWidget(toggle_btn, alignment=Qt.AlignmentFlag.AlignLeft)
        self._toggle_btn = toggle_btn

    def _toggle_visibility(self):
        if self.input.echoMode() == QLineEdit.EchoMode.Password:
            self.input.setEchoMode(QLineEdit.EchoMode.Normal)
            self._toggle_btn.setText("🔒 Hide")
        else:
            self.input.setEchoMode(QLineEdit.EchoMode.Password)
            self._toggle_btn.setText("👁 Show")

    def get_value(self) -> str:
        return self.input.text().strip()

    def set_value(self, v: str):
        self.input.setText(v)


class SettingsWidget(QWidget):
    settings_changed = pyqtSignal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._settings = load_settings()
        self._setup_ui()
        self._load_into_ui()

    def _setup_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Topbar
        bar = QFrame()
        apply_page_header_style(bar, "#8b949e")
        bar.setFixedHeight(64)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(24, 12, 24, 12)
        icon = QLabel("⚙️")
        icon.setFont(QFont("Ubuntu", 22))
        icon.setStyleSheet("border: none; background: transparent;")
        bl.addWidget(icon)
        vl = QVBoxLayout()
        t1 = QLabel("Settings & Configuration")
        t1.setFont(QFont("Ubuntu", 15, QFont.Weight.Bold))
        t1.setStyleSheet("color: #e6edf3; border: none; background: transparent;")
        t2 = QLabel("API keys · Scan parameters · Export preferences")
        t2.setStyleSheet("color: #8b949e; font-size: 11px; border: none; background: transparent;")
        vl.addWidget(t1)
        vl.addWidget(t2)
        bl.addLayout(vl)
        bl.addStretch()

        save_btn = QPushButton("💾 Save Settings")
        save_btn.setObjectName("primaryBtn")
        save_btn.setFixedHeight(38)
        save_btn.clicked.connect(self._save_settings)
        bl.addWidget(save_btn)
        main_layout.addWidget(bar)

        # Scrollable content
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        main_layout.addWidget(scroll, 1)

        content = QWidget()
        scroll.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(32, 24, 32, 32)
        layout.setSpacing(24)

        # ===== API Keys Section =====
        layout.addWidget(self._section_header("🔑 API Keys"))

        api_grid_layout = QVBoxLayout()
        api_grid_layout.setSpacing(12)

        self.shodan_key = ApiKeyField(
            "Shodan API Key",
            "Enter your Shodan API key...",
            "https://account.shodan.io"
        )
        api_grid_layout.addWidget(self.shodan_key)

        self.hibp_key = ApiKeyField(
            "HaveIBeenPwned API Key",
            "Enter your HIBP API key...",
            "https://haveibeenpwned.com/API/Key"
        )
        api_grid_layout.addWidget(self.hibp_key)

        self.github_token = ApiKeyField(
            "GitHub Token (code search, higher rate limits)",
            "ghp_… or github_pat_… (no scopes needed)",
            "https://github.com/settings/personal-access-tokens"
        )
        api_grid_layout.addWidget(self.github_token)

        self.intelx_key = ApiKeyField(
            "Intelligence X API Key (free tier)",
            "IntelX key for leak/darknet archive search",
            "https://intelx.io/account?tab=developer"
        )
        api_grid_layout.addWidget(self.intelx_key)

        self.urlscan_key = ApiKeyField(
            "URLScan.io API Key (optional)",
            "Raises URLScan search limits",
            "https://urlscan.io/user/profile/"
        )
        api_grid_layout.addWidget(self.urlscan_key)

        self.brave_key = ApiKeyField(
            "Brave Search API Key (dork execution)",
            "Free plan: 2,000 queries/month",
            "https://brave.com/search/api/"
        )
        api_grid_layout.addWidget(self.brave_key)

        self.google_cse_key = ApiKeyField(
            "Google Programmable Search API Key",
            "100 free queries/day",
            "https://developers.google.com/custom-search/v1/introduction"
        )
        api_grid_layout.addWidget(self.google_cse_key)

        self.google_cse_cx = ApiKeyField(
            "Google Programmable Search Engine ID (cx)",
            "Search engine ID set to 'Search the entire web'",
            "https://programmablesearchengine.google.com/controlpanel/all"
        )
        api_grid_layout.addWidget(self.google_cse_cx)

        layout.addLayout(api_grid_layout)

        # ===== Network Privacy =====
        layout.addWidget(self._section_header("🧅 Network Privacy (Tor / Proxy)"))
        net_frame = self._card_frame()
        net_layout = QVBoxLayout(net_frame)
        net_layout.setContentsMargins(16, 16, 16, 16)
        net_layout.setSpacing(10)

        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel("Route lookups through:"))
        mode_row.addStretch()
        self.proxy_mode = QComboBox()
        self.proxy_mode.addItem("Direct (no proxy)", "off")
        self.proxy_mode.addItem("Tor service (127.0.0.1:9050)", "tor")
        self.proxy_mode.addItem("Tor Browser (127.0.0.1:9150)", "tor-browser")
        self.proxy_mode.addItem("Custom proxy…", "custom")
        self.proxy_mode.setFixedWidth(260)
        mode_row.addWidget(self.proxy_mode)
        net_layout.addLayout(mode_row)

        self.proxy_url = QLineEdit()
        self.proxy_url.setPlaceholderText("socks5h://127.0.0.1:1080  or  http://user:pass@host:8080")
        self.proxy_url.setFixedHeight(34)
        net_layout.addWidget(self.proxy_url)

        self.kill_switch = QCheckBox("Kill switch — block every lookup if the proxy is down (never fall back to your real IP)")
        net_layout.addWidget(self.kill_switch)
        self.allow_direct = QCheckBox("Allow direct traffic when proxied (ping, traceroute, SMTP checks, port-43 WHOIS)")
        net_layout.addWidget(self.allow_direct)

        hint = QLabel("When proxied, DNS goes over HTTPS through the proxy and TCP checks are tunnelled "
                      "via SOCKS. Tailscale alone does not hide your IP unless you use an exit node.")
        hint.setWordWrap(True)
        hint.setStyleSheet("color: #8b949e; font-size: 11px;")
        net_layout.addWidget(hint)

        test_row = QHBoxLayout()
        self.test_btn = QPushButton("🔎 Test connection (save first)")
        self.test_btn.setFixedHeight(32)
        self.test_btn.clicked.connect(self._test_connection)
        test_row.addWidget(self.test_btn)
        self.net_status = QLabel(net.describe())
        self.net_status.setWordWrap(True)
        self.net_status.setStyleSheet("color: #c9d1d9; font-size: 12px;")
        test_row.addWidget(self.net_status, 1)
        net_layout.addLayout(test_row)

        self.proxy_mode.currentIndexChanged.connect(self._sync_proxy_ui)
        layout.addWidget(net_frame)

        # ===== Username Checker =====
        layout.addWidget(self._section_header("👤 Username Checker"))
        user_frame = self._card_frame()
        user_layout = QVBoxLayout(user_frame)
        user_layout.setContentsMargins(16, 16, 16, 16)
        user_layout.setSpacing(12)

        threads_row = QHBoxLayout()
        threads_row.addWidget(QLabel("Concurrent threads:"))
        threads_row.addStretch()
        self.max_threads = QSpinBox()
        self.max_threads.setRange(1, 100)
        self.max_threads.setValue(20)
        self.max_threads.setFixedWidth(80)
        threads_row.addWidget(self.max_threads)
        user_layout.addLayout(threads_row)

        timeout_row = QHBoxLayout()
        timeout_row.addWidget(QLabel("Request timeout (sec):"))
        timeout_row.addStretch()
        self.request_timeout = QSpinBox()
        self.request_timeout.setRange(1, 60)
        self.request_timeout.setValue(10)
        self.request_timeout.setFixedWidth(80)
        timeout_row.addWidget(self.request_timeout)
        user_layout.addLayout(timeout_row)

        self.auto_graph_check = QCheckBox("Automatically add found profiles to graph")
        self.auto_graph_check.setChecked(True)
        user_layout.addWidget(self.auto_graph_check)

        layout.addWidget(user_frame)

        # ===== Dorks Engine =====
        layout.addWidget(self._section_header("🔍 Dorks Engine"))
        dork_frame = self._card_frame()
        dork_layout = QVBoxLayout(dork_frame)
        dork_layout.setContentsMargins(16, 16, 16, 16)
        dork_layout.setSpacing(12)

        engine_row = QHBoxLayout()
        engine_row.addWidget(QLabel("Default search engine:"))
        engine_row.addStretch()
        self.dork_engine = QComboBox()
        self.dork_engine.addItems(["Auto", "SearXNG", "Bing", "DuckDuckGo"])
        self.dork_engine.setFixedWidth(140)
        engine_row.addWidget(self.dork_engine)
        dork_layout.addLayout(engine_row)

        searx_lbl = QLabel("SearXNG instance (self-hosted metasearch — first choice in Auto mode):")
        dork_layout.addWidget(searx_lbl)
        searx_row = QHBoxLayout()
        self.searxng_url = QLineEdit()
        self.searxng_url.setPlaceholderText("http://127.0.0.1:8888   (start one with deploy/searxng/start.sh)")
        self.searxng_url.setFixedHeight(34)
        searx_row.addWidget(self.searxng_url, 1)
        self.searxng_test_btn = QPushButton("🔎 Test")
        self.searxng_test_btn.setFixedHeight(34)
        self.searxng_test_btn.clicked.connect(self._test_searxng)
        searx_row.addWidget(self.searxng_test_btn)
        dork_layout.addLayout(searx_row)
        self.searxng_engines = QLineEdit()
        self.searxng_engines.setPlaceholderText("Optional: only these upstream engines, e.g. google,bing,brave,mojeek")
        self.searxng_engines.setFixedHeight(34)
        dork_layout.addWidget(self.searxng_engines)
        self.searxng_status = QLabel("")
        self.searxng_status.setWordWrap(True)
        self.searxng_status.setStyleSheet("color: #8b949e; font-size: 11px;")
        dork_layout.addWidget(self.searxng_status)

        delay_row = QHBoxLayout()
        delay_row.addWidget(QLabel("Delay between searches (sec):"))
        delay_row.addStretch()
        self.dork_delay = QDoubleSpinBox()
        self.dork_delay.setRange(0.5, 30.0)
        self.dork_delay.setSingleStep(0.5)
        self.dork_delay.setValue(2.0)
        self.dork_delay.setFixedWidth(80)
        delay_row.addWidget(self.dork_delay)
        dork_layout.addLayout(delay_row)

        layout.addWidget(dork_frame)

        # ===== Web Crawler =====
        layout.addWidget(self._section_header("🕷️ Web Crawler"))
        crawl_frame = self._card_frame()
        crawl_layout = QVBoxLayout(crawl_frame)
        crawl_layout.setContentsMargins(16, 16, 16, 16)
        crawl_layout.setSpacing(12)

        for label, attr, min_v, max_v, default, fixed_w in [
            ("Default max pages:", "crawl_max_pages", 1, 500, 50, 80),
            ("Default max depth:", "crawl_max_depth", 1, 10, 3, 80),
        ]:
            row = QHBoxLayout()
            row.addWidget(QLabel(label))
            row.addStretch()
            spin = QSpinBox()
            spin.setRange(min_v, max_v)
            spin.setValue(default)
            spin.setFixedWidth(fixed_w)
            row.addWidget(spin)
            setattr(self, attr, spin)
            crawl_layout.addLayout(row)

        delay_row2 = QHBoxLayout()
        delay_row2.addWidget(QLabel("Default crawl delay (sec):"))
        delay_row2.addStretch()
        self.crawl_delay = QDoubleSpinBox()
        self.crawl_delay.setRange(0.0, 10.0)
        self.crawl_delay.setSingleStep(0.1)
        self.crawl_delay.setValue(0.5)
        self.crawl_delay.setFixedWidth(80)
        delay_row2.addWidget(self.crawl_delay)
        crawl_layout.addLayout(delay_row2)

        layout.addWidget(crawl_frame)

        # ===== Legal =====
        layout.addWidget(self._section_header("⚖️ Legal & Data Sources"))
        legal_frame = self._card_frame()
        legal_layout = QVBoxLayout(legal_frame)
        legal_layout.setContentsMargins(16, 16, 16, 16)
        legal_layout.setSpacing(10)
        self.commercial_use = QCheckBox("Commercial use: I use Inspector Rabbit for paid or client work")
        legal_layout.addWidget(self.commercial_use)
        legal_hint = QLabel(
            "Inspector Rabbit is MIT-licensed, but each online service has its own terms, and several free "
            "endpoints are for non-commercial use only. With Commercial use on, those sources are skipped, and "
            "so are sources whose terms haven't been confirmed, until you tick them below after checking their "
            "terms or getting permission. Summary only, not legal advice.")
        legal_hint.setWordWrap(True)
        legal_hint.setStyleSheet("color: #8b949e; font-size: 11px;")
        legal_layout.addWidget(legal_hint)
        from ..modules import sources as _sources
        self._source_checks = {}
        _labels = {'yes': ('Allowed', '#3fb950'), 'key': ('Your key / plan', '#58a6ff'),
                   'no': ('Non-commercial only', '#f85149'), 'unverified': ('Check terms', '#d29922')}
        for key, src in _sources.SOURCES.items():
            row = QHBoxLayout()
            txt, col = _labels[src['commercial']]
            name = QLabel(f"<a style='color:#c9d1d9;' href='{src['terms']}'>{src['name']}</a>"
                          f" <span style='color:#8b949e;'>· {src['used_for']}</span>")
            name.setOpenExternalLinks(True)
            name.setToolTip(src['note'])
            row.addWidget(name, 1)
            if src['commercial'] == 'unverified':
                cb = QCheckBox("Terms checked, allow")
                cb.setToolTip("Tick only after you've read this service's terms or have its permission for commercial use.")
                self._source_checks[key] = cb
                row.addWidget(cb)
            tag = QLabel(txt)
            tag.setStyleSheet(f"color: {col}; font-size: 11px; font-weight: bold;")
            tag.setFixedWidth(130)
            row.addWidget(tag)
            legal_layout.addLayout(row)
        self.ipapi_pro_key = ApiKeyField(
            "ip-api.com Pro key (commercial geolocation over HTTPS)",
            "Used instead of the free, non-commercial endpoint when set",
            "https://members.ip-api.com/"
        )
        legal_layout.addWidget(self.ipapi_pro_key)
        docs = QLabel("See ACCEPTABLE_USE.md, PRIVACY.md and DATA_SOURCES.md in the project for the full policy.")
        docs.setStyleSheet("color: #8b949e; font-size: 11px;")
        legal_layout.addWidget(docs)
        layout.addWidget(legal_frame)

        # ===== About =====
        layout.addWidget(self._section_header("ℹ️ About"))
        about_frame = self._card_frame()
        about_layout = QVBoxLayout(about_frame)
        about_layout.setContentsMargins(16, 16, 16, 16)
        about_html = QTextEdit()
        about_html.setReadOnly(True)
        about_html.setFixedHeight(120)
        about_html.setStyleSheet("QTextEdit { background: transparent; border: none; color: #8b949e; }")
        about_html.setHtml("""
        <div style='color:#c9d1d9;'>
        <b style='color:#00f5ff;'>🐇 Inspector Rabbit v1.8.0</b><br>
        Advanced Open Source Intelligence Suite<br><br>
        <span style='color:#8b949e; font-size:11px;'>
        Inspired by: Sherlock, Maltego, SpiderFoot, Shodan, Recon-ng, Google Dorks<br>
        Built with: Python, PyQt6, requests, dnspython, phonenumbers, Pillow, pypdf<br>
        Site rules: Sherlock Project (MIT) · Disposable domains: CC0 list<br><br>
        © 2026 Paul Moore · MIT License<br>
        ⚠️ For authorized security research only.
        </span>
        </div>
        """)
        about_layout.addWidget(about_html)
        layout.addWidget(about_frame)

        layout.addStretch()

    def _section_header(self, text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setFont(QFont("Ubuntu", 13, QFont.Weight.Bold))
        lbl.setStyleSheet("color: #e6edf3;")
        return lbl

    def _card_frame(self) -> QFrame:
        f = QFrame()
        f.setStyleSheet("""
            QFrame {
                background: #161b22;
                border: 1px solid #21262d;
                border-radius: 10px;
            }
            QLabel { color: #c9d1d9; background: transparent; border: none; }
        """)
        return f

    def _load_into_ui(self):
        s = self._settings
        self.shodan_key.set_value(s.get('shodan_api_key', ''))
        self.hibp_key.set_value(s.get('hibp_api_key', ''))
        self.github_token.set_value(s.get('github_token', ''))
        self.intelx_key.set_value(s.get('intelx_api_key', ''))
        self.urlscan_key.set_value(s.get('urlscan_api_key', ''))
        self.brave_key.set_value(s.get('brave_api_key', ''))
        self.google_cse_key.set_value(s.get('google_cse_key', ''))
        self.google_cse_cx.set_value(s.get('google_cse_cx', ''))
        self.searxng_url.setText(s.get('searxng_url', ''))
        self.searxng_engines.setText(s.get('searxng_engines', ''))
        idx = self.proxy_mode.findData(s.get('proxy_mode', 'off'))
        self.proxy_mode.setCurrentIndex(max(idx, 0))
        self.proxy_url.setText(s.get('proxy_url', ''))
        self.kill_switch.setChecked(bool(s.get('kill_switch', False)))
        self.allow_direct.setChecked(bool(s.get('allow_direct_when_proxied', False)))
        self._sync_proxy_ui()
        self.max_threads.setValue(s.get('max_threads', 20))
        self.request_timeout.setValue(s.get('request_timeout', 10))
        self.auto_graph_check.setChecked(s.get('auto_graph', True))
        idx = self.dork_engine.findText(s.get('dork_engine', 'Auto'))
        if idx >= 0:
            self.dork_engine.setCurrentIndex(idx)
        self.dork_delay.setValue(s.get('dork_delay', 2.0))
        self.crawl_max_pages.setValue(s.get('max_crawl_pages', 50))
        self.crawl_max_depth.setValue(s.get('max_crawl_depth', 3))
        self.crawl_delay.setValue(s.get('crawl_delay', 0.5))
        self.commercial_use.setChecked(bool(s.get('commercial_use', False)))
        verified = set(s.get('verified_sources') or [])
        for key, cb in self._source_checks.items():
            cb.setChecked(key in verified)
        self.ipapi_pro_key.set_value(s.get('ipapi_pro_key', ''))

    def _sync_proxy_ui(self):
        mode = self.proxy_mode.currentData()
        self.proxy_url.setVisible(mode == 'custom')
        proxied = mode != 'off'
        self.kill_switch.setEnabled(proxied)
        self.allow_direct.setEnabled(proxied)

    def _test_connection(self):
        self.test_btn.setEnabled(False)
        self.net_status.setText(f"Testing… ({net.describe()})")
        self._exit_thread = _ExitCheckThread()
        self._exit_thread.done.connect(self._on_exit_check)
        self._exit_thread.start()

    def _on_exit_check(self, r: dict):
        self.test_btn.setEnabled(True)
        if r.get('error'):
            self.net_status.setText(f"❌ {r['error']}")
            self.net_status.setStyleSheet("color: #f85149; font-size: 12px;")
            return
        if r.get('is_tor'):
            txt, col = f"✅ Traffic exits via Tor ({r['ip']})", "#3fb950"
        elif net.proxy_active():
            txt, col = f"⚠️ Proxied, exit IP {r['ip']} (not a Tor exit)", "#e3b341"
        else:
            txt, col = f"⚠️ Direct connection — targets see your real IP {r['ip']}", "#e3b341"
        self.net_status.setText(txt)
        self.net_status.setStyleSheet(f"color: {col}; font-size: 12px;")

    def _test_searxng(self):
        url = self.searxng_url.text().strip()
        if not url:
            self.searxng_status.setText("Enter the SearXNG URL first.")
            return
        self.searxng_test_btn.setEnabled(False)
        self.searxng_status.setStyleSheet("color: #8b949e; font-size: 11px;")
        self.searxng_status.setText(f"Testing {url} …")
        self._searx_thread = _SearxCheckThread(url)
        self._searx_thread.done.connect(self._on_searxng_status)
        self._searx_thread.start()

    def _on_searxng_status(self, r: dict):
        self.searxng_test_btn.setEnabled(True)
        if r.get('ok'):
            engines = ', '.join(r.get('engines', [])) or 'unknown'
            txt = f"✅ SearXNG answered with {r['results']} results via: {engines}"
            if r.get('error'):
                txt += f"  ({r['error']})"
            col = "#3fb950"
        else:
            txt, col = f"❌ {r.get('error') or 'no results returned'}", "#f85149"
        self.searxng_status.setText(txt)
        self.searxng_status.setStyleSheet(f"color: {col}; font-size: 11px;")

    def _save_settings(self):
        base = load_settings()
        base.update({
            'github_token': self.github_token.get_value(),
            'intelx_api_key': self.intelx_key.get_value(),
            'urlscan_api_key': self.urlscan_key.get_value(),
            'brave_api_key': self.brave_key.get_value(),
            'google_cse_key': self.google_cse_key.get_value(),
            'google_cse_cx': self.google_cse_cx.get_value(),
            'searxng_url': self.searxng_url.text().strip(),
            'searxng_engines': self.searxng_engines.text().replace(' ', '').strip(','),
            'proxy_mode': self.proxy_mode.currentData(),
            'proxy_url': self.proxy_url.text().strip(),
            'kill_switch': self.kill_switch.isChecked(),
            'allow_direct_when_proxied': self.allow_direct.isChecked(),
            'commercial_use': self.commercial_use.isChecked(),
            'verified_sources': sorted(k for k, cb in self._source_checks.items() if cb.isChecked()),
            'ipapi_pro_key': self.ipapi_pro_key.get_value(),
        })
        self._settings = {
            **base,
            'shodan_api_key': self.shodan_key.get_value(),
            'hibp_api_key': self.hibp_key.get_value(),
            'max_threads': self.max_threads.value(),
            'request_timeout': self.request_timeout.value(),
            'auto_graph': self.auto_graph_check.isChecked(),
            'dork_engine': self.dork_engine.currentText(),
            'dork_delay': self.dork_delay.value(),
            'max_crawl_pages': self.crawl_max_pages.value(),
            'max_crawl_depth': self.crawl_max_depth.value(),
            'crawl_delay': self.crawl_delay.value(),
        }
        try:
            save_settings(self._settings)
        except OSError as exc:
            QMessageBox.warning(self, "Settings", f"Could not save settings: {exc}")
            return
        net.configure(self._settings)
        self.net_status.setText(net.describe())
        self.settings_changed.emit(self._settings)

        msg = QMessageBox(self)
        msg.setWindowTitle("Settings Saved")
        msg.setText("✅ Settings saved successfully!")
        msg.setStyleSheet("QMessageBox { background: #0d1117; color: #c9d1d9; }")
        msg.exec()

    def get_settings(self) -> dict:
        return self._settings.copy()
