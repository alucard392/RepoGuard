"""Native desktop GUI for Noxwarden.

The GUI is a thin view over the shared :mod:`noxwarden.scanner` engine. All
scanning happens on a background thread; results are delivered to the Tk main
loop through a queue. The GUI is strictly read-only.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox, ttk
from typing import Callable

from .baseline import BaselineError, compare_baseline, load_baseline, write_baseline
from .detectors import Finding
from .output import format_result_sarif
from .policy import load_policy
from .scanner import ScanCancelled, ScanError, ScanResult, scan_repository
from .staged import GitError, is_git_repo

SEVERITIES = ("high", "medium", "low")


# ---------------------------------------------------------------------------
# Controller (Tk-independent, unit-testable)
# ---------------------------------------------------------------------------

class ScanController:
    """Run a scan on a worker thread and deliver the outcome via a queue."""

    def __init__(self) -> None:
        self.queue: "queue.Queue[tuple[str, object]]" = queue.Queue()
        self._thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._lock = threading.Lock()
        self.on_result: Callable[[ScanResult], None] = lambda result: None
        self.on_progress: Callable[[dict[str, object]], None] = lambda event: None
        self.on_error: Callable[[str], None] = lambda message: None
        self.on_cancelled: Callable[[], None] = lambda: None
        self.on_traceback: Callable[[str], None] = lambda text: None

    def start(self, root: str, staged: bool, max_size_mb: float = 5.0, profile: str = "balanced") -> bool:
        """Start a scan. Returns False if one is already running."""

        with self._lock:
            if self.is_running():
                return False
            self._cancel = threading.Event()
            thread = threading.Thread(
                target=self._run,
                args=(root, staged, max_size_mb, self._cancel, profile),
                daemon=True,
                name="noxwarden-scan",
            )
            self._thread = thread
            thread.start()
            return True

    def _run(
        self,
        root: str,
        staged: bool,
        max_size_mb: float,
        cancel: threading.Event,
        profile: str = "balanced",
    ) -> None:
        try:
            policy = load_policy(profile)
            result = scan_repository(
                root,
                staged=staged,
                max_size_mb=max_size_mb,
                cancel_event=cancel,
                progress_callback=lambda event: self.queue.put(("progress", event)),
                extra_ignore_patterns=policy.ignore_paths,
                enabled_rules=policy.enabled_rules,
                severity_overrides=policy.severity_overrides,
            )
        except ScanCancelled:
            self.queue.put(("cancelled", None))
        except (ScanError, GitError) as exc:
            self.queue.put(("error", str(exc)))
        except Exception as exc:  # noqa: BLE001 - never echo scanned data in diagnostics
            self.queue.put((
                "error",
                f"Unexpected {type(exc).__name__}. Diagnostic details were hidden to protect scanned content.",
            ))
        else:
            self.queue.put(("result", result))

    def poll(self) -> bool:
        """Deliver queued outcomes. Returns True while work or messages remain."""

        while True:
            try:
                kind, payload = self.queue.get_nowait()
            except queue.Empty:
                break
            if kind == "result":
                self.on_result(payload)  # type: ignore[arg-type]
            elif kind == "progress":
                self.on_progress(payload)  # type: ignore[arg-type]
            elif kind == "error":
                self.on_error(str(payload))
            elif kind == "cancelled":
                self.on_cancelled()
            elif kind == "traceback":
                self.on_traceback(str(payload))
        return self.is_running() or not self.queue.empty()

    def cancel(self) -> None:
        self._cancel.set()

    def is_running(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()


# ---------------------------------------------------------------------------
# Tk view
# ---------------------------------------------------------------------------

BG = "#0b1020"
CARD = "#111827"
TEXT = "#e5e7eb"
MUTED = "#94a3b8"
ACCENT = "#6366f1"
ACCENT_DARK = "#4f46e5"
HIGH_COLOR = "#f87171"
MEDIUM_COLOR = "#fbbf24"
LOW_COLOR = "#34d399"
BORDER = "#263244"
HOVER_BG = "#1e293b"
FOCUS_BORDER = "#818cf8"
HEADER = "#080d19"
HEADER_FIELD = "#111827"
HEADER_MUTED = "#94a3b8"
HEADER_BORDER = "#273449"

FONT_FAMILY = "Segoe UI" if os.name == "nt" else "Helvetica"

USAGE_GUIDE = """GETTING STARTED
1. Click Browse… and select the root folder of the repository you want to inspect.
2. Click Scan Working Tree to inspect the files currently on disk.
3. If the folder is a Git repository, click Scan Staged to inspect only the staged index
   (the content that would enter your next commit), not unstaged edits.
4. Select a finding to see its severity, redacted evidence, why it matters and a fix.
5. Use the Severity filter and Search field to narrow the list. The count shows
   visible findings out of the total scan findings.
6. Use Copy path or Copy fix in the detail panel when you need to reference a result.
7. Click Cancel to request a cooperative stop during a scan.

KEYBOARD SHORTCUTS
Ctrl+O: choose a folder | Ctrl+R: scan working tree | Ctrl+F: focus search
Ctrl+E: export JSON | Escape: cancel scan | F1: open this guide
Click a table heading to sort. Set the large-file threshold before scanning.

WORKING TREE VS STAGED
Working Tree scans the current files on disk. Staged scans Git's index blobs only.
Staged mode requires Git and a repository. If you changed a file after staging it,
the staged scan intentionally sees the staged version, not the newer working copy.

SEVERITY
HIGH: likely credentials, tokens or private keys. Assume a real credential is
exposed: revoke/rotate it immediately, remove it from the repository, and follow
your provider's incident guidance. Removing a line does not invalidate a leaked key.
MEDIUM: heuristic generic-secret or sensitive-file/size issue. Review the context.
LOW: repository metadata hygiene, such as a missing README or license.

IGNORE RULES
Create .noxwardenignore in the selected repository root. Supported examples:
  *.log          Ignore matching basenames at any depth
  build/         Ignore a directory and its contents
  /config/dev    Match a root-anchored path
  **/secrets.json Match that basename at any depth
Blank lines and lines beginning with # are ignored. Negation rules (!) and the
complete Git .gitignore syntax are not supported.

COMMAND LINE
  python -m noxwarden gui [PATH]
  python -m noxwarden scan [PATH]
  python -m noxwarden scan --staged [PATH]
  python -m noxwarden scan --format json [PATH]
  python -m noxwarden scan --fail-on low [PATH]
Exit codes: 0 = no findings at/above threshold; 1 = findings at/above threshold;
2 = usage or scan error.

PRIVACY AND SAFETY
Noxwarden runs locally. It does not upload files, make network requests, send
telemetry, or modify the scanned repository. Findings contain redacted snippets.
The scanner is heuristic, not a guarantee: obfuscated/split secrets may be missed,
and generic rules may produce false positives. Always review results.
Never paste real credentials into public GitHub issues. Use synthetic examples.
A clean scan does not replace code review, secret scanning on GitHub, or good
credential management.
"""


class NoxwardenApp:
    """The Tk application window."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.controller = ScanController()
        self.controller.on_result = self._on_result
        self.controller.on_progress = self._on_progress
        self.controller.on_error = self._on_error
        self.controller.on_cancelled = self._on_cancelled
        self.controller.on_traceback = self._on_traceback

        self.result: ScanResult | None = None
        self.filtered: list[Finding] = []
        self.selected: Finding | None = None
        self.all_findings: list[Finding] = []
        self.sort_column = "severity"
        self.sort_reverse = False

        self.root.title("Noxwarden")
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        current_scaling = float(self.root.tk.call("tk", "scaling"))
        # On compact 720p/768p displays, avoid Tk point scaling making the
        # controls overflow the physical screen. Larger displays keep native DPI.
        if screen_width <= 1366 and screen_height <= 768 and current_scaling > 1.15:
            self.root.tk.call("tk", "scaling", 1.0)
        scaling = max(1.0, float(self.root.tk.call("tk", "scaling")))
        available_width = max(1, int((screen_width - 80) / scaling))
        available_height = max(1, int((screen_height - 80) / scaling))
        window_width = min(1180, max(720, available_width))
        window_height = min(760, max(480, available_height))
        self.root.geometry(f"{window_width}x{window_height}")
        min_width = min(window_width, max(720, int((screen_width - 40) / scaling)))
        min_height = min(window_height, max(480, int((screen_height - 40) / scaling)))
        self.root.minsize(min_width, min_height)
        self.root.configure(bg=BG)
        try:
            self.root.state("zoomed")
        except tk.TclError:
            pass

        self._init_fonts()
        self._init_style()
        self._build()
        self._closing = False
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._bind_shortcuts()
        self._poll()

    # -- setup ------------------------------------------------------------

    def _init_fonts(self) -> None:
        base = tkfont.nametofont("TkDefaultFont")
        family = base.actual("family")
        if family and family != FONT_FAMILY:
            try:
                tkfont.nametofont("TkDefaultFont").configure(family=FONT_FAMILY)
            except tk.TclError:
                pass
            family = tkfont.nametofont("TkDefaultFont").actual("family")
        self.f_body = tkfont.Font(family=family, size=11)
        self.f_bold = tkfont.Font(family=family, size=11, weight="bold")
        self.f_heading = tkfont.Font(family=family, size=14, weight="bold")
        self.f_card = tkfont.Font(family=family, size=22, weight="bold")
        try:
            self.f_mono = tkfont.Font(
                family="Consolas" if os.name == "nt" else "Menlo", size=10
            )
        except tk.TclError:
            self.f_mono = tkfont.Font(family=family, size=10)

    def _init_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", background=BG, foreground=TEXT, font=self.f_body)
        style.configure("TFrame", background=BG)
        style.configure("Header.TFrame", background=HEADER)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=tkfont.Font(family=FONT_FAMILY, size=16, weight="bold"))
        style.configure("HeaderTitle.TLabel", background=HEADER, foreground="#f8fafc", font=tkfont.Font(family=FONT_FAMILY, size=17, weight="bold"))
        style.configure("HeaderMuted.TLabel", background=HEADER, foreground=HEADER_MUTED)
        style.configure("Header.TEntry", fieldbackground=HEADER_FIELD, foreground="#f8fafc", bordercolor=HEADER_BORDER, padding=(9, 7))
        style.map("Header.TEntry", fieldbackground=[("readonly", HEADER_FIELD)], foreground=[("readonly", "#f8fafc")], bordercolor=[("focus", ACCENT)])
        style.configure("Header.TButton", background="#334155", foreground="#f8fafc", padding=(12, 8), borderwidth=0)
        style.map("Header.TButton", background=[("active", "#475569"), ("pressed", "#1e293b")], foreground=[("disabled", "#94a3b8")])
        style.configure("Muted.TLabel", background=BG, foreground=MUTED)
        style.configure("TButton", background=CARD, foreground=TEXT, padding=(12, 8), borderwidth=1)
        style.map("TButton",
            background=[("active", HOVER_BG), ("pressed", "#312e81"), ("disabled", BG)],
            foreground=[("disabled", MUTED)],
            bordercolor=[("focus", FOCUS_BORDER), ("active", FOCUS_BORDER)],
        )
        style.configure(
            "Accent.TButton",
            background=ACCENT,
            foreground="#ffffff",
            padding=(14, 8),
            borderwidth=0,
        )
        style.map(
            "Accent.TButton",
            background=[("active", ACCENT_DARK), ("pressed", "#3730a3"), ("disabled", "#3730a3")],
            foreground=[("disabled", "#f8fafc")],
        )
        style.configure("TEntry",
            fieldbackground=CARD,
            foreground=TEXT,
            borderwidth=1,
            relief="flat",
            padding=(8, 6),
        )
        style.map("TEntry",
            bordercolor=[("focus", FOCUS_BORDER), ("!focus", BORDER)],
            lightcolor=[("focus", FOCUS_BORDER)],
            darkcolor=[("focus", FOCUS_BORDER)],
        )
        style.configure("TCombobox",
            fieldbackground=CARD,
            foreground=TEXT,
            borderwidth=1,
            relief="flat",
            padding=(8, 6),
        )
        style.map("TCombobox",
            bordercolor=[("focus", FOCUS_BORDER), ("!focus", BORDER)],
        )
        style.configure(
            "Treeview",
            background=CARD,
            fieldbackground=CARD,
            foreground=TEXT,
            rowheight=28,
            borderwidth=1,
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", "#312e81"), ("focus", "#312e81")],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Treeview.Heading",
            background="#1f2937",
            foreground=TEXT,
            font=self.f_bold,
            relief="flat",
            padding=(10, 8),
            borderwidth=0,
        )
        style.map(
            "Treeview.Heading",
            background=[("active", "#334155")],
        )
        style.configure("Vertical.TScrollbar", background="#334155")
        style.configure(
            "Horizontal.TProgressbar",
            background=ACCENT,
            troughcolor="#1f2937",
            borderwidth=0,
        )

    def _build(self) -> None:
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(4, weight=1)

        header = ttk.Frame(self.root, style="Header.TFrame", padding=(20, 16, 20, 16))
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(1, weight=1)
        ttk.Label(header, text="Noxwarden", style="HeaderTitle.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            header,
            text="Local, offline repository hygiene scanner",
            style="HeaderMuted.TLabel",
        ).grid(row=1, column=0, sticky="w")

        path_box = ttk.Frame(header, style="Header.TFrame")
        path_box.grid(row=0, column=1, rowspan=2, sticky="ew", padx=(24, 0))
        path_box.columnconfigure(1, weight=1)
        ttk.Label(path_box, text="FOLDER", style="HeaderMuted.TLabel").grid(row=0, column=0, sticky="w")
        self.path_var = tk.StringVar(value=os.getcwd())
        self.path_entry = ttk.Entry(
            path_box, textvariable=self.path_var, state="readonly", style="Header.TEntry"
        )
        self.path_entry.grid(row=0, column=1, sticky="ew", padx=(8, 8))
        ttk.Button(path_box, text="Browse…", command=self._browse, style="Header.TButton").grid(row=0, column=2)

        toolbar = ttk.Frame(self.root, padding=(16, 0, 16, 10))
        toolbar.grid(row=1, column=0, sticky="ew")
        toolbar.columnconfigure(4, weight=1)
        self.scan_button = ttk.Button(
            toolbar,
            text="Scan Working Tree",
            style="Accent.TButton",
            command=self._scan_working_tree,
        )
        self.scan_button.grid(row=0, column=0, padx=(0, 8))
        self.staged_button = ttk.Button(
            toolbar, text="Scan Staged", command=self._scan_staged
        )
        self.staged_button.grid(row=0, column=1, padx=(0, 8))
        self.cancel_button = ttk.Button(
            toolbar, text="Cancel", command=self._cancel, state="disabled"
        )
        self.cancel_button.grid(row=0, column=2, padx=(0, 8))
        ttk.Button(toolbar, text="Refresh path", command=self._refresh_path).grid(
            row=0, column=3, padx=(0, 8)
        )
        self.staged_hint = ttk.Label(toolbar, text="", style="Muted.TLabel")
        self.staged_hint.grid(row=0, column=4, sticky="w", padx=(16, 0))
        ttk.Button(toolbar, text="How to use", command=self._show_usage).grid(
            row=0, column=5, padx=(12, 0)
        )
        ttk.Button(toolbar, text="About", command=self._show_about).grid(
            row=0, column=6, padx=(8, 0)
        )

        summary = ttk.Frame(self.root, padding=(16, 0, 16, 8))
        summary.grid(row=2, column=0, sticky="ew")
        for i in range(4):
            summary.columnconfigure(i, weight=1)
        self.card_labels: dict[str, tk.Label] = {}
        cards = (
            ("total", "Total", TEXT),
            ("high", "High", HIGH_COLOR),
            ("medium", "Medium", MEDIUM_COLOR),
            ("low", "Low", LOW_COLOR),
        )
        for i, (key, label, color) in enumerate(cards):
            card = tk.Frame(
                summary,
                bg=CARD,
                highlightbackground=BORDER,
                highlightthickness=1,
            )
            card.grid(
                row=0,
                column=i,
                sticky="nsew",
                padx=(0 if i == 0 else 12, 0),
            )
            card.columnconfigure(1, weight=1)
            tk.Frame(card, bg=color, width=4).grid(
                row=0, column=0, rowspan=2, sticky="ns"
            )
            tk.Label(
                card,
                text=label.upper(),
                bg=CARD,
                fg=MUTED,
                font=self.f_bold,
            ).grid(row=0, column=1, sticky="w", padx=(14, 0), pady=(12, 4))
            value = tk.Label(card, text="0", bg=CARD, fg=color, font=self.f_card)
            value.grid(row=1, column=1, sticky="w", padx=(14, 0), pady=(0, 12))
            self.card_labels[key] = value

        filters = ttk.Frame(self.root, padding=(16, 8, 16, 8))
        filters.grid(row=3, column=0, sticky="ew")
        filters.columnconfigure(3, weight=1)
        ttk.Label(filters, text="Severity:").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.severity_var = tk.StringVar(value="All")
        self.severity_combo = ttk.Combobox(
            filters,
            textvariable=self.severity_var,
            state="readonly",
            width=10,
            values=["All", "High", "Medium", "Low"],
        )
        self.severity_combo.grid(row=0, column=1, padx=(0, 16))
        self.severity_combo.bind(
            "<<ComboboxSelected>>", lambda _event: self._render_table()
        )

        ttk.Label(filters, text="Search:").grid(row=0, column=2, sticky="w", padx=(16, 8))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._render_table())
        self.search_entry = ttk.Entry(filters, textvariable=self.search_var)
        self.search_entry.grid(row=0, column=3, sticky="ew", padx=(0, 8))
        ttk.Button(filters, text="Clear", command=self._clear_filters).grid(
            row=0, column=4, padx=(0, 8)
        )
        self.count_label = ttk.Label(
            filters, text="0 findings", style="Muted.TLabel"
        )
        self.count_label.grid(row=0, column=5, sticky="e")
        ttk.Label(filters, text="Large-file threshold:", style="Muted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(8, 0)
        )
        self.max_size_var = tk.DoubleVar(value=5.0)
        self.max_size_spin = ttk.Spinbox(
            filters, from_=0.1, to=1024.0, increment=0.5, width=8,
            textvariable=self.max_size_var,
        )
        self.max_size_spin.grid(row=1, column=1, sticky="w", pady=(8, 0))
        ttk.Label(filters, text="MB  ·  Ctrl+R to scan  ·  Ctrl+F to search", style="Muted.TLabel").grid(
            row=1, column=2, columnspan=4, sticky="w", padx=(16, 0), pady=(8, 0)
        )
        ttk.Label(filters, text="Policy:", style="Muted.TLabel").grid(
            row=2, column=0, sticky="w", pady=(8, 0)
        )
        self.profile_var = tk.StringVar(value="balanced")
        self.profile_combo = ttk.Combobox(
            filters, textvariable=self.profile_var, state="readonly", width=12,
            values=["balanced", "strict", "permissive"],
        )
        self.profile_combo.grid(row=2, column=1, sticky="w", pady=(8, 0))
        self.profile_combo.bind("<<ComboboxSelected>>", self._on_profile_change)
        ttk.Button(filters, text="Load baseline", command=self._load_baseline).grid(
            row=2, column=2, padx=(12, 4), pady=(8, 0)
        )
        ttk.Button(filters, text="Save baseline", command=self._save_baseline).grid(
            row=2, column=3, padx=4, pady=(8, 0)
        )
        ttk.Button(filters, text="Export SARIF", command=self._export_sarif).grid(
            row=2, column=4, padx=(4, 0), pady=(8, 0)
        )

        body = ttk.Panedwindow(self.root, orient="horizontal")
        body.grid(row=4, column=0, sticky="nsew", padx=16, pady=(0, 8))

        table_frame = ttk.Frame(body)
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)
        columns = ("severity", "rule", "path", "line")
        self.tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            selectmode="browse",
            height=7,
        )
        widths = {"severity": 72, "rule": 120, "path": 220, "line": 45}
        for col in columns:
            self.tree.heading(
                col, text=col.capitalize(), command=lambda c=col: self._sort_by(c)
            )
            self.tree.column(
                col,
                width=widths[col],
                minwidth=55 if col == "line" else 90,
                stretch=(col == "path"),
                anchor="w" if col != "line" else "e",
            )
        self.tree.grid(row=0, column=0, sticky="nsew")
        yscroll = ttk.Scrollbar(
            table_frame, orient="vertical", command=self.tree.yview
        )
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll = ttk.Scrollbar(
            table_frame, orient="horizontal", command=self.tree.xview
        )
        xscroll.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.tree.tag_configure("high", foreground=HIGH_COLOR, background="#241820")
        self.tree.tag_configure("medium", foreground=MEDIUM_COLOR, background="#292416")
        self.tree.tag_configure("low", foreground=LOW_COLOR, background="#14251f")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", self._on_double_click)
        body.add(table_frame, weight=3)

        detail_frame = ttk.Frame(body)
        detail_frame.columnconfigure(0, weight=1)
        detail_frame.rowconfigure(1, weight=1)
        detail_head = ttk.Frame(detail_frame)
        detail_head.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        detail_head.columnconfigure(0, weight=1)
        ttk.Label(detail_head, text="Detail", style="Title.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Button(
            detail_head, text="Copy path", command=lambda: self._copy_selected("path")
        ).grid(row=0, column=1, padx=(8, 4))
        ttk.Button(
            detail_head, text="Copy fix", command=lambda: self._copy_selected("fix")
        ).grid(row=0, column=2, padx=(4, 4))
        ttk.Button(
            detail_head, text="Export JSON…", command=self._export_json
        ).grid(row=0, column=3, padx=(4, 0))
        self.detail_text = tk.Text(
            detail_frame,
            width=36,
            height=7,
            wrap="word",
            state="disabled",
            relief="flat",
            bg=CARD,
            fg=TEXT,
            font=self.f_mono,
            padx=14,
            pady=14,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        self.detail_text.grid(row=1, column=0, sticky="nsew")
        detail_scroll = ttk.Scrollbar(
            detail_frame, orient="vertical", command=self.detail_text.yview
        )
        detail_scroll.grid(row=1, column=1, sticky="ns")
        self.detail_text.configure(yscrollcommand=detail_scroll.set)
        # Configure text tags for rich formatting
        self.detail_text.tag_configure("hint", foreground=MUTED, font=self.f_body)
        self.detail_text.tag_configure("heading", font=self.f_bold, foreground=TEXT, spacing3=6)
        self.detail_text.tag_configure("severity-high", foreground=HIGH_COLOR, font=self.f_bold)
        self.detail_text.tag_configure("severity-medium", foreground=MEDIUM_COLOR, font=self.f_bold)
        self.detail_text.tag_configure("severity-low", foreground=LOW_COLOR, font=self.f_bold)
        self.detail_text.tag_configure("label", font=self.f_bold, foreground=TEXT)
        self.detail_text.tag_configure("value", font=self.f_body, foreground=TEXT)
        self.detail_text.tag_configure("monospace", font=self.f_mono, foreground=TEXT, background="#1e293b", lmargin1=18, lmargin2=18, rmargin=18, spacing1=3, spacing3=3)
        self.detail_text.tag_configure("section", font=self.f_heading, foreground=ACCENT, spacing3=10, spacing1=6)
        self.detail_text.tag_configure("remediation", font=self.f_body, foreground=TEXT, lmargin1=10, lmargin2=10, spacing1=6)
        body.add(detail_frame, weight=2)

        status = ttk.Frame(self.root, padding=(16, 8, 16, 12))
        status.grid(row=5, column=0, sticky="ew")
        status.columnconfigure(0, weight=1)
        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(
            status, textvariable=self.status_var, style="Muted.TLabel"
        ).grid(row=0, column=0, sticky="w")
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=140)
        self.progress.grid(row=0, column=1, padx=(16, 0))

        self._set_detail_hint(
            "WELCOME TO NOXWARDEN\n\nQuick start\n"
            "1. Choose a repository folder with Browse.\n"
            "2. Click Scan Working Tree to inspect files as they exist now.\n"
            "3. In a Git repository, use Scan Staged to inspect staged content.\n"
            "4. Select a finding to read its redacted evidence and suggested fix.\n"
            "5. Search or filter by severity to narrow the results.\n\n"
            "Noxwarden is local and read-only. It never uploads files or changes your repository.\n"
            "Open How to use for the full guide, CLI commands, ignore rules and safety notes."
        )
        self._update_staged_state()

    def _bind_shortcuts(self) -> None:
        """Expose common actions without requiring mouse navigation."""
        self.root.bind("<Control-o>", lambda _event: self._browse())
        self.root.bind("<Control-r>", lambda _event: self._scan_working_tree())
        self.root.bind("<Control-f>", lambda _event: self.search_entry.focus_set())
        self.root.bind("<Control-e>", lambda _event: self._export_json())
        self.root.bind("<Escape>", lambda _event: self._cancel())
        self.root.bind("<F1>", lambda _event: self._show_usage())

    def _clear_filters(self) -> None:
        self.severity_var.set("All")
        self.search_var.set("")
        self.tree.focus_set()

    def _sort_by(self, column: str) -> None:
        if column == self.sort_column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = False
        for name in ("severity", "rule", "path", "line"):
            arrow = " ↓" if name == self.sort_column and self.sort_reverse else (
                " ↑" if name == self.sort_column else ""
            )
            self.tree.heading(
                name, text=name.capitalize() + arrow,
                command=lambda c=name: self._sort_by(c),
            )
        self._render_table()

    # -- help and onboarding ---------------------------------------------

    def _show_usage(self) -> None:
        """Show the complete in-app usage and safety guide."""
        window = tk.Toplevel(self.root)
        window.title("How to use Noxwarden")
        window.geometry("760x680")
        window.minsize(560, 420)
        window.transient(self.root)
        window.columnconfigure(0, weight=1)
        window.rowconfigure(1, weight=1)
        ttk.Label(
            window, text="Noxwarden — Quick user guide", style="Title.TLabel",
            padding=(16, 14, 16, 8),
        ).grid(row=0, column=0, sticky="w")
        frame = ttk.Frame(window, padding=(16, 0, 16, 12))
        frame.grid(row=1, column=0, sticky="nsew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        guide = tk.Text(frame, wrap="word", padx=14, pady=12, relief="flat")
        guide.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=guide.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        guide.configure(yscrollcommand=scroll.set)
        guide.insert("1.0", USAGE_GUIDE)
        guide.configure(state="disabled")
        ttk.Button(window, text="Close", command=window.destroy).grid(
            row=2, column=0, sticky="e", padx=16, pady=(0, 14)
        )
        window.focus_set()

    def _show_about(self) -> None:
        """Show version, privacy and license information."""
        from . import __version__
        messagebox.showinfo(
            "About Noxwarden",
            f"Noxwarden {__version__}\\n\\n"
            "Offline repository hygiene scanner.\\n"
            "Read-only: scans files and staged Git blobs without changing them.\\n"
            "No network, telemetry, uploads or third-party runtime dependencies.\\n\\n"
            "MIT License. See LICENSE for details.\\n"
            "Security is heuristic: a clean scan is not a guarantee.",
            parent=self.root,
        )

    # -- path handling ----------------------------------------------------

    def _browse(self) -> None:
        initial = self.path_var.get() or os.getcwd()
        chosen = filedialog.askdirectory(
            initialdir=initial, title="Choose a repository folder"
        )
        if chosen:
            self.path_var.set(os.path.abspath(chosen))
            self._update_staged_state()

    def _refresh_path(self) -> None:
        self._update_staged_state()

    def _on_profile_change(self, _event: object = None) -> None:
        try:
            policy = load_policy(self.profile_var.get())
            self.max_size_var.set(policy.max_size_mb)
        except Exception as exc:
            messagebox.showerror("Policy profile", str(exc), parent=self.root)

    def _update_staged_state(self) -> None:
        path = self.path_var.get()
        try:
            available = bool(path) and is_git_repo(path)
        except Exception:
            available = False
        if available:
            self.staged_button.configure(state="normal")
            self.staged_hint.configure(text="Staged scan available")
        else:
            self.staged_button.configure(state="disabled")
            self.staged_hint.configure(
                text="Staged scan requires a Git repository at the selected folder"
            )

    # -- scanning ---------------------------------------------------------

    def _scan_working_tree(self) -> None:
        self._start_scan(staged=False)

    def _scan_staged(self) -> None:
        self._start_scan(staged=True)

    def _start_scan(self, staged: bool) -> None:
        if self.controller.is_running():
            return
        path = self.path_var.get()
        if not os.path.isdir(path):
            messagebox.showerror("Noxwarden", "Choose a valid folder first.")
            return
        if staged and not is_git_repo(path):
            messagebox.showerror(
                "Noxwarden",
                "The selected folder is not inside a Git repository.",
            )
            return
        self._set_busy(True)
        self.status_var.set(
            "Scanning staged files…" if staged else "Scanning working tree…"
        )
        self.progress.configure(mode="determinate", maximum=100, value=0)
        try:
            max_size_mb = float(self.max_size_var.get())
            if not 0.1 <= max_size_mb <= 1024.0:
                raise ValueError
        except (tk.TclError, TypeError, ValueError):
            self._set_busy(False)
            self.progress.stop()
            messagebox.showerror(
                "Invalid threshold", "Enter a large-file threshold between 0.1 and 1024 MB.",
                parent=self.root,
            )
            return
        if not self.controller.start(
            path, staged=staged, max_size_mb=max_size_mb, profile=self.profile_var.get()
        ):
            self._set_busy(False)
            self.progress.stop()

    def _cancel(self) -> None:
        if self.controller.is_running():
            self.controller.cancel()
            self.status_var.set("Cancelling…")
            self.cancel_button.configure(state="disabled")

    def _poll(self) -> None:
        if self._closing:
            return
        self.controller.poll()
        self.root.after(80, self._poll)

    def _set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        self.scan_button.configure(state=state)
        self.cancel_button.configure(state="normal" if busy else "disabled")
        if not busy:
            self._update_staged_state()
        else:
            self.staged_button.configure(state="disabled")

    # -- result handling --------------------------------------------------

    def _on_progress(self, event: dict[str, object]) -> None:
        """Update progress only on the Tk main thread via the controller queue."""
        total = max(1, int(event.get("total", 0)))
        current = int(event.get("current", 0))
        phase = str(event.get("phase", "scan"))
        path = str(event.get("path", ""))
        self.progress.configure(mode="determinate", maximum=total, value=current)
        self.status_var.set(f"Scanning {phase}: {current}/{total}  {path}")

    def _on_result(self, result: ScanResult) -> None:
        self.result = result
        self.all_findings = list(result.findings)
        self.selected = None
        self._render_summary(result)
        self._render_table()
        mode = "working tree" if result.mode == "working-tree" else "staged"
        suffix = f" — {len(result.warnings)} warning(s)" if result.warnings else ""
        self.status_var.set(
            f"Scanned {result.root} ({mode}) in {result.duration_s:.2f}s · "
            f"{result.counts['total']} finding(s){suffix}"
        )
        self._set_busy(False)
        self.progress.stop()
        if result.warnings:
            self._set_detail_hint(
                "SCAN WARNINGS\n\nSome files could not be fully inspected. "
                "Review these warnings before treating the scan as clean.\n\n"
                + "\n".join(f"• {warning}" for warning in result.warnings)
            )
        elif not result.findings:
            self._set_detail_hint(
                "NO FINDINGS\n\nThis repository passed the checks that Noxwarden ran. "
                "A clean heuristic scan is not a guarantee that no secrets or risks exist."
            )
        else:
            self._set_detail_hint(
                "SCAN COMPLETE\n\nSelect a finding in the table to inspect its "
                "redacted evidence, impact and recommended remediation."
            )

    def _on_error(self, message: str) -> None:
        self._set_busy(False)
        self.progress.stop()
        self.status_var.set("Scan failed.")
        self._set_detail_hint(f"Error: {message}")

    def _on_cancelled(self) -> None:
        self._set_busy(False)
        self.progress.stop()
        self.status_var.set("Scan cancelled.")

    def _on_traceback(self, text: str) -> None:
        self._set_detail_hint(f"Unexpected error:\n{text}")

    def _render_summary(self, result: ScanResult) -> None:
        counts = result.counts
        for key, label in self.card_labels.items():
            label.configure(text=str(counts.get(key, 0)))

    def _render_table(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.filtered = []
        if self.result is None:
            self.count_label.configure(text="0 findings")
            return
        severity = self.severity_var.get().lower()
        needle = self.search_var.get().strip().lower()
        rank = {"high": 0, "medium": 1, "low": 2}
        sorters = {
            "severity": lambda f: (rank.get(f.severity, 3), f.path.lower(), f.line or 0),
            "rule": lambda f: f.rule_id.lower(),
            "path": lambda f: (f.path.lower(), f.line or 0),
            "line": lambda f: (f.line is None, f.line or 0),
        }
        findings = sorted(
            self.result.findings, key=sorters[self.sort_column], reverse=self.sort_reverse
        )
        for finding in findings:
            if severity != "all" and finding.severity != severity:
                continue
            haystack = " ".join(
                [
                    finding.rule_id,
                    finding.severity,
                    finding.path,
                    finding.snippet,
                    finding.fix,
                ]
            ).lower()
            if needle and needle not in haystack:
                continue
            index = len(self.filtered)
            self.filtered.append(finding)
            self.tree.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    finding.severity.upper(),
                    finding.rule_id,
                    finding.path,
                    "" if finding.line is None else finding.line,
                ),
                tags=(finding.severity,),
            )
        total = len(self.result.findings)
        shown = len(self.filtered)
        self.count_label.configure(
            text=f"{shown} of {total} findings"
            if shown != total
            else f"{total} findings"
        )
        if self.selected is not None:
            try:
                selected_index = self.filtered.index(self.selected)
            except ValueError:
                self.selected = None
                self._set_detail_hint(
                    "The selected finding is hidden by the current filters. "
                    "Choose another finding or clear the filters."
                )
            else:
                selected_iid = str(selected_index)
                self.tree.selection_set(selected_iid)
                self.tree.see(selected_iid)
        elif total and not shown:
            self._set_detail_hint(
                "No findings match the current filters. "
                "Clear the filters or change your search."
            )

    def _on_select(self, _event: object = None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        index = int(selection[0])
        if 0 <= index < len(self.filtered):
            self.selected = self.filtered[index]
            self._show_detail(self.selected)

    def _on_double_click(self, _event: object = None) -> None:
        self._on_select()

    def _show_detail(self, finding: Finding) -> None:
        """Display a finding with rich formatting using text tags."""
        where = finding.path + (
            f":{finding.line}" if finding.line is not None else ""
        )
        why = (
            "This is a high-confidence credential or private-key pattern. "
            "Treat it as exposed, remove it from the repository, and rotate/revoke it."
            if finding.severity == "high"
            else "This heuristic may indicate a credential or repository hygiene risk. "
            "Verify the context before changing anything."
        )
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")

        # Title section
        self.detail_text.insert("end", "Finding Details\n", "section")

        # Severity with colored tag
        self.detail_text.insert("end", "Severity:  ", "label")
        self.detail_text.insert("end", f"{finding.severity.upper()}\n", f"severity-{finding.severity}")

        # Rule ID
        self.detail_text.insert("end", "Rule:      ", "label")
        self.detail_text.insert("end", f"{finding.rule_id}\n", "value")

        # File location
        self.detail_text.insert("end", "File:      ", "label")
        self.detail_text.insert("end", f"{where}\n\n", "value")

        # Why this matters
        self.detail_text.insert("end", "Why this matters:\n", "heading")
        self.detail_text.insert("end", f"  {why}\n\n", "value")

        # Redacted evidence
        self.detail_text.insert("end", "Redacted evidence:\n", "heading")
        self.detail_text.insert("end", f"  {finding.snippet}\n\n", "monospace")

        # Suggested remediation
        self.detail_text.insert("end", "Suggested remediation:\n", "heading")
        self.detail_text.insert("end", f"  {finding.fix}\n\n", "remediation")

        # Safety note
        self.detail_text.insert("end", "Safety: ", "label")
        self.detail_text.insert("end",
            "Noxwarden never displays the detected secret value. "
            "Do not paste credentials into public issues or support requests.", "hint")

        self.detail_text.configure(state="disabled")

    def _set_detail_hint(self, text: str) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", text)
        self.detail_text.tag_add("hint", "1.0", "end")
        self.detail_text.configure(state="disabled")

    def _copy_selected(self, attribute: str) -> None:
        if self.selected is None:
            return
        value = getattr(self.selected, attribute)
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(str(value))
            self.status_var.set(f"Copied {attribute} to clipboard.")
        except tk.TclError as exc:
            self.status_var.set("Could not access the clipboard.")
            messagebox.showerror("Clipboard", str(exc), parent=self.root)

    def _export_json(self) -> None:
        if self.result is None:
            messagebox.showinfo("Noxwarden", "No scan results available to export.", parent=self.root)
            return
        chosen = filedialog.asksaveasfilename(
            initialdir=self.path_var.get() or os.getcwd(),
            title="Export scan results as JSON",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if chosen:
            try:
                export_result_json(self.result, chosen)
                self.status_var.set(f"Exported scan results to {chosen}")
            except Exception as exc:
                messagebox.showerror("Export Error", str(exc), parent=self.root)

    def _export_sarif(self) -> None:
        if self.result is None:
            messagebox.showinfo("Noxwarden", "No scan results available to export.", parent=self.root)
            return
        chosen = filedialog.asksaveasfilename(
            initialdir=self.path_var.get() or os.getcwd(),
            title="Export SARIF 2.1.0",
            defaultextension=".sarif",
            filetypes=[("SARIF files", "*.sarif"), ("JSON files", "*.json")],
        )
        if chosen:
            try:
                with open(chosen, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(format_result_sarif(self.result))
                    handle.write("\n")
                self.status_var.set(f"Exported SARIF results to {chosen}")
            except OSError as exc:
                messagebox.showerror("Export Error", str(exc), parent=self.root)

    def _save_baseline(self) -> None:
        if self.result is None:
            messagebox.showinfo("Noxwarden", "Run a scan before saving a baseline.", parent=self.root)
            return
        chosen = filedialog.asksaveasfilename(
            initialdir=self.path_var.get() or os.getcwd(),
            title="Save Noxwarden baseline",
            defaultextension=".json",
            filetypes=[("JSON baseline", "*.json")],
        )
        if chosen:
            try:
                count = write_baseline(self.all_findings, chosen)
                self.status_var.set(f"Saved {count} fingerprint(s) to baseline.")
            except BaselineError as exc:
                messagebox.showerror("Baseline Error", str(exc), parent=self.root)

    def _load_baseline(self) -> None:
        if self.result is None:
            messagebox.showinfo("Noxwarden", "Run a scan before applying a baseline.", parent=self.root)
            return
        chosen = filedialog.askopenfilename(
            initialdir=self.path_var.get() or os.getcwd(),
            title="Load Noxwarden baseline",
            filetypes=[("JSON baseline", "*.json"), ("All files", "*.*")],
        )
        if not chosen:
            return
        try:
            baseline = load_baseline(chosen)
            remaining, matched, resolved = compare_baseline(self.all_findings, baseline)
            self.result.findings = remaining
            self.result.baseline_matched = matched
            self.result.baseline_resolved = resolved
            self.selected = None
            self._render_summary(self.result)
            self._render_table()
            self.status_var.set(
                f"Baseline applied: {matched} existing finding(s) suppressed; "
                f"{resolved} resolved finding(s); {len(remaining)} new finding(s) remain."
            )
        except BaselineError as exc:
            messagebox.showerror("Baseline Error", str(exc), parent=self.root)

    def _on_close(self) -> None:
        self._closing = True
        self.controller.cancel()
        self.root.destroy()


def export_result_json(result: ScanResult, path: str) -> None:
    from .output import format_result_json
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(format_result_json(result))


def run_gui(initial_path: str | None = None) -> int:
    """Launch the GUI. Returns a process exit code."""

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(
            "noxwarden: the GUI requires a Tk display. "
            f"({exc}) Use 'noxwarden scan' for terminal output.",
            file=sys.stderr,
        )
        return 2

    try:
        app = NoxwardenApp(root)
        if initial_path:
            app.path_var.set(os.path.abspath(initial_path))
            app._update_staged_state()
        root.mainloop()
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass
    return 0


__all__ = ["NoxwardenApp", "ScanController", "run_gui"]
