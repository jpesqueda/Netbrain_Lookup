"""Textual interface; all live lookups use the same engine as the CLI."""
from argparse import Namespace
from collections import Counter
from pathlib import Path
from textual import on, work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import (Button, Collapsible, DataTable, Footer, Header, Input,
                             Label, ProgressBar, RichLog, Select, Static, Switch)
from . import engine, config, __version__
from .cli import execute

TABLE_COLUMNS = [
    ("Target", "target"), ("Type", "target_type"), ("Status", "status"),
    ("Endpoint IP", "endpoint_ip"), ("MAC Address", "endpoint_mac"),
    ("Switch", "switch_name"), ("Switch IP", "switch_ip"),
    ("Interface", "switch_port"), ("Port Description", "port_description"),
]


class LookupApp(App):
    TITLE = "NETBRAIN ENDPOINT LOOKUP"
    SUB_TITLE = f"v{__version__}"
    CSS = """
    Screen { background: #101820; color: #e0e9ef; }
    #body { padding: 1 2; }
    Header { background: #172630; color: #b5e8df; }
    Footer { background: #172630; }
    Label { color: #a9d6d2; margin-top: 1; }
    Input { border: round #3c626b; background: #15242d; margin-bottom: 0; }
    Input:focus { border: round #69d8c6; }
    Select { margin-bottom: 1; }
    Collapsible { border: round #34515c; background: #15222b; margin-bottom: 1; padding: 0 1; }
    .buttons { height: auto; margin: 1 0; }
    Button { border: round #45636d; margin-right: 1; background: #223844; color: #e0e9ef; }
    Button:focus { border: round #69d8c6; }
    #start { background: #236459; color: #ffffff; }
    #events { height: 8; border: round #34515c; }
    #results { height: 15; border: round #34515c; }
    #state { color: #a9d6d2; height: auto; margin: 1 0; }
    #details { height: auto; }
    #progress { margin: 1 0; }
    #auth-hint { color: #a0aeb8; height: auto; }
    """
    BINDINGS = [("ctrl+q", "safe_quit", "Exit"), ("f2", "new_lookup", "New lookup")]

    def __init__(self, args, session=None):
        super().__init__()
        self.args = args
        self.session = session
        self._prompted_password = args.password if getattr(args, 'password_source', None) == 'GETPASS' else None
        if self._prompted_password is not None:
            args.password = None
        self.rows = []
        self.running = False
        self.last_code = 0

    def compose(self) -> ComposeResult:
        a = self.args
        yield Header()
        with VerticalScroll(id="body"):
            with Collapsible(title="Connected & Authenticated" if self.session else "Connection settings", collapsed=bool(self.session), id="connection"):
                if self.session:
                    yield Static(f"Authenticated: {self.session.domain_label}", markup=False)
                yield Label("NetBrain HTTPS URL")
                yield Input(value=a.url or "", placeholder="https://netbrain.example.local", id="url", disabled=bool(self.session))
                yield Label("Username")
                yield Input(value=a.username or "", id="username", disabled=bool(self.session))
                yield Label("Password")
                yield Input(password=True, value=a.password or "", placeholder="Captured via secure prompt" if self._prompted_password else "Enter password", id="password")
                yield Label("Show password")
                yield Switch(value=False, id="show-password")
                yield Label("Authentication ID (optional)")
                yield Input(value=a.auth_id or "", id="auth-id", disabled=bool(self.session))
                yield Static("Leave Authentication ID empty for the default method.", id="auth-hint", markup=False)
                yield Label("Disable TLS validation (unsafe)")
                yield Switch(value=a.insecure, id="insecure", disabled=bool(self.session))
                yield Label("Tenant (name or ID; optional if only one)")
                yield Input(value=a.tenant or "", id="tenant", disabled=bool(self.session))
                yield Label("Domain (name or ID; optional if only one)")
                yield Input(value=a.domain or "", id="domain", disabled=bool(self.session))
                yield Button("Save configuration", id="save-config", disabled=a.no_config or a.demo)
                yield Static("Save non-secret connection and advanced settings to local YAML.", markup=False)
            with Collapsible(title="Search input", collapsed=False, id="search-input"):
                yield Select([("Single IP / MAC / Hostname", "host"), ("Hosts file", "file")],
                             value="file" if a.hosts_file else "host", allow_blank=False, id="source")
                yield Input(value=a.hosts_file or a.host or "", placeholder="IP, MAC, hostname or file path", id="target")
                yield Label("Output CSV or directory (optional)")
                yield Input(value=a.output or "", placeholder="Leave blank for screen-only results", id="output")
                yield Label("Diagnostic log (optional)")
                yield Input(value=a.log or "", placeholder="Automatic with CSV; otherwise optional", id="log-path")
            with Collapsible(title="Advanced settings", collapsed=True):
                yield Label("Wildcard hostname (managed devices)")
                yield Switch(value=a.wildcard, id="wildcard")
                yield Label("Optional local DNS resolution")
                yield Switch(value=a.resolve_dns, id="resolve-dns")
                yield Label("Search mode")
                yield Select([("Fast", "fast"), ("Standard", "standard"), ("Deep", "deep")],
                             value="fast" if a.fast else "deep" if a.deep else "standard",
                             allow_blank=False, id="mode")
                yield Label("Workers (1-20)")
                yield Input(value=str(a.workers), type="integer", id="workers")
                yield Label("Timeout / retries")
                yield Input(value=str(a.timeout), type="integer", id="timeout")
                yield Input(value=str(a.retries), type="integer", id="retries")
                yield Label("Overwrite existing reports")
                yield Switch(value=a.overwrite, id="overwrite")
            with Horizontal(classes="buttons"):
                yield Button("Start lookup", id="start", variant="success")
                yield Button("New lookup", id="new")
                yield Button("Exit", id="exit")
            yield Static("Ready", id="state", markup=False)
            yield ProgressBar(total=100, show_eta=False, id="progress")
            with Collapsible(title="Execution messages", collapsed=True, id="messages"):
                yield RichLog(id="events", markup=False, highlight=False)
            with Collapsible(title="Endpoint results", collapsed=False, id="result-section"):
                yield Select([("All", "all"), ("Found", "found"), ("Not found", "not-found"),
                              ("Errors", "error"), ("Other", "other")], value="all",
                             allow_blank=False, id="filter")
                yield Input(placeholder="Filter by IP, MAC, switch or port", id="filter-text")
                yield DataTable(cursor_type="row", zebra_stripes=True, id="results")
                yield Static("", id="shown", markup=False)
            with Collapsible(title="Selected endpoint", collapsed=True, id="detail-section"):
                yield Static("Select a row to see all fields.", id="details", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Expand all", id="expand")
                yield Button("Collapse all", id="collapse")
            for key, title in [("input", "Input"), ("summary", "Results"), ("output-summary", "Output"),
                               ("methods", "Search methods"), ("verification", "Secondary verification")]:
                with Collapsible(title=title, collapsed=key in ("methods", "verification"), id="s-"+key):
                    yield Static("No results yet.", id="v-"+key, markup=False)
        yield Footer()

    def on_mount(self):
        self.query_one("#results", DataTable).add_columns(*(name for name, _ in TABLE_COLUMNS))
        if self.session:
            self.query_one("#password", Input).display = False
            self.query_one("#show-password", Switch).display = False
            self.query_one("#target", Input).focus()
            self.query_one("#state", Static).update("Connected & Authenticated")
        else:
            self.query_one("#password", Input).focus()
        self.args.password = None
        if self.args.demo:
            rows = []
            for ip, status, switch, port in [
                ("192.0.2.10", "found", "LAB-SW-01", "Gi1/0/10"),
                ("192.0.2.20", "found", "LAB-SW-02", "Gi1/0/20"),
                ("192.0.2.30", "not-found", "", ""),
                ("192.0.2.40", "error", "", ""),
            ]:
                row = engine.empty_row(engine.make_target(ip), status)
                if status == "found":
                    row.update(endpoint_ip=ip, endpoint_mac="aa:bb:cc:dd:ee:"+ip.split(".")[-1],
                               switch_name=switch, switch_port=port, lookup_method="DIRECT_IP",
                               verification="PRIMARY", port_description="LAB-ENDPOINT")
                rows.append(row)
            engine.annotate_matches(rows)
            self.receive("result", {"rows": rows, "output": "Not written (demo)", "log": "Not written (demo)",
                                    "elapsed": 0, "fallback": {"requested": 0}, "workers": 5, "mode": "DEMO"})
            self.query_one("#state", Static).update("OFFLINE DEMO — simulated results only; no network requests or reports.")
            self.query_one("#start", Button).disabled = True
            self.query_one("#new", Button).disabled = True

    def field(self, name):
        return self.query_one("#"+name, Input).value.strip()

    @on(Button.Pressed)
    def button(self, event):
        key = event.button.id
        if key == "start":
            self.start_lookup()
        elif key == "save-config":
            self.save_configuration()
        elif key == "new":
            self.action_new_lookup()
        elif key == "exit":
            self.action_safe_quit()
        elif key in ("expand", "collapse"):
            for widget in self.query(Collapsible):
                widget.collapsed = key == "collapse"

    def save_configuration(self):
        if self.running or self.args.no_config or self.args.demo:
            return
        try:
            # Only these allowlisted fields are written; password and token
            # widgets, search targets and output paths are never read here.
            mode = self.query_one("#mode", Select).value
            values = {
                "url": self.field("url") or None,
                "username": self.field("username") or None,
                "tenant": self.field("tenant") or None,
                "domain": self.field("domain") or None,
                "auth_id": self.field("auth-id") or None,
                "insecure": self.query_one("#insecure", Switch).value,
                "ca_file": self.args.ca_file,
                "workers": int(self.field("workers")),
                "timeout": int(self.field("timeout")),
                "retries": int(self.field("retries")),
                "retry_backoff": self.args.retry_backoff,
                "mac_style": self.args.mac_style,
                "search_mode": mode,
                "view": self.args.view,
            }
            # Do not silently replace a malformed file.
            config.load(self.args.config_path)
            path = config.save(self.args.config_path, values)
            self.notify(f"Configuration saved: {path}")
            self.query_one("#state", Static).update(f"Configuration saved: {path}")
        except config.ConfigError as exc:
            self.notify(str(exc), severity="error")
        except (ValueError, OSError):
            self.notify("Invalid configuration values or unable to save file.", severity="error")

    def action_safe_quit(self):
        if self.running:
            self.notify("Lookup is still running; wait for completion.", severity="warning")
        else:
            self.exit(self.last_code)

    def action_new_lookup(self):
        if self.args.demo:
            return
        if self.running:
            self.notify("Lookup is still running.", severity="warning")
            return
        self.rows = []
        self.refresh_table()
        self.query_one("#events", RichLog).clear()
        self.query_one("#progress", ProgressBar).update(progress=0)
        self.query_one("#state", Static).update("Ready")
        for widget in self.query("Static"):
            if widget.id and widget.id.startswith("v-"):
                widget.update("No results yet.")
        self.query_one("#details", Static).update("Select a row to see all fields.")
        self.query_one("#connection", Collapsible).collapsed = False
        self.query_one("#search-input", Collapsible).collapsed = False
        self._prompted_password = None
        self.query_one("#password", Input).value = ""
        self.query_one("#show-password", Switch).value = False
        self.query_one("#target" if self.session else "#password", Input).focus()

    def start_lookup(self):
        if self.running:
            return
        a = Namespace(**vars(self.args))
        a.url, a.username = self.field("url"), self.field("username")
        typed = self.query_one("#password", Input).value
        a.password = typed if typed else self._prompted_password
        a.password_source = "PREAUTHENTICATED" if self.session else ("TUI_INPUT" if typed else "GETPASS")
        a.auth_id = self.field("auth-id") or None
        a.tenant, a.domain = self.field("tenant") or None, self.field("domain") or None
        target = self.field("target")
        if not target or (not self.session and not all((a.url, a.username, a.password))):
            self.query_one("#state", Static).update("ERROR: URL, username, password and target are required.")
            return
        a.hosts_file = target if self.query_one("#source", Select).value == "file" else None
        a.host = None if a.hosts_file else target
        if a.hosts_file and not Path(a.hosts_file).is_file():
            self.query_one("#state", Static).update("ERROR: Hosts file not found.")
            return
        a.output = self.field("output") or None
        a.log = self.field("log-path") or None
        mode = self.query_one("#mode", Select).value
        a.fast, a.deep, a.standard = mode == "fast", mode == "deep", mode == "standard"
        try:
            a.workers, a.timeout, a.retries = (int(self.field(k)) for k in ("workers", "timeout", "retries"))
            if not 1 <= a.workers <= 20 or a.timeout < 1 or not 0 <= a.retries <= 10:
                raise ValueError
        except ValueError:
            self.query_one("#state", Static).update("ERROR: Workers 1-20, timeout > 0, retries 0-10.")
            return
        a.insecure = self.query_one("#insecure", Switch).value
        if a.insecure and a.ca_file:
            self.query_one("#state", Static).update("ERROR: CA file and insecure mode conflict.")
            return
        a.wildcard = self.query_one("#wildcard", Switch).value
        a.resolve_dns = self.query_one("#resolve-dns", Switch).value
        a.overwrite = self.query_one("#overwrite", Switch).value
        a.non_interactive = True
        self._prompted_password = None
        self.query_one("#password", Input).value = ""
        self.query_one("#password", Input).placeholder = "Enter password"
        self.query_one("#show-password", Switch).value = False
        self.rows = []
        self.refresh_table()
        self.query_one("#details", Static).update("Select a row to see all fields.")
        for widget in self.query("Static"):
            if widget.id and widget.id.startswith("v-"):
                widget.update("No results yet.")
        self.query_one("#events", RichLog).clear()
        self.query_one("#progress", ProgressBar).update(progress=0)
        self.query_one("#state", Static).update("Connecting...")
        self.query_one("#start", Button).disabled = True
        self.running = True
        self.run_lookup(a)

    @work(thread=True, exclusive=True)
    def run_lookup(self, args):
        engine.EVENT = lambda kind, data: self.call_from_thread(self.receive, kind, data)
        code = 1
        try:
            code = execute(args, session=self.session)
        finally:
            engine.EVENT = None
            self.call_from_thread(self.finished, code)

    def receive(self, kind, data):
        if kind == "message":
            self.query_one("#events", RichLog).write(data)
            if "ERROR:" in data:
                self.query_one("#state", Static).update(data)
                self.query_one("#messages", Collapsible).collapsed = False
        elif kind == "progress":
            percent, done, total, phase = data
            self.query_one("#progress", ProgressBar).update(progress=percent)
            self.query_one("#state", Static).update(f"{phase}: {done}/{total}")
        elif kind == "result":
            self.rows = data["rows"]
            self.refresh_table()
            counts = engine.target_summary(self.rows)
            types = counts
            methods = Counter(r["lookup_method"] for r in self.rows)
            self.query_one("#v-input", Static).update(
                f"Total targets: {counts['total']}\nIP targets: {types['IP']}\nMAC targets: {types['MAC']}\nHostname targets: {types['HOSTNAME']}\nWorkers: {data['workers']}\nMode: {data['mode']}")
            self.query_one("#v-summary", Static).update(
                f"Found: {counts['found']}\nNot found: {counts['not-found']}\nErrors: {counts['error']}\nOther: {counts['other']}\nResult rows: {len(self.rows)}")
            self.query_one("#v-output-summary", Static).update(
                f"CSV report: {data['output']}\nDiagnostic log: {data['log']}\nExecution time: {data['elapsed']:.2f}s")
            self.query_one("#v-methods", Static).update("\n".join(f"{k}: {v}" for k,v in sorted(methods.items())))
            stats = data["fallback"]
            self.query_one("#v-verification", Static).update(
                "Not requested" if not stats["requested"] else "\n".join(f"{k}: {v}" for k,v in stats.items()))
            self.query_one("#progress", ProgressBar).update(progress=100)
            self.query_one("#connection", Collapsible).collapsed = True
            self.query_one("#search-input", Collapsible).collapsed = True
            self.query_one("#result-section", Collapsible).collapsed = False
            self.query_one("#result-section", Collapsible).scroll_visible()

    def finished(self, code):
        self.running = False
        self.last_code = code
        self.query_one("#start", Button).disabled = code == 3 and self.session is not None
        if code == 3 and self.session is not None:
            self.query_one("#state", Static).update("Session rejected. Exit and reopen to authenticate again.")
        elif code == 0:
            self.query_one("#state", Static).update("Lookup completed successfully.")
        elif self.rows:
            self.query_one("#state", Static).update("Lookup completed with errors. See diagnostic log.")
        else:
            self.query_one("#messages", Collapsible).collapsed = False

    @on(Switch.Changed, "#show-password")
    def toggle_password(self, event):
        self.query_one("#password", Input).password = not event.value

    @on(Select.Changed, "#filter")
    def filter_changed(self, event):
        self.refresh_table()

    @on(Input.Changed, "#filter-text")
    def text_changed(self, event):
        self.refresh_table()

    def refresh_table(self):
        table = self.query_one("#results", DataTable)
        if not table.columns:
            return
        choice = self.query_one("#filter", Select).value
        term = self.field("filter-text").casefold()
        table.clear()
        count = 0
        for i, row in enumerate(self.rows):
            status = row["status"]
            if choice != "all" and not (status == choice or choice == "other" and status not in ("found","not-found","error")):
                continue
            if term and term not in " ".join(str(v) for v in row.values()).casefold():
                continue
            from rich.text import Text
            color = {"found":"green", "not-found":"yellow", "error":"red"}.get(status, "white")
            table.add_row(*(Text(str(row.get(k, "")).replace("-", " ").upper(), style=color)
                            if k == "status" else Text(str(row.get(k,""))) for _,k in TABLE_COLUMNS), key=str(i))
            count += 1
        self.query_one("#shown", Static).update(f"Showing {count} of {len(self.rows)} rows")

    @on(DataTable.RowSelected, "#results")
    def selected(self, event):
        row = self.rows[int(event.row_key.value)]
        self.query_one("#details", Static).update("\n".join(f"{k}: {v}" for k,v in row.items()))
        section = self.query_one("#detail-section", Collapsible)
        section.collapsed = False
        section.scroll_visible()
