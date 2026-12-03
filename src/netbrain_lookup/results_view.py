"""Minimal CLI results viewer: only surrounding sections collapse."""
from rich.text import Text
from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Collapsible, DataTable, Footer, Header, Static
from . import engine, __version__
from .tui import TABLE_COLUMNS

def connection_blocks(messages):
    groups = {"connectivity": [], "authentication": []}
    current = None
    for line in messages:
        if "Validating NetBrain connectivity" in line:
            current = "connectivity"
        elif "Connecting to NetBrain API" in line:
            current = "authentication"
        elif "Searching " in line:
            current = None
        elif current and line.strip():
            groups[current].append(line.strip())
    return groups

class ResultsApp(App):
    TITLE = "NETBRAIN ENDPOINT LOOKUP"
    SUB_TITLE = f"v{__version__}"
    CSS = """
    Screen { background: #101613; color: #dce8df; }
    Header, Footer { background: #172630; }
    VerticalScroll { padding: 0 1; }
    Collapsible { border: none; padding: 0; margin: 0; background: #101613; }
    Static { height: auto; }
    #results-table { height: 14; border: solid #448b67; }
    .heading { color: #75dfcb; margin-top: 1; }
    """
    BINDINGS = [("f4","expand_all","Expand all"),("f5","collapse_all","Collapse all"),
                ("q","quit","Exit"),("ctrl+q","quit","Exit")]

    def __init__(self, result, messages):
        super().__init__()
        self.result = result
        self.messages = messages

    def compose(self) -> ComposeResult:
        counts = engine.target_summary(self.result["rows"])
        info = connection_blocks(self.messages)
        yield Header()
        with VerticalScroll():
            for title, key in [("Validating NetBrain connectivity...", "connectivity"),
                               ("Connecting to NetBrain API...", "authentication")]:
                with Collapsible(title=title, collapsed=True):
                    yield Static("\n".join(info[key]) or "See CLI execution.", markup=False)
            with Collapsible(title=f"Searching {counts['total']} target(s)...", collapsed=False):
                yield Static(f"IP lookup       : {counts['IP']}\nMAC lookup      : {counts['MAC']}\nHostname lookup : {counts['HOSTNAME']}\nProgress        : 100%", markup=False)
            yield Static("NetBrain Endpoint Results", classes="heading")
            # This table is deliberately not a child of any Collapsible.
            yield DataTable(id="results-table", zebra_stripes=True, cursor_type="row")
            yield Static("SUMMARY", classes="heading")
            with Collapsible(title="Input", collapsed=True):
                yield Static(f"Total targets    : {counts['total']}\nIP targets       : {counts['IP']}\nMAC targets      : {counts['MAC']}\nHostname targets : {counts['HOSTNAME']}", markup=False)
            with Collapsible(title="Results", collapsed=False):
                yield Static(f"Found     : {counts['found']}\nNot found : {counts['not-found']}\nErrors    : {counts['error']}\nOther     : {counts['other']}", markup=False)
            with Collapsible(title="Output", collapsed=True):
                yield Static(f"CSV report     : {self.result['output']}\nDiagnostic log : {self.result['log']}\nExecution time : {self.result['elapsed']:.2f}s", markup=False)
            yield Static(Text("Lookup completed with errors." if self.result["errors"] else "Lookup completed successfully.",style="yellow" if self.result["errors"] else "green"))
        yield Footer()

    def on_mount(self):
        table=self.query_one("#results-table",DataTable)
        table.add_columns(*(name for name,_ in TABLE_COLUMNS))
        for row in self.result["rows"]:
            status=row["status"]
            color={"found":"green","not-found":"yellow","error":"red"}.get(status,"white")
            table.add_row(*(Text(status.replace("-"," ").upper(),style=color) if key=="status" else Text(str(row.get(key,"N/A"))) for _,key in TABLE_COLUMNS))

    def action_expand_all(self):
        for block in self.query(Collapsible):
            block.collapsed=False

    def action_collapse_all(self):
        for block in self.query(Collapsible):
            block.collapsed=True
