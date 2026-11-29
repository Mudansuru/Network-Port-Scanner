"""The window. All thinking happens elsewhere (gui/session.py, gui/formatting.py);
this file only draws widgets and passes things along.

Start it with:   python main.py
"""
import os
import webbrowser
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from core.models import Severity
from core.validation import ValidationError, validate_port_range, validate_target
from gui import formatting as fmt
from gui import theme
from gui.session import ScanSession
from reports.export import default_filename, export_csv, export_json

POLL_MS = 100           # how often the window looks for news from the scan
FONT = theme.FONT
FONT_BOLD = theme.FONT_BOLD
OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"     # saved files start here
EXPORTS = {   # kind: (file type name, pattern, extension, dialog title)
    "pdf": ("PDF report", "*.pdf", ".pdf", "Save the PDF report"),
    "csv": ("CSV file (opens in Excel)", "*.csv", ".csv", "Export results as CSV"),
    "json": ("JSON file", "*.json", ".json", "Export results as JSON"),
}


class ScannerApp:
    def __init__(self, root):
        self.root = root
        self.session = None
        self.row_records = {}           # table row id -> the port's record
        self.last_result = None         # the finished scan, used by the Save/Export buttons
        self.last_stopped = False
        self._picked = None             # (row id, its normal tags) of the row you clicked

        root.title("Network Port Scanner and Security Assessment Tool")
        root.geometry("1240x780")
        root.minsize(1060, 640)
        self.palette = theme.apply(root)

        self.target_var = tk.StringVar(value="127.0.0.1")
        self.start_var = tk.StringVar(value="1")
        self.end_var = tk.StringVar(value="1024")
        self.quick_var = tk.BooleanVar(value=False)
        self.checks_var = tk.BooleanVar(value=True)
        self.status_var = tk.StringVar(value="Ready. Enter a target and press Start Scan.")
        self.summary_var = tk.StringVar(value="")
        self.target_info_var = tk.StringVar(value="")

        self._build()
        theme.dark_title_bar(root)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(300, self.show_welcome)

    # ------------------------------------------------------------------ layout
    def _build(self):
        main = ttk.Frame(self.root, padding=10)
        main.pack(fill="both", expand=True)

        p = self.palette
        ttk.Label(main, text="Network Port Scanner", style="Title.TLabel").pack(anchor="w")
        tk.Frame(main, height=3, width=76, background=p["accent_hover"]).pack(anchor="w", pady=(3, 6))
        ttk.Label(main, text="Find open ports, see what software is behind them, and learn what to fix.",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 10))

        form = ttk.LabelFrame(main, text="Scan settings", padding=8)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)

        ttk.Label(form, text="Target (IP address or website name):").grid(row=0, column=0, sticky="w")
        self.target_entry = ttk.Entry(form, textvariable=self.target_var)
        self.target_entry.grid(row=0, column=1, columnspan=3, sticky="we", padx=6)

        ttk.Label(form, text="Start port:").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ports = ttk.Frame(form)
        ports.grid(row=1, column=1, columnspan=3, sticky="w", padx=6, pady=(6, 0))
        self.start_entry = ttk.Entry(ports, textvariable=self.start_var, width=8)
        self.start_entry.pack(side="left")
        ttk.Label(ports, text="End port:").pack(side="left", padx=(16, 6))
        self.end_entry = ttk.Entry(ports, textvariable=self.end_var, width=8)
        self.end_entry.pack(side="left")
        self.quick_check = ttk.Checkbutton(ports, text="Quick scan (common ports only)",
                                           variable=self.quick_var, command=self.on_quick_toggle)
        self.quick_check.pack(side="left", padx=(28, 0))
        self.checks_check = ttk.Checkbutton(ports, text="Run extra safety checks", variable=self.checks_var)
        self.checks_check.pack(side="left", padx=(18, 0))

        self.start_button = ttk.Button(form, text="Start Scan", command=self.on_start, style="Accent.TButton")
        self.start_button.grid(row=0, column=4, padx=(14, 0), sticky="we")
        self.stop_button = ttk.Button(form, text="Stop", command=self.on_stop, state="disabled")
        self.stop_button.grid(row=1, column=4, padx=(14, 0), pady=(6, 0), sticky="we")

        info = ttk.Frame(main)
        info.pack(fill="x", pady=(10, 4))
        ttk.Label(info, textvariable=self.target_info_var, style="Target.TLabel").pack(side="left")
        ttk.Label(info, textvariable=self.status_var, style="Status.TLabel").pack(side="right")
        self.progress = ttk.Progressbar(main, mode="determinate", maximum=100)
        self.progress.pack(fill="x")

        bottom = ttk.Frame(main)
        bottom.pack(side="bottom", fill="x", pady=(8, 0))
        buttons = ttk.Frame(bottom)
        buttons.pack(side="right", padx=(10, 0))
        self.export_buttons = []
        for text, kind in (("Save PDF Report", "pdf"), ("Export CSV", "csv"), ("Export JSON", "json")):
            button = ttk.Button(buttons, text=text, state="disabled", command=lambda k=kind: self.export(k))
            button.pack(side="left", padx=(6, 0))
            self.export_buttons.append(button)
        ttk.Label(bottom, textvariable=self.summary_var, style="Summary.TLabel",
                  wraplength=700, justify="left").pack(side="left", fill="x", expand=True)

        panes = ttk.PanedWindow(main, orient="horizontal")
        panes.pack(fill="both", expand=True, pady=(8, 0))

        table_frame = ttk.Frame(panes)
        panes.add(table_frame, weight=5)
        columns = ("port", "service", "version", "risk", "findings")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse", height=12)
        for column, (text, width) in {"port": ("Port", 64), "service": ("Service", 130),
                                      "version": ("Software / version", 230),
                                      "risk": ("Risk", 80), "findings": ("Findings", 74)}.items():
            self.tree.heading(column, text=text, anchor="w")
            self.tree.column(column, width=width, anchor="w")
        table_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=table_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        table_scroll.pack(side="right", fill="y")
        for severity, (background, foreground) in theme.RISK_STYLES.items():
            self.tree.tag_configure(fmt.risk_tag(severity), background=background, foreground=foreground)
        self.tree.tag_configure(fmt.risk_tag(Severity.NONE), background=p["surface"], foreground=p["text"])
        self.tree.tag_configure("picked", background=theme.PICKED[0], foreground=theme.PICKED[1])
        # Windows paints the clicked row blue unless told otherwise (theme.py sets this too)
        ttk.Style(self.root).map("Treeview", background=[("selected", theme.PICKED[0])],
                                 foreground=[("selected", theme.PICKED[1])])
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        details_frame = ttk.LabelFrame(panes, text="Details (click a port in the table)", padding=4)
        panes.add(details_frame, weight=4)
        self.details = tk.Text(details_frame, width=40, height=12, wrap="word", font=FONT, state="disabled",
                               **theme.text_options(p))
        details_scroll = ttk.Scrollbar(details_frame, orient="vertical", command=self.details.yview)
        self.details.configure(yscrollcommand=details_scroll.set)
        self.details.tag_configure("bold", font=FONT_BOLD, foreground=p["heading_fg"])
        self.details.pack(side="left", fill="both", expand=True)
        details_scroll.pack(side="right", fill="y")

    # ------------------------------------------------------------- small helpers
    def show_welcome(self):
        messagebox.showinfo("Use this tool responsibly", fmt.WELCOME_TEXT)

    def on_quick_toggle(self):
        state = "disabled" if self.quick_var.get() else "normal"
        self.start_entry.configure(state=state)
        self.end_entry.configure(state=state)

    def set_running(self, running):
        inputs = "disabled" if running else "normal"
        self.target_entry.configure(state=inputs)
        self.quick_check.configure(state=inputs)
        self.checks_check.configure(state=inputs)
        self.start_button.configure(state=inputs)
        self.stop_button.configure(state="normal" if running else "disabled")
        can_export = not running and self.last_result is not None
        for button in self.export_buttons:
            button.configure(state="normal" if can_export else "disabled")
        if running:
            self.start_entry.configure(state="disabled")
            self.end_entry.configure(state="disabled")
        else:
            self.on_quick_toggle()

    def clear_results(self):
        self.tree.delete(*self.tree.get_children())
        self.row_records.clear()
        self._picked = None
        self.last_result = None
        self.last_stopped = False
        self.set_details([])
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0, maximum=100)

    def set_details(self, pieces):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        for text, style in pieces:
            self.details.insert("end", text, style or ())
        self.details.configure(state="disabled")

    # ------------------------------------------------------------------ actions
    def on_start(self):
        if self.session is not None and self.session.is_running:
            return
        quick = self.quick_var.get()
        try:
            target = validate_target(self.target_var.get())
            start, end = (1, 1024) if quick else validate_port_range(self.start_var.get(), self.end_var.get())
        except ValidationError as error:
            messagebox.showerror("Please check your input", str(error))
            return

        if fmt.needs_permission_prompt(target):
            if not messagebox.askyesno(
                    "Permission check",
                    f"You are about to scan '{target}', which is not on your own computer "
                    "or private network.\n\nDo you own it, or have permission to test it?"):
                return
        warning = fmt.slow_scan_warning(target, start, end, quick)
        if warning and not messagebox.askyesno("This may take a while", warning):
            return

        self.clear_results()
        self.summary_var.set("")
        self.target_info_var.set("")
        self.status_var.set("Starting...")
        self.set_running(True)
        self.session = ScanSession(target, start, end, quick=quick, run_checks=self.checks_var.get())
        self.session.start()
        self.root.after(POLL_MS, self.poll)

    def on_stop(self):
        if self.session is not None and self.session.is_running:
            self.session.stop()
            self.status_var.set("Stopping... (finishing the ports already being checked)")
            self.stop_button.configure(state="disabled")

    def export(self, kind):
        """Ask where to save, then write the PDF / CSV / JSON file."""
        result = self.last_result
        if result is None:
            return
        label, pattern, extension, title = EXPORTS[kind]
        try:
            OUTPUT_DIR.mkdir(exist_ok=True)
        except OSError:
            pass
        path = filedialog.asksaveasfilename(
            parent=self.root, title=title, defaultextension=extension,
            initialdir=str(OUTPUT_DIR), initialfile=default_filename(result, extension),
            filetypes=[(label, pattern), ("All files", "*.*")])
        if not path:
            return                                    # the person pressed Cancel
        try:
            if kind == "pdf":
                try:
                    from reports.pdf_report import export_pdf
                except ImportError:
                    messagebox.showerror("A package is missing",
                                         "The PDF report needs the 'reportlab' package.\n\n"
                                         "Install it by typing this in a terminal:\n    pip install reportlab")
                    return
                export_pdf(result, path, stopped=self.last_stopped)
            elif kind == "csv":
                export_csv(result, path, stopped=self.last_stopped)
            else:
                export_json(result, path, stopped=self.last_stopped)
        except OSError as error:
            messagebox.showerror("Could not save the file",
                                 f"{error.strerror or error}\n\nIf the file is open in another program "
                                 "(such as Excel or a PDF viewer), close it and try again.")
            return
        except Exception as error:
            messagebox.showerror("Could not save the file", f"Something went wrong: {error}")
            return
        if kind == "pdf":
            if messagebox.askyesno("Report saved", f"Saved to:\n{path}\n\nOpen it now?"):
                self.open_file(path)
        else:
            messagebox.showinfo("File saved", f"Saved to:\n{path}")

    def open_file(self, path):
        try:
            if hasattr(os, "startfile"):              # Windows
                os.startfile(path)
            else:
                webbrowser.open(Path(path).resolve().as_uri())
        except OSError as error:
            messagebox.showerror("Could not open the file", str(error))

    def on_close(self):
        if self.session is not None:
            self.session.stop()
        self.root.destroy()

    def on_select(self, _event=None):
        self._restore_picked()
        selected = self.tree.selection()
        if not selected:
            return
        item = selected[0]
        self._picked = (item, self.tree.item(item, "tags"))
        self.tree.item(item, tags=("picked",))
        record = self.row_records.get(item)
        if record is None:
            self.set_details([("The scan is still running. Full details appear when it finishes.\n", "")])
        else:
            self.set_details(fmt.details_segments(record))

    def _restore_picked(self):
        if self._picked is not None:
            item, tags = self._picked
            if self.tree.exists(item):
                self.tree.item(item, tags=tags)
            self._picked = None

    # ------------------------------------------------------- news from the scan
    def poll(self):
        session = self.session
        if session is None:
            return
        for event in session.drain():
            self.handle_event(event)
            if self.session is None:        # the scan ended; stop looking
                return
        if session.is_running or not session.events.empty():
            self.root.after(POLL_MS, self.poll)

    def handle_event(self, event):
        kind = event[0]
        if kind == "resolved":
            self.target_info_var.set(fmt.target_text(event[1], event[2]))
        elif kind == "phase":
            text = event[1]
            if text.startswith("Scanning"):
                self.status_var.set(text)
            elif text != "Done.":
                self.status_var.set(text)
                self.progress.configure(mode="indeterminate")
                self.progress.start(15)
        elif kind == "progress":
            _, done, total, record = event
            self.progress.configure(maximum=total, value=done)
            self.status_var.set(fmt.progress_text(done, total))
            if record.is_open:
                self.tree.insert("", "end", iid=f"live{record.port}",
                                 values=fmt.live_row(record), tags=(fmt.risk_tag(Severity.NONE),))
        elif kind == "finished":
            _, result, stopped = event
            self.show_result(result, stopped)
        elif kind == "error":
            self.finish_run()
            self.status_var.set("The scan could not run.")
            messagebox.showerror("Scan problem", event[1])

    def show_result(self, result, stopped):
        self.tree.delete(*self.tree.get_children())
        self.row_records.clear()
        self._picked = None
        for row in fmt.table_rows(result, assessed=not stopped):
            item = self.tree.insert("", "end", values=row.values, tags=(row.tag,))
            self.row_records[item] = row.record
        self.last_result = result
        self.last_stopped = stopped
        self.target_info_var.set(fmt.target_text(result.target, result.resolved_ip))
        self.summary_var.set(fmt.summary_text(result, stopped))
        self.finish_run()
        self.status_var.set("Scan stopped." if stopped else "Scan complete. Click a port for details.")

    def finish_run(self):
        self.progress.stop()
        self.progress.configure(mode="determinate", maximum=100, value=100)
        self.session = None
        self.set_running(False)


def main():
    root = tk.Tk()
    ScannerApp(root)
    root.mainloop()