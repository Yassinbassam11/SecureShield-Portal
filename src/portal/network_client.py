"""Real TCP client for SecureShield Portal.

Example from PC/VM 2:

    python -m src.portal.network_client --server 192.168.1.20 --port 8765 demo
"""

from __future__ import annotations

import argparse
import base64
import json
import socket
import threading
import time
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from src.asymmetric.elgamal import encrypt_int
from src.portal.network_protocol import (
    b64,
    decrypt_response,
    public_key_from_json,
    recv_json,
    send_json,
)
from src.portal.network_server import SecureShieldTCPServer
from src.symmetric.chacha20 import ChaCha20
from src.utils import derive_key, random_bytes


class SecureShieldTCPClient:
    FILE_CHUNK_SIZE = 256 * 1024

    def __init__(self, server: str, port: int):
        self.server = server
        self.port = port
        self.sock: socket.socket | None = None
        self.server_public = None

    def __enter__(self):
        self.sock = socket.create_connection((self.server, self.port), timeout=5)
        hello = recv_json(self.sock)
        self.server_public = public_key_from_json(hello["server_public_key"])
        print(f"Connected to {self.server}:{self.port}")
        print("Received server public key; subsequent commands are encrypted.")
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.sock:
            self.sock.close()

    def request(self, payload: dict) -> dict:
        if self.sock is None or self.server_public is None:
            raise RuntimeError("client is not connected")

        # Keep the seed locally so the response can be decrypted with the same
        # request-specific session key.
        seed = int.from_bytes(random_bytes(8), "big") % self.server_public.p
        wrapped = encrypt_int(seed, self.server_public)
        key = derive_key(seed.to_bytes(16, "big"), 32)
        nonce = random_bytes(12)
        plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ciphertext = ChaCha20(key, nonce).encrypt(plaintext)
        send_json(
            self.sock,
            {
                "type": "secure_request",
                "wrapped_seed": [wrapped[0], wrapped[1]],
                "nonce": b64(nonce),
                "ciphertext": b64(ciphertext),
            },
        )
        response = recv_json(self.sock)
        if response.get("type") == "error":
            raise RuntimeError(response["error"])
        return decrypt_response(response, key)

    def register(self, username: str, password: str) -> dict:
        return self.request({"action": "register", "username": username, "password": password})

    def login(self, username: str, password: str) -> dict:
        login_start = self.request({"action": "begin_login", "username": username})
        return self.request(
            {
                "action": "complete_login",
                "username": username,
                "password": password,
                "nonce_hex": login_start["nonce_hex"],
            }
        )

    def send_message(self, sender: str, receiver: str, text: str) -> dict:
        return self.request({"action": "send_message", "sender": sender, "receiver": receiver, "text": text})

    def inbox(self, username: str) -> dict:
        return self.request({"action": "inbox", "username": username})

    def upload_file(self, username: str, path: str | Path, algorithm: str = "chacha20", recipient: str = "") -> dict:
        file_path = Path(path)
        started = self.request(
            {
                "action": "upload_file_start",
                "username": username,
                "recipient": recipient.strip(),
                "filename": file_path.name,
                "algorithm": algorithm,
                "size": file_path.stat().st_size,
            }
        )
        upload_id = started["upload_id"]
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(self.FILE_CHUNK_SIZE)
                if not chunk:
                    break
                self.request(
                    {
                        "action": "upload_file_chunk",
                        "upload_id": upload_id,
                        "content_b64": base64.b64encode(chunk).decode("ascii"),
                    }
                )
        return self.request({"action": "upload_file_finish", "upload_id": upload_id})

    def list_files(self, username: str) -> dict:
        return self.request({"action": "list_files", "username": username})

    def download_file(self, username: str, filename: str, output_dir: str | Path) -> Path:
        response = self.request({"action": "download_file", "username": username, "filename": filename})
        output_path = Path(output_dir) / response["filename"]
        output_path.write_bytes(base64.b64decode(response["content_b64"].encode("ascii")))
        return output_path

    def check_gui_server(self) -> None:
        status = self.request({"action": "status"})
        if "message_boxes" not in status:
            raise RuntimeError(
                "connected server is an old version. Close the old server terminal/process, then run local-gui again."
            )


class SecureShieldGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("SecureShield Portal")
        self.root.geometry("900x640")
        self.client: SecureShieldTCPClient | None = None
        self.local_server: SecureShieldTCPServer | None = None
        self.server_thread: threading.Thread | None = None
        self.username = tk.StringVar(value="remote_user")
        self.password = tk.StringVar(value="remote-demo-password")
        self.server = tk.StringVar(value="127.0.0.1")
        self.port = tk.IntVar(value=8765)
        self.bind_host = tk.StringVar(value="127.0.0.1")
        self.bind_port = tk.IntVar(value=8765)
        self.receiver = tk.StringVar()
        self.file_recipient = tk.StringVar()
        self.file_algorithm = tk.StringVar(value="chacha20")
        self.status = tk.StringVar(value="Not connected")
        self.uploading = False
        self._build()

    def _build(self) -> None:
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill="both", expand=True)

        server_box = ttk.LabelFrame(main, text="Server Mode", padding=10)
        server_box.pack(fill="x", pady=(0, 10))
        ttk.Label(server_box, text="Bind").grid(row=0, column=0, sticky="w", padx=(0, 4))
        ttk.Combobox(server_box, textvariable=self.bind_host, values=("127.0.0.1", "0.0.0.0"), width=12, state="readonly").grid(row=0, column=1, padx=(0, 10))
        ttk.Label(server_box, text="Port").grid(row=0, column=2, sticky="w", padx=(0, 4))
        ttk.Entry(server_box, textvariable=self.bind_port, width=8).grid(row=0, column=3, padx=(0, 10))
        ttk.Button(server_box, text="Start Server", command=self.start_server).grid(row=0, column=4, padx=(0, 8))
        ttk.Button(server_box, text="Use As Client", command=self.use_server_as_client).grid(row=0, column=5, padx=(0, 8))
        ttk.Label(server_box, text="127.0.0.1 = same PC, 0.0.0.0 = allow another PC").grid(row=0, column=6, sticky="w")

        connection = ttk.LabelFrame(main, text="Connection", padding=10)
        connection.pack(fill="x")
        for index, (label, variable, width) in enumerate(
            [
                ("Server", self.server, 16),
                ("Port", self.port, 8),
                ("Username", self.username, 16),
                ("Password", self.password, 18),
            ]
        ):
            ttk.Label(connection, text=label).grid(row=0, column=index * 2, sticky="w", padx=(0, 4))
            show = "*" if label == "Password" else ""
            ttk.Entry(connection, textvariable=variable, width=width, show=show).grid(row=0, column=index * 2 + 1, padx=(0, 10))
        ttk.Button(connection, text="Connect", command=self.connect).grid(row=0, column=8, padx=(0, 6))
        ttk.Button(connection, text="Register", command=self.register).grid(row=0, column=9, padx=(0, 6))
        ttk.Button(connection, text="Login", command=self.login).grid(row=0, column=10)

        tabs = ttk.Notebook(main)
        tabs.pack(fill="both", expand=True, pady=10)
        self._build_messages_tab(tabs)
        self._build_files_tab(tabs)

        ttk.Label(main, textvariable=self.status).pack(anchor="w")

    def _build_messages_tab(self, tabs: ttk.Notebook) -> None:
        frame = ttk.Frame(tabs, padding=10)
        tabs.add(frame, text="Messages")

        top = ttk.Frame(frame)
        top.pack(fill="x")
        ttk.Label(top, text="To").pack(side="left")
        ttk.Entry(top, textvariable=self.receiver, width=24).pack(side="left", padx=8)
        ttk.Button(top, text="Send", command=self.send_message).pack(side="left")
        ttk.Button(top, text="Refresh Inbox", command=self.refresh_inbox).pack(side="left", padx=8)

        self.message_text = tk.Text(frame, height=5, wrap="word")
        self.message_text.pack(fill="x", pady=8)
        self.inbox_view = tk.Text(frame, height=14, wrap="word", state="disabled")
        self.inbox_view.pack(fill="both", expand=True)

    def _build_files_tab(self, tabs: ttk.Notebook) -> None:
        frame = ttk.Frame(tabs, padding=10)
        tabs.add(frame, text="Files")

        toolbar = ttk.Frame(frame)
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="To").pack(side="left")
        ttk.Entry(toolbar, textvariable=self.file_recipient, width=18).pack(side="left", padx=8)
        ttk.Label(toolbar, text="Algorithm").pack(side="left")
        ttk.Combobox(toolbar, textvariable=self.file_algorithm, values=("chacha20", "blowfish"), width=12, state="readonly").pack(side="left", padx=8)
        ttk.Button(toolbar, text="Upload File", command=self.upload_file).pack(side="left")
        ttk.Button(toolbar, text="Refresh Files", command=self.refresh_files).pack(side="left", padx=8)
        ttk.Button(toolbar, text="Download Selected", command=self.download_selected_file).pack(side="left")

        columns = ("filename", "algorithm", "ciphertext_size", "key_version")
        self.files_table = ttk.Treeview(frame, columns=columns, show="headings", height=15)
        for column in columns:
            self.files_table.heading(column, text=column.replace("_", " ").title())
            self.files_table.column(column, width=150)
        self.files_table.pack(fill="both", expand=True, pady=8)

    def _require_client(self) -> SecureShieldTCPClient:
        if self.client is None:
            raise RuntimeError("connect to the server first")
        return self.client

    def _run_action(self, label: str, callback) -> None:
        try:
            callback()
            self.status.set(label)
            return True
        except Exception as exc:
            self.status.set(f"Error: {exc}")
            messagebox.showerror("SecureShield", str(exc))
            return False

    def _run_background_action(self, label: str, callback, after_success=None) -> None:
        def worker() -> None:
            try:
                callback()
            except Exception as exc:
                self.root.after(0, lambda error=exc: self._show_background_error(error))
                return
            self.root.after(0, lambda: self._finish_background_action(label, after_success))

        threading.Thread(target=worker, daemon=True).start()

    def _show_background_error(self, exc: Exception) -> None:
        self.uploading = False
        self.status.set(f"Error: {exc}")
        messagebox.showerror("SecureShield", str(exc))

    def _finish_background_action(self, label: str, after_success=None) -> None:
        self.uploading = False
        self.status.set(label)
        if after_success is not None:
            after_success()

    def start_server(self) -> None:
        self._run_action("Server started", self._start_server_internal)

    def _start_server_internal(self) -> None:
        if self.local_server is not None:
            raise RuntimeError("server is already running in this GUI")

        host = self.bind_host.get()
        port = int(self.bind_port.get())
        selected_port = self._first_free_port(host, port)
        self.local_server = SecureShieldTCPServer(host, selected_port)
        self.server_thread = threading.Thread(target=self.local_server.serve_forever, daemon=True)
        self.server_thread.start()
        self._wait_for_server("127.0.0.1", selected_port)

        self.bind_port.set(selected_port)
        self.port.set(selected_port)
        self.server.set("127.0.0.1")
        if host == "0.0.0.0":
            lan_ip = self._local_ip_hint()
            self.status.set(f"Server running on port {selected_port}. Other PCs can try {lan_ip}:{selected_port}.")
        else:
            self.status.set(f"Server running on 127.0.0.1:{selected_port}. Click Connect.")

    def use_server_as_client(self) -> None:
        if self.bind_host.get() == "0.0.0.0":
            self.server.set("127.0.0.1")
        else:
            self.server.set(self.bind_host.get())
        self.port.set(int(self.bind_port.get()))
        self.status.set("Client fields updated. Click Connect.")

    def _first_free_port(self, host: str, port: int) -> int:
        for candidate in range(port, port + 25):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                try:
                    probe.bind((host, candidate))
                except OSError:
                    continue
                return candidate
        raise RuntimeError(f"no free port found from {port} to {port + 24}")

    def _local_ip_hint(self) -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(("8.8.8.8", 80))
                return probe.getsockname()[0]
        except OSError:
            return socket.gethostbyname(socket.gethostname())

    def _wait_for_server(self, host: str, port: int, timeout_seconds: float = 5.0) -> None:
        deadline = time.time() + timeout_seconds
        last_error: OSError | None = None
        while time.time() < deadline:
            try:
                with socket.create_connection((host, port), timeout=0.5):
                    return
            except OSError as exc:
                last_error = exc
                time.sleep(0.1)
        raise RuntimeError(f"server did not become ready on {host}:{port}") from last_error

    def connect(self) -> None:
        self._run_action("Connected", self._connect_internal)

    def _connect_internal(self) -> None:
        if self.client:
            self.client.__exit__(None, None, None)
        self.client = SecureShieldTCPClient(self.server.get(), int(self.port.get()))
        try:
            self.client.__enter__()
            self.client.check_gui_server()
        except TimeoutError as exc:
            self.client = None
            raise RuntimeError("connection timed out. Start the server first, then click Use As Client and Connect.") from exc
        except OSError as exc:
            self.client = None
            raise RuntimeError("could not connect. Start the server first, or check the server and port fields.") from exc

    def register(self) -> None:
        self._run_action("Registered", lambda: self._require_client().register(self.username.get(), self.password.get()))

    def login(self) -> None:
        self._run_action("Logged in", lambda: self._require_client().login(self.username.get(), self.password.get()))

    def send_message(self) -> None:
        def action() -> None:
            text = self.message_text.get("1.0", "end").strip()
            if not text:
                raise ValueError("write a message first")
            self._require_client().send_message(self.username.get(), self.receiver.get(), text)
            self.message_text.delete("1.0", "end")

        self._run_action("Message sent", action)

    def refresh_inbox(self) -> None:
        def action() -> None:
            messages = self._require_client().inbox(self.username.get())["messages"]
            self.inbox_view.configure(state="normal")
            self.inbox_view.delete("1.0", "end")
            for message in messages:
                self.inbox_view.insert("end", f"From {message['sender']}: {message['text']}\n\n")
            self.inbox_view.configure(state="disabled")

        self._run_action("Inbox refreshed", action)

    def upload_file(self) -> None:
        if self.uploading:
            messagebox.showinfo("SecureShield", "A file upload is already running.")
            return
        path = filedialog.askopenfilename(title="Choose file to upload")
        if not path:
            return
        username = self.username.get()
        algorithm = self.file_algorithm.get()
        recipient = self.file_recipient.get().strip()
        filename = Path(path).name
        self.uploading = True
        target = recipient or username
        self.status.set(f"Uploading {filename} to {target}...")
        self._run_background_action(
            "File uploaded",
            lambda: self._require_client().upload_file(username, path, algorithm, recipient),
            self.refresh_files,
        )

    def refresh_files(self) -> None:
        def action() -> None:
            for item in self.files_table.get_children():
                self.files_table.delete(item)
            for item in self._require_client().list_files(self.username.get())["files"]:
                self.files_table.insert("", "end", values=(item["filename"], item["algorithm"], item["ciphertext_size"], item["key_version"]))

        self._run_action("Files refreshed", action)

    def download_selected_file(self) -> None:
        selection = self.files_table.selection()
        if not selection:
            messagebox.showinfo("SecureShield", "Select a file first.")
            return
        filename = self.files_table.item(selection[0], "values")[0]
        output_dir = filedialog.askdirectory(title="Choose download folder")
        if not output_dir:
            return

        def action() -> None:
            saved = self._require_client().download_file(self.username.get(), filename, output_dir)
            messagebox.showinfo("SecureShield", f"Saved to {saved}")

        self._run_action("File downloaded", action)


def run_demo(server: str, port: int, username: str, password: str) -> None:
    with SecureShieldTCPClient(server, port) as client:
        print(client.register(username, password)["ok"])
        print(client.login(username, password))
        print(
            client.request(
                {
                    "action": "upload",
                    "username": username,
                    "filename": "network-demo.txt",
                    "content": "This document was sent from another PC/VM over encrypted SecureShield TCP.",
                    "algorithm": "chacha20",
                }
            )
        )
        print(client.request({"action": "download", "username": username, "filename": "network-demo.txt"}))
        print(client.send_message(username, username, "Hello from the SecureShield TCP demo."))
        print(client.inbox(username))
        print(client.request({"action": "status"}))


def run_gui() -> None:
    root = tk.Tk()
    SecureShieldGUI(root)
    root.mainloop()


def run_local_gui(port: int) -> None:
    selected_port = port
    for candidate in range(port, port + 25):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", candidate))
            except OSError:
                continue
            selected_port = candidate
            break
    else:
        raise RuntimeError(f"no free localhost port found from {port} to {port + 24}")

    server = SecureShieldTCPServer("127.0.0.1", selected_port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.5)

    try:
        with socket.create_connection(("127.0.0.1", selected_port), timeout=1):
            pass
    except OSError as exc:
        raise RuntimeError(f"local server could not start on 127.0.0.1:{selected_port}.") from exc

    root = tk.Tk()
    app = SecureShieldGUI(root)
    app.server.set("127.0.0.1")
    app.port.set(selected_port)
    if selected_port == port:
        app.status.set(f"Local server running on 127.0.0.1:{selected_port}. Click Connect.")
    else:
        app.status.set(f"Port {port} was busy. Local server is running on 127.0.0.1:{selected_port}. Click Connect.")
    root.mainloop()


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureShield real TCP client")
    parser.add_argument("--server", default="127.0.0.1", help="Server IP address or hostname")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--username", default="remote_user")
    parser.add_argument("--password", default="remote-demo-password")
    parser.add_argument("command", choices=["demo", "gui", "local-gui"], help="Run the network demo, open the GUI, or start a local one-PC GUI")
    args = parser.parse_args()
    if args.command == "demo":
        run_demo(args.server, args.port, args.username, args.password)
    if args.command == "gui":
        run_gui()
    if args.command == "local-gui":
        run_local_gui(args.port)


if __name__ == "__main__":
    main()
