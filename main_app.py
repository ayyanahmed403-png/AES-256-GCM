import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.exceptions import InvalidTag
from crypto_utils import (
    decrypt_file,
    encrypt_file,
    encrypt_folder,
    generate_key_file,
    load_key_file,
)

# Dark theme color palette
BG_MAIN = "#0F172A"
BG_CARD = "#1E293B"
FG_TEXT = "#F8FAFC"
FG_MUTED = "#94A3B8"
ACCENT_BLUE = "#38BDF8"
ACCENT_GREEN = "#22C55E"
ACCENT_RED = "#EF4444"
ACCENT_AMBER = "#F59E0B"


class AESVaultApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("CS 353 — AES-256-GCM Secure File Vault")
        self.root.geometry("760x620")
        self.root.configure(bg=BG_MAIN)
        self.root.resizable(False, False)

        self.loaded_key: bytes | None = None
        self.loaded_key_path: str = ""
        self.auth_mode = tk.StringVar(value="keyfile")

        self._build_ui()

    def _build_ui(self):
        # Header
        header = tk.Frame(self.root, bg=BG_MAIN)
        header.pack(fill="x", padx=24, pady=(18, 10))

        tk.Label(
            header,
            text="AES-256-GCM Secure File Encryption & Integrity System",
            font=("Segoe UI", 15, "bold"),
            bg=BG_MAIN,
            fg=ACCENT_BLUE,
        ).pack(anchor="w")

        tk.Label(
            header,
            text="Confidentiality (AES-256) + Integrity & Tamper Detection (GCM Authentication Tag)",
            font=("Segoe UI", 9),
            bg=BG_MAIN,
            fg=FG_MUTED,
        ).pack(anchor="w", pady=(2, 0))

        # Step 1 Card: Key or Password Setup
        key_card = tk.Frame(self.root, bg=BG_CARD, padx=16, pady=14)
        key_card.pack(fill="x", padx=24, pady=8)

        tk.Label(
            key_card,
            text="1. Authentication Mode & Key Management",
            font=("Segoe UI", 11, "bold"),
            bg=BG_CARD,
            fg=FG_TEXT,
        ).pack(anchor="w")

        mode_row = tk.Frame(key_card, bg=BG_CARD)
        mode_row.pack(fill="x", pady=(8, 6))

        tk.Radiobutton(
            mode_row,
            text="256-Bit Secret Key File (.key)",
            variable=self.auth_mode,
            value="keyfile",
            command=self._toggle_mode,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_MAIN,
            activebackground=BG_CARD,
            activeforeground=ACCENT_BLUE,
            font=("Segoe UI", 10),
        ).pack(side="left", padx=(0, 20))

        tk.Radiobutton(
            mode_row,
            text="Password Mode (PBKDF2 + Salt)",
            variable=self.auth_mode,
            value="password",
            command=self._toggle_mode,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_MAIN,
            activebackground=BG_CARD,
            activeforeground=ACCENT_BLUE,
            font=("Segoe UI", 10),
        ).pack(side="left")

        # Keyfile controls
        self.keyfile_frame = tk.Frame(key_card, bg=BG_CARD)
        self.keyfile_frame.pack(fill="x", pady=4)

        tk.Button(
            self.keyfile_frame,
            text="Generate New Key (.key)",
            command=self.handle_generate_key,
            bg="#0284C7",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(side="left", padx=(0, 10))

        tk.Button(
            self.keyfile_frame,
            text="Load Existing Key (.key)",
            command=self.handle_load_key,
            bg="#334155",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(side="left", padx=(0, 12))

        self.key_status_label = tk.Label(
            self.keyfile_frame,
            text="No key loaded",
            font=("Segoe UI", 9, "bold"),
            bg=BG_CARD,
            fg=ACCENT_AMBER,
        )
        self.key_status_label.pack(side="left")

        # Password controls (hidden by default)
        self.password_frame = tk.Frame(key_card, bg=BG_CARD)
        tk.Label(
            self.password_frame,
            text="Enter Password:",
            font=("Segoe UI", 10),
            bg=BG_CARD,
            fg=FG_TEXT,
        ).pack(side="left", padx=(0, 10))

        self.password_entry = tk.Entry(
            self.password_frame,
            show="*",
            width=32,
            font=("Segoe UI", 10),
            bg=BG_MAIN,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
        )
        self.password_entry.pack(side="left", ipady=4, padx=(0, 10))

        # Step 2 Card: File Operations
        ops_card = tk.Frame(self.root, bg=BG_CARD, padx=16, pady=14)
        ops_card.pack(fill="x", padx=24, pady=8)

        tk.Label(
            ops_card,
            text="2. File & Folder Protection Operations",
            font=("Segoe UI", 11, "bold"),
            bg=BG_CARD,
            fg=FG_TEXT,
        ).pack(anchor="w", pady=(0, 10))

        btn_row = tk.Frame(ops_card, bg=BG_CARD)
        btn_row.pack(fill="x")

        tk.Button(
            btn_row,
            text="Encrypt File",
            command=self.handle_encrypt_file,
            bg="#16A34A",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            width=18,
            pady=8,
            cursor="hand2",
        ).pack(side="left", padx=(0, 12))

        tk.Button(
            btn_row,
            text="Decrypt & Verify File",
            command=self.handle_decrypt_file,
            bg="#2563EB",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            width=20,
            pady=8,
            cursor="hand2",
        ).pack(side="left", padx=(0, 12))

        tk.Button(
            btn_row,
            text="Batch Encrypt Folder",
            command=self.handle_encrypt_folder,
            bg="#475569",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            width=20,
            pady=8,
            cursor="hand2",
        ).pack(side="left")

        # Step 3 Card: Security Console
        log_card = tk.Frame(self.root, bg=BG_CARD, padx=16, pady=12)
        log_card.pack(fill="both", expand=True, padx=24, pady=(8, 18))

        log_header = tk.Frame(log_card, bg=BG_CARD)
        log_header.pack(fill="x", pady=(0, 6))

        tk.Label(
            log_header,
            text="3. Security & Integrity Verification Log",
            font=("Segoe UI", 11, "bold"),
            bg=BG_CARD,
            fg=FG_TEXT,
        ).pack(side="left")

        tk.Button(
            log_header,
            text="Clear Log",
            command=self._clear_log,
            bg="#334155",
            fg=FG_MUTED,
            font=("Segoe UI", 8),
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="right")

        self.console = tk.Text(
            log_card,
            bg=BG_MAIN,
            fg=FG_TEXT,
            font=("Consolas", 9),
            relief="flat",
            wrap="word",
            height=13,
        )
        self.console.pack(fill="both", expand=True)
        self.console.tag_config("info", foreground=ACCENT_BLUE)
        self.console.tag_config("success", foreground=ACCENT_GREEN)
        self.console.tag_config("error", foreground=ACCENT_RED)

        self._log("System ready. Generate or load a 256-bit key (or switch to Password Mode) to start.", "info")

    def _toggle_mode(self):
        if self.auth_mode.get() == "keyfile":
            self.password_frame.pack_forget()
            self.keyfile_frame.pack(fill="x", pady=4)
        else:
            self.keyfile_frame.pack_forget()
            self.password_frame.pack(fill="x", pady=4)

    def _log(self, message: str, tag: str = "info"):
        self.console.insert(tk.END, f"> {message}\n", tag)
        self.console.see(tk.END)

    def _clear_log(self):
        self.console.delete("1.0", tk.END)

    def _get_credentials(self):
        if self.auth_mode.get() == "keyfile":
            if self.loaded_key is None:
                raise ValueError("Please generate or load a .key file first.")
            return self.loaded_key, None
        pwd = self.password_entry.get()
        if not pwd:
            raise ValueError("Please enter a password first.")
        return None, pwd

    def handle_generate_key(self):
        save_path = filedialog.asksaveasfilename(
            title="Save New 256-Bit Secret Key",
            defaultextension=".key",
            initialfile="secret.key",
            filetypes=[("Key Files", "*.key")],
        )
        if not save_path:
            return
        try:
            self.loaded_key = generate_key_file(save_path)
            self.loaded_key_path = save_path
            self.key_status_label.config(
                text=f"Active Key: {os.path.basename(save_path)}", fg=ACCENT_GREEN
            )
            self._log(f"Generated 256-bit key saved to: {save_path}", "success")
            self._log("SECURITY REMINDER: Store your .key file separately from encrypted .enc files!", "info")
        except Exception as exc:
            self._log(f"Key generation error: {exc}", "error")

    def handle_load_key(self):
        key_path = filedialog.askopenfilename(
            title="Select Existing .key File",
            filetypes=[("Key Files", "*.key"), ("All Files", "*.*")],
        )
        if not key_path:
            return
        try:
            self.loaded_key = load_key_file(key_path)
            self.loaded_key_path = key_path
            self.key_status_label.config(
                text=f"Active Key: {os.path.basename(key_path)}", fg=ACCENT_GREEN
            )
            self._log(f"Loaded valid 256-bit key: {key_path}", "success")
        except Exception as exc:
            self._log(f"Failed to load key: {exc}", "error")
            messagebox.showerror("Invalid Key", str(exc))

    def handle_encrypt_file(self):
        try:
            key, pwd = self._get_credentials()
        except ValueError as exc:
            messagebox.showwarning("Missing Credentials", str(exc))
            return

        file_path = filedialog.askopenfilename(title="Select File to Encrypt")
        if not file_path:
            return

        try:
            res = encrypt_file(file_path, key=key, password=pwd)
            self._log(
                f"ENCRYPTED: {os.path.basename(file_path)} -> {os.path.basename(res['output_path'])} "
                f"({res['orig_size']} B -> {res['enc_size']} B in {res['duration_ms']} ms)",
                "success",
            )
            self._log(f"Original SHA-256: {res['orig_sha256']}", "info")
        except Exception as exc:
            self._log(f"Encryption failed: {exc}", "error")
            messagebox.showerror("Encryption Error", str(exc))

    def handle_decrypt_file(self):
        try:
            key, pwd = self._get_credentials()
        except ValueError as exc:
            messagebox.showwarning("Missing Credentials", str(exc))
            return

        enc_path = filedialog.askopenfilename(
            title="Select Encrypted (.enc) File",
            filetypes=[("Encrypted Files", "*.enc"), ("All Files", "*.*")],
        )
        if not enc_path:
            return

        out_dir = filedialog.askdirectory(title="Select Folder to Save Restored File")
        if not out_dir:
            return

        try:
            res = decrypt_file(enc_path, out_dir, key=key, password=pwd)
            self._log(
                f"VERIFIED & DECRYPTED: {os.path.basename(res['output_path'])} "
                f"({res['restored_size']} B in {res['duration_ms']} ms)",
                "success",
            )
            self._log(f"Restored SHA-256: {res['restored_sha256']}", "info")
        except InvalidTag as exc:
            self._log(f"ALERT — {exc}", "error")
            messagebox.showerror("Tampering / Authentication Failure", str(exc))
        except Exception as exc:
            self._log(f"Decryption error: {exc}", "error")
            messagebox.showerror("Decryption Error", str(exc))

    def handle_encrypt_folder(self):
        try:
            key, pwd = self._get_credentials()
        except ValueError as exc:
            messagebox.showwarning("Missing Credentials", str(exc))
            return

        folder_path = filedialog.askdirectory(title="Select Folder for Batch Encryption")
        if not folder_path:
            return

        try:
            res = encrypt_folder(folder_path, key=key, password=pwd)
            self._log(
                f"BATCH ENCRYPTED: {res['files_encrypted']} files saved in '{res['output_dir']}' "
                f"({res['duration_ms']} ms total)",
                "success",
            )
        except Exception as exc:
            self._log(f"Batch encryption error: {exc}", "error")
            messagebox.showerror("Batch Error", str(exc))


if __name__ == "__main__":
    root = tk.Tk()
    app = AESVaultApp(root)
    root.mainloop()