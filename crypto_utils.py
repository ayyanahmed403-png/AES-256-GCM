import hashlib
import json
import os
import struct
import time
from datetime import datetime
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC_BYTES = b"AESG"
MODE_KEYFILE = b"\x01"
MODE_PASSWORD = b"\x02"

NONCE_SIZE = 12       # 96-bit standard nonce for AES-GCM
SALT_SIZE = 16        # 128-bit random salt for PBKDF2
KEY_SIZE = 32         # 256-bit AES key
PBKDF2_ITERS = 600_000
AUDIT_LOG_FILE = "audit_log.json"


def compute_sha256(file_path: str) -> str:
    """Computes the SHA-256 hash of a file to verify exact data integrity."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def log_audit(action: str, target: str, size_bytes: int, duration_ms: float, status: str, note: str = "") -> None:
    """Appends a security event to audit_log.json (never logs keys or passwords)."""
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "target_file": os.path.basename(target),
        "size_bytes": size_bytes,
        "duration_ms": round(duration_ms, 2),
        "status": status,
        "note": note,
    }
    records = []
    if os.path.exists(AUDIT_LOG_FILE):
        try:
            with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
                records = json.load(f)
        except (json.JSONDecodeError, OSError):
            records = []

    records.append(entry)
    with open(AUDIT_LOG_FILE, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)


def generate_key_file(save_path: str) -> bytes:
    """Generates a cryptographically secure 256-bit random key and saves it as hex."""
    key = os.urandom(KEY_SIZE)
    with open(save_path, "w", encoding="utf-8") as f:
        f.write(key.hex())

    # Restrict file permissions on Linux/macOS
    if os.name == "posix":
        os.chmod(save_path, 0o600)

    log_audit("GENERATE_KEY", save_path, KEY_SIZE, 0.0, "SUCCESS", "256-bit CSPRNG key created")
    return key


def load_key_file(key_path: str) -> bytes:
    """Loads and validates a 256-bit (32-byte) key from a .key file."""
    with open(key_path, "r", encoding="utf-8") as f:
        hex_data = f.read().strip()
    try:
        key = bytes.fromhex(hex_data)
    except ValueError as exc:
        raise ValueError("Invalid key file format: expected hexadecimal key.") from exc

    if len(key) != KEY_SIZE:
        raise ValueError(f"Invalid key length: expected {KEY_SIZE} bytes, got {len(key)} bytes.")
    return key


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    """Derives a 256-bit AES key from a user password and random salt using PBKDF2-SHA256."""
    if not password:
        raise ValueError("Password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path: str, output_path: str = None, key: bytes = None, password: str = None) -> dict:
    """Encrypts a file using AES-256-GCM with header authentication and embedded filename metadata."""
    if key is None and not password:
        raise ValueError("Provide either a 256-bit key or a password.")

    start_time = time.perf_counter()
    orig_sha256 = compute_sha256(input_path)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    # Pack original filename inside the encrypted payload so decryption restores exact name/extension
    orig_filename = os.path.basename(input_path).encode("utf-8")
    payload = struct.pack(">H", len(orig_filename)) + orig_filename + plaintext

    nonce = os.urandom(NONCE_SIZE)
    if key is not None:
        if len(key) != KEY_SIZE:
            raise ValueError("Key must be exactly 32 bytes (256 bits).")
        header = MAGIC_BYTES + MODE_KEYFILE + nonce
        active_key = key
        mode_label = "Keyfile"
    else:
        salt = os.urandom(SALT_SIZE)
        header = MAGIC_BYTES + MODE_PASSWORD + salt + nonce
        active_key = derive_key_from_password(password, salt)
        mode_label = "Password (PBKDF2)"

    aesgcm = AESGCM(active_key)
    # Passing 'header' as Associated Authenticated Data (AAD) protects the header from tampering too
    ciphertext_and_tag = aesgcm.encrypt(nonce, payload, header)

    if output_path is None:
        output_path = input_path + ".enc"

    with open(output_path, "wb") as f:
        f.write(header + ciphertext_and_tag)

    duration_ms = (time.perf_counter() - start_time) * 1000
    orig_size = len(plaintext)
    enc_size = os.path.getsize(output_path)

    log_audit("ENCRYPT", input_path, orig_size, duration_ms, "SUCCESS", f"Mode={mode_label}")
    return {
        "output_path": output_path,
        "orig_size": orig_size,
        "enc_size": enc_size,
        "duration_ms": round(duration_ms, 2),
        "orig_sha256": orig_sha256,
    }


def decrypt_file(input_path: str, output_dir: str, key: bytes = None, password: str = None) -> dict:
    """Decrypts and verifies an AES-256-GCM .enc file. Rejects tampered data or wrong keys."""
    start_time = time.perf_counter()

    with open(input_path, "rb") as f:
        blob = f.read()

    # Minimum size: 4B magic + 1B mode + 12B nonce + 16B tag = 33 bytes
    if len(blob) < 33 or blob[:4] != MAGIC_BYTES:
        log_audit("DECRYPT", input_path, len(blob), 0.0, "FAILED_CORRUPT", "Missing AESG magic header")
        raise ValueError("Corrupted or invalid file: not a valid AESG encrypted file.")

    mode = blob[4:5]
    if mode == MODE_KEYFILE:
        if key is None:
            raise ValueError("This file was encrypted with a .key file. Please load the key file first.")
        header = blob[:17]
        nonce = blob[5:17]
        ciphertext_and_tag = blob[17:]
        active_key = key
    elif mode == MODE_PASSWORD:
        if not password:
            raise ValueError("This file was encrypted with a password. Please enter the password.")
        if len(blob) < 49:
            raise ValueError("Corrupted password-encrypted file.")
        header = blob[:33]
        salt = blob[5:21]
        nonce = blob[21:33]
        ciphertext_and_tag = blob[33:]
        active_key = derive_key_from_password(password, salt)
    else:
        raise ValueError("Unsupported encryption mode flag in file header.")

    aesgcm = AESGCM(active_key)
    try:
        payload = aesgcm.decrypt(nonce, ciphertext_and_tag, header)
    except InvalidTag as exc:
        duration_ms = (time.perf_counter() - start_time) * 1000
        log_audit("DECRYPT", input_path, len(blob), duration_ms, "FAILED_TAMPER_OR_KEY", "GCM tag check failed")
        raise InvalidTag(
            "INTEGRITY CHECK FAILED: Wrong key/password OR encrypted file was modified!"
        ) from exc

    # Unpack embedded original filename and plaintext bytes
    name_len = struct.unpack(">H", payload[:2])[0]
    orig_filename = payload[2 : 2 + name_len].decode("utf-8")
    plaintext = payload[2 + name_len :]

    os.makedirs(output_dir, exist_ok=True)
    out_path = os.path.join(output_dir, orig_filename)
    # Prevent accidentally overwriting an existing original file in the same folder
    if os.path.exists(out_path):
        out_path = os.path.join(output_dir, f"decrypted_{orig_filename}")

    with open(out_path, "wb") as f:
        f.write(plaintext)

    duration_ms = (time.perf_counter() - start_time) * 1000
    restored_sha256 = compute_sha256(out_path)
    log_audit("DECRYPT", out_path, len(plaintext), duration_ms, "SUCCESS", "GCM tag verified")

    return {
        "output_path": out_path,
        "restored_size": len(plaintext),
        "duration_ms": round(duration_ms, 2),
        "restored_sha256": restored_sha256,
    }


def encrypt_folder(folder_path: str, key: bytes = None, password: str = None) -> dict:
    """Batch-encrypts all files in a folder into an 'encrypted_output' subfolder."""
    start_time = time.perf_counter()
    out_dir = os.path.join(folder_path, "encrypted_output")
    os.makedirs(out_dir, exist_ok=True)

    count = 0
    for entry in os.listdir(folder_path):
        full_path = os.path.join(folder_path, entry)
        if os.path.isfile(full_path) and not entry.endswith(".enc") and not entry.endswith(".key"):
            out_file = os.path.join(out_dir, entry + ".enc")
            encrypt_file(full_path, output_path=out_file, key=key, password=password)
            count += 1

    total_ms = (time.perf_counter() - start_time) * 1000
    return {"files_encrypted": count, "output_dir": out_dir, "duration_ms": round(total_ms, 2)}