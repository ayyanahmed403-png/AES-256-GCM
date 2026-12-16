import os
import shutil
from cryptography.exceptions import InvalidTag
from crypto_utils import (
    compute_sha256,
    decrypt_file,
    encrypt_file,
    generate_key_file,
    load_key_file,
)


def run_all_tests():
    workspace = "test_workspace"
    if os.path.exists(workspace):
        shutil.rmtree(workspace)
    os.makedirs(workspace, exist_ok=True)

    print("=== CS 353 AUTOMATED SECURITY & BENCHMARK SUITE ===\n")

    # 1. Key Generation Test
    key_path = os.path.join(workspace, "test_secret.key")
    generate_key_file(key_path)
    key = load_key_file(key_path)
    print("[PASS] 1. Generated and loaded 256-bit secret key.")

    # 2. Original File Recovery Test (Round-Trip + SHA-256 Match)
    sample_txt = os.path.join(workspace, "confidential_notes.txt")
    with open(sample_txt, "wb") as f:
        f.write(b"NUST CS 353 Information Security - Top Secret Lab Data.\n" * 200)

    enc_res = encrypt_file(sample_txt, key=key)
    dec_dir = os.path.join(workspace, "restored")
    dec_res = decrypt_file(enc_res["output_path"], dec_dir, key=key)

    assert enc_res["orig_sha256"] == dec_res["restored_sha256"], "SHA-256 mismatch!"
    print(f"[PASS] 2. Round-trip recovery verified (SHA-256: {dec_res['restored_sha256'][:16]}...).")

    # 3. Ciphertext Tampering Test (Flip 1 single bit in the middle of the .enc file)
    tampered_cipher = os.path.join(workspace, "tampered_cipher.enc")
    shutil.copyfile(enc_res["output_path"], tampered_cipher)
    with open(tampered_cipher, "r+b") as f:
        f.seek(25)  # Seek into ciphertext region
        original_byte = f.read(1)
        f.seek(25)
        f.write(bytes([original_byte[0] ^ 0x01]))  # Flip 1 bit

    try:
        decrypt_file(tampered_cipher, dec_dir, key=key)
        print("[FAIL] 3. Ciphertext tampering was NOT detected!")
    except InvalidTag:
        print("[PASS] 3. Ciphertext 1-bit tampering detected -> InvalidTag raised.")

    # 4. Authentication Tag Tampering Test (Flip 1 bit in the final 16-byte GCM tag)
    tampered_tag = os.path.join(workspace, "tampered_tag.enc")
    shutil.copyfile(enc_res["output_path"], tampered_tag)
    with open(tampered_tag, "r+b") as f:
        f.seek(-4, os.SEEK_END)  # Seek into 16-byte GCM authentication tag
        tag_byte = f.read(1)
        f.seek(-4, os.SEEK_END)
        f.write(bytes([tag_byte[0] ^ 0xFF]))

    try:
        decrypt_file(tampered_tag, dec_dir, key=key)
        print("[FAIL] 4. Tag tampering was NOT detected!")
    except InvalidTag:
        print("[PASS] 4. Authentication tag tampering detected -> InvalidTag raised.")

    # 5. Wrong Key & Corrupted File Handling Test
    wrong_key = os.urandom(32)
    try:
        decrypt_file(enc_res["output_path"], dec_dir, key=wrong_key)
        print("[FAIL] 5a. Wrong key was NOT rejected!")
    except InvalidTag:
        print("[PASS] 5a. Wrong 256-bit key rejected cleanly.")

    corrupt_file = os.path.join(workspace, "not_encrypted.txt")
    with open(corrupt_file, "w", encoding="utf-8") as f:
        f.write("Plain unencrypted text file.")
    try:
        decrypt_file(corrupt_file, dec_dir, key=key)
        print("[FAIL] 5b. Unencrypted/corrupted file was NOT rejected!")
    except ValueError:
        print("[PASS] 5b. Corrupted/non-AESG file rejected cleanly.")

    # 6. Password-Based Encryption (PBKDF2 + Salt) Test
    pwd_enc = encrypt_file(sample_txt, output_path=os.path.join(workspace, "pwd.enc"), password="StrongPassword#2026")
    pwd_dec = decrypt_file(pwd_enc["output_path"], dec_dir, password="StrongPassword#2026")
    assert pwd_enc["orig_sha256"] == pwd_dec["restored_sha256"]
    print("[PASS] 6. Password mode (PBKDF2-SHA256 + 16-byte salt) verified.")

    # 7. Performance Benchmark Across File Sizes
    print("\n=== PERFORMANCE BENCHMARK TABLE (COPY INTO REPORT) ===")
    print(f"{'File Size':<12} | {'Encrypt (ms)':<14} | {'Decrypt (ms)':<14} | {'SHA-256 Match'}")
    print("-" * 60)

    sizes = [
        ("10 KB", 10 * 1024),
        ("1 MB", 1 * 1024 * 1024),
        ("10 MB", 10 * 1024 * 1024),
        ("25 MB", 25 * 1024 * 1024),
    ]

    for label, num_bytes in sizes:
        bench_file = os.path.join(workspace, f"bench_{label.replace(' ', '')}.bin")
        with open(bench_file, "wb") as f:
            f.write(os.urandom(num_bytes))

        e_res = encrypt_file(bench_file, key=key)
        d_res = decrypt_file(e_res["output_path"], dec_dir, key=key)
        matched = "YES" if e_res["orig_sha256"] == d_res["restored_sha256"] else "NO"
        print(f"{label:<12} | {e_res['duration_ms']:<14.2f} | {d_res['duration_ms']:<14.2f} | {matched}")


if __name__ == "__main__":
    run_all_tests()