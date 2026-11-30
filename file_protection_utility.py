import base64
import hashlib
import os


def _derive_key(password: str, salt: bytes) -> bytes:
    """Derives a 32-byte key from the user's password and salt using PBKDF2."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)


def _xor_stream(data: bytes, key: bytes) -> bytes:
    """Applies a repeating keystream derived via SHA-256 counter blocks."""
    output = bytearray()
    block_count = (len(data) + 31) // 32

    for counter in range(block_count):
        block_key = hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
        start = counter * 32
        chunk = data[start : start + 32]
        output.extend(b ^ k for b, k in zip(chunk, block_key))

    return bytes(output)


def protect_file(file_path: str, password: str):
    if not os.path.isfile(file_path):
        print(f"Error: File '{file_path}' not found.")
        return

    with open(file_path, "rb") as f:
        original_data = f.read()

    salt = os.urandom(16)
    key = _derive_key(password, salt)

    # Store a 16-byte verification tag + original data so wrong passwords are caught
    verifier = hashlib.sha256(key).digest()[:16]
    payload = verifier + original_data

    encrypted_bytes = _xor_stream(payload, key)
    protected_blob = base64.b64encode(salt + encrypted_bytes)

    protected_path = file_path + ".protected"
    with open(protected_path, "wb") as f:
        f.write(protected_blob)

    print(f"Success! Protected file saved as: {protected_path}")


def restore_file(protected_path: str, password: str):
    if not os.path.isfile(protected_path):
        print(f"Error: Protected file '{protected_path}' not found.")
        return

    with open(protected_path, "rb") as f:
        protected_blob = f.read()

    try:
        raw = base64.b64decode(protected_blob)
        salt, encrypted_bytes = raw[:16], raw[16:]
    except Exception:
        print("Error: Invalid or corrupted protected file.")
        return

    key = _derive_key(password, salt)
    decrypted_payload = _xor_stream(encrypted_bytes, key)

    expected_verifier = hashlib.sha256(key).digest()[:16]
    if decrypted_payload[:16] != expected_verifier:
        print("Access Denied: Incorrect password!")
        return

    original_data = decrypted_payload[16:]

    if protected_path.endswith(".protected"):
        restored_path = protected_path[:-10] + ".restored"
    else:
        restored_path = protected_path + ".restored"

    with open(restored_path, "wb") as f:
        f.write(original_data)

    print(f"Success! File restored as: {restored_path}")


def main():
    print("=== File Protection Utility ===")
    print("1. Protect (Encrypt) a File")
    print("2. Restore (Decrypt) a File")

    choice = input("\nSelect an option (1 or 2): ").strip()

    if choice == "1":
        path = input("Enter the path of the file to protect: ").strip()
        pwd = input("Create a protection password: ").strip()
        if not pwd:
            print("Error: Password cannot be empty.")
            return
        protect_file(path, pwd)

    elif choice == "2":
        path = input("Enter the path of the '.protected' file: ").strip()
        pwd = input("Enter the password to restore: ").strip()
        restore_file(path, pwd)

    else:
        print("Invalid selection. Please choose 1 or 2.")


if __name__ == "__main__":
    main()
