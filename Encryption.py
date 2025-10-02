import os
from pqc.kem import kyber1024  # pypqc kyber1024
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from pathlib import Path
from cryptography.exceptions import InvalidTag
import tkinter as tk
from tkinter import filedialog
import struct
from tkinter import filedialog, messagebox


# Persistent key files
BASE_DIR = Path(os.getcwd())
KEYS_DIR = BASE_DIR / "keys"
KYBER_PRIVATE_FILE = KEYS_DIR / "kyber_private.key"
KYBER_PUBLIC_FILE = KEYS_DIR / "kyber_public.key"

# Global
selected_path = None
selected_privKey = None

# Kyber
def ensure_keys():
    """Check for persistent keys. If missing, generate and save."""
    if not KEYS_DIR.exists():
        KEYS_DIR.mkdir()

    if not KYBER_PUBLIC_FILE.exists():
        kyber_pub, kyber_priv = kyber1024.keypair()
        KYBER_PUBLIC_FILE.write_bytes(kyber_pub)
        KYBER_PRIVATE_FILE.write_bytes(kyber_priv)
        messagebox.showinfo("Keys Generated", f"Keys saved in {KEYS_DIR}")
    else:
        print("Keys already exist.")

def load_public_key() -> bytes:
    return KYBER_PUBLIC_FILE.read_bytes()

# GUI
def select_file():
    global selected_path
    path = filedialog.askopenfilename(title="Select File")
    if path:
        selected_path = path
        path_label.config(text=f"Selected File: {path}")

def select_folder():
    global selected_path
    path = filedialog.askdirectory(title="Select Folder")
    if path:
        selected_path = path
        path_label.config(text=f"Selected Folder: {path}")

def load_key():
    global selected_privKey
    key_path = filedialog.askopenfilename(title="Select Private Key")
    if key_path:
        selected_privKey = Path(key_path).read_bytes()
        key_name = Path(key_path).name
        key_label.config(text=f"Key: {key_name}")

# Encrypt
def encrypt_data():
    if not selected_path:
        messagebox.showerror("Error", "Please select a file or folder to encrypt.")
        return

    path_obj = Path(selected_path)
    if path_obj.is_file():
        encrypt_file(selected_path)
    elif path_obj.is_dir():
        encrypt_folder(selected_path)
    else:
        messagebox.showerror("Error", "Invalid selection.")

def encrypt_file(file_path):
    file_path = Path(file_path)

    if file_path.suffix == ".enc":
        messagebox.showerror("Error", f"{file_path.name} is already encrypted.")
        print(f"Skipped (already encrypted): {file_path}")
        return

    shared_secret, wrapped_key = kyber1024.encap(KYBER_PUBLIC_FILE.read_bytes())

    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"aes-gcm-encryption"
    ).derive(shared_secret)

    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    with open(file_path, "rb") as f:
        plainText = f.read()
    ciphertext = aesgcm.encrypt(nonce, plainText, None)

    ext = os.path.splitext(file_path)[1].encode()
    ext_len = len(ext)
    wrapped_key_len = len(wrapped_key)
    nonce_len = len(nonce)
    header = struct.pack('III', wrapped_key_len, nonce_len, ext_len)
    encrypted_package = header + wrapped_key + nonce + ext + ciphertext #[wrapped_key_len (4 bytes)][nonce_len (4 bytes)][ext_len (4 bytes)][wrapped_key][nonce][ext_bytes][ciphertext]

    base_name = os.path.splitext(os.path.basename(file_path))[0]
    out_file = os.path.join(os.path.dirname(file_path), base_name + ".enc")
    with open(out_file, "wb") as f:
        f.write(encrypted_package)

    os.remove(file_path)

    print("Encrypted")

def encrypt_folder(folder_path):
    folder = Path(folder_path)
    # Loop through all files recursively
    for file_path in folder.rglob("*"):
        if file_path.is_file():
            encrypt_file(file_path)

# Decrypt
def decrypt_data():
    if not selected_path:
        messagebox.showerror("Error", "Please select a file or folder to decrypt.")
        return
    elif not selected_privKey:
        messagebox.showerror("Error", "Please upload key.")
        return

    path_obj = Path(selected_path)
    if path_obj.is_file():
        decrypt_file(selected_path)
    elif path_obj.is_dir():
        decrypt_folder(selected_path)
    else:
        messagebox.showerror("Error", "Invalid selection.")

def decrypt_file(selected_file):
    file_path = Path(selected_file)

    if file_path.suffix != ".enc":
        print(f"Skipped (not encrypted): {file_path}")
        return

    try:
        data = file_path.read_bytes()
        wrapped_key_len, nonce_len, ext_len = struct.unpack('III', data[:12])
        offset = 12
        wrapped_key = data[offset:offset+wrapped_key_len]
        offset += wrapped_key_len
        nonce = data[offset:offset+nonce_len]
        offset += nonce_len
        ext = data[offset:offset+ext_len].decode()
        offset += ext_len
        ciphertext = data[offset:]
        
        shared_secret_dec = kyber1024.decap(wrapped_key, selected_privKey)
        aes_key_dec = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"aes-gcm-encryption"
        ).derive(shared_secret_dec)
        aesgcm_dec = AESGCM(aes_key_dec)
        plainText_dec = aesgcm_dec.decrypt(nonce, ciphertext, None)

        base_name = os.path.splitext(os.path.basename(file_path))[0]
        out_file = os.path.join(os.path.dirname(file_path), base_name + ext)
        with open(out_file, "wb") as f:
            f.write(plainText_dec)

        os.remove(file_path)

        print("Decrypted")
    except InvalidTag:
        messagebox.showerror("Decryption failed", "Authentication tag invalid!")
        print("Decryption failed: Authentication tag invalid")

def decrypt_folder(folder_path):
    folder = Path(folder_path)
    # Loop through all files recursively
    for file_path in folder.rglob("*"):
        if file_path.is_file():
            decrypt_file(file_path)

# GUI Contd.
root = tk.Tk()
root.title("Kyber1024 Encryption")
root.geometry("500x350")

title = tk.Label(root, text="Post-Quantum File Encryption", font=("Arial", 16, "bold"))
title.pack(pady=20)

path_label = tk.Label(root, text="No file or folder selected", wraplength=400)
path_label.pack(pady=10)

select_file_btn = tk.Button(root, text="Select File", command=select_file, width=20)
select_file_btn.pack(pady=5)

select_folder_btn = tk.Button(root, text="Select Folder", command=select_folder, width=20)
select_folder_btn.pack(pady=5)

button_frame = tk.Frame(root)
button_frame.pack(pady=20)

encrypt_btn = tk.Button(button_frame, text="Encrypt", command=encrypt_data, width=15)
encrypt_btn.grid(row=0, column=0, padx=10)

decrypt_btn = tk.Button( button_frame, text="Decrypt", command=decrypt_data, width=15)
decrypt_btn.grid(row=0, column=1, padx=10)

key_label = tk.Label(root, text="No key selected", wraplength=400)
key_label.pack(pady=10)

key_btn = tk.Button(root, text="Upload Key", command=load_key, width=20)
key_btn.pack(pady=5)

ensure_keys()
root.mainloop()