import os
import json
import base64
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature



def fnv1a_64(data: bytes) -> int:
    FNV_OFFSET_BASIS = 0xcbf29ce484222325
    FNV_PRIME = 0x100000001b3
    h = FNV_OFFSET_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def sha256_hex(data: bytes) -> str:
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(data)
    return digest.finalize().hex()


def generar_par_claves(bits: int = 2048):
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=bits, backend=default_backend()
    )
    return private_key, private_key.public_key()


def guardar_clave_privada_pem(private_key, ruta: str, password: str | None = None):
    if password:
        enc = serialization.BestAvailableEncryption(password.encode("utf-8"))
    else:
        enc = serialization.NoEncryption()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )
    with open(ruta, "wb") as f:
        f.write(pem)


def guardar_clave_publica_pem(public_key, ruta: str):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(ruta, "wb") as f:
        f.write(pem)


def cargar_clave_privada_pem(ruta: str, password: str | None = None):
    with open(ruta, "rb") as f:
        data = f.read()
    pwd = password.encode("utf-8") if password else None
    return serialization.load_pem_private_key(data, password=pwd, backend=default_backend())


def cargar_clave_publica_pem(ruta: str):
    with open(ruta, "rb") as f:
        data = f.read()
    return serialization.load_pem_public_key(data, backend=default_backend())



def cifrar_hibrido(public_key, datos: bytes) -> dict:
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ct_full = aesgcm.encrypt(nonce, datos, None)
    tag = ct_full[-16:]
    ciphertext = ct_full[:-16]

    enc_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return {
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ct_b64": base64.b64encode(ciphertext).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "enc_key_b64": base64.b64encode(enc_key).decode("ascii"),
    }


def descifrar_hibrido(private_key, paquete: dict) -> bytes:
    nonce = base64.b64decode(paquete["nonce_b64"])
    ct = base64.b64decode(paquete["ct_b64"])
    tag = base64.b64decode(paquete["tag_b64"])
    enc_key = base64.b64decode(paquete["enc_key_b64"])

    aes_key = private_key.decrypt(
        enc_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ct + tag, None)



def firmar_bytes(private_key, datos: bytes) -> bytes:
    return private_key.sign(
        datos,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verificar_firma(public_key, datos: bytes, firma: bytes) -> bool:
    try:
        public_key.verify(
            firma,
            datos,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cifrado y Firma Digital — RSA (GUI)")
        self.geometry("1040x760")
        self.minsize(980, 680)

        self.private_key = None
        self.public_key = None

        self._build_ui()

    def _build_ui(self):
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_keys = ttk.Frame(notebook)
        self.tab_crypto = ttk.Frame(notebook)
        self.tab_sign = ttk.Frame(notebook)

        notebook.add(self.tab_keys, text="Generar / Cargar Claves")
        notebook.add(self.tab_crypto, text="Cifrar / Descifrar (Híbrido)")
        notebook.add(self.tab_sign, text="Firmar / Verificar")

        self._build_keys_tab()
        self._build_crypto_tab()
        self._build_sign_tab()
        self._build_statusbar()

    def _build_statusbar(self):
        self.status = tk.StringVar(value="Listo.")
        bar = ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w")
        bar.pack(fill="x", side="bottom")

    def set_status(self, text: str):
        self.status.set(text)
        self.update_idletasks()

    def _build_keys_tab(self):
        frame = self.tab_keys

        opts = ttk.LabelFrame(frame, text="Opciones de clave")
        opts.pack(fill="x", padx=10, pady=10)

        ttk.Label(opts, text="Tamaño de clave (bits):").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        self.bits_var = tk.IntVar(value=2048)
        bits_entry = ttk.Spinbox(opts, from_=1024, to=4096, increment=256, textvariable=self.bits_var, width=10)
        bits_entry.grid(row=0, column=1, sticky="w", padx=5, pady=5)

        ttk.Label(opts, text="Contraseña (opcional para PEM privada):").grid(row=1, column=0, sticky="w", padx=5, pady=5)
        self.pass_var = tk.StringVar()
        pass_entry = ttk.Entry(opts, textvariable=self.pass_var, width=30, show="*")
        pass_entry.grid(row=1, column=1, sticky="w", padx=5, pady=5)

        btns = ttk.Frame(frame)
        btns.pack(fill="x", padx=10, pady=5)
        ttk.Button(btns, text="Generar par de claves", command=self._generar_claves).pack(side="left", padx=5)
        ttk.Button(btns, text="Guardar clave PRIVADA...", command=self._guardar_privada).pack(side="left", padx=5)
        ttk.Button(btns, text="Guardar clave PÚBLICA...", command=self._guardar_publica).pack(side="left", padx=5)
        ttk.Button(btns, text="Cargar PRIVADA...", command=self._cargar_privada).pack(side="left", padx=5)
        ttk.Button(btns, text="Cargar PÚBLICA...", command=self._cargar_publica).pack(side="left", padx=5)

        info = ttk.LabelFrame(frame, text="Estado")
        info.pack(fill="both", expand=True, padx=10, pady=10)
        self.info_text = scrolledtext.ScrolledText(info, height=10, wrap="word")
        self.info_text.pack(fill="both", expand=True, padx=5, pady=5)

    def _generar_claves(self):
        try:
            bits = int(self.bits_var.get())
            self.private_key, self.public_key = generar_par_claves(bits)
            self.info_text.insert(tk.END, f"✓ Claves generadas ({bits} bits)\n")
            self.set_status("Par de claves generado.")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo generar el par de claves:\n{e}")

    def _guardar_privada(self):
        if not self.private_key:
            messagebox.showwarning("Atención", "Primero genera o carga una clave privada.")
            return
        ruta = filedialog.asksaveasfilename(defaultextension=".pem", filetypes=[("PEM", "*.pem")])
        if not ruta:
            return
        try:
            guardar_clave_privada_pem(self.private_key, ruta, self.pass_var.get() or None)
            self.set_status(f"Clave privada guardada en: {ruta}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo guardar:\n{e}")

    def _guardar_publica(self):
        if not self.public_key:
            messagebox.showwarning("Atención", "Primero genera o carga una clave pública/privada.")
        else:
            ruta = filedialog.asksaveasfilename(defaultextension=".pem", filetypes=[("PEM", "*.pem")])
            if not ruta:
                return
            try:
                guardar_clave_publica_pem(self.public_key, ruta)
                self.set_status(f"Clave pública guardada en: {ruta}")
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo guardar:\n{e}")

    def _cargar_privada(self):
        ruta = filedialog.askopenfilename(filetypes=[("PEM", "*.pem"), ("Todos", "*.*")])
        if not ruta:
            return
        try:
            self.private_key = cargar_clave_privada_pem(ruta, self.pass_var.get() or None)
            self.public_key = self.private_key.public_key()
            self.info_text.insert(tk.END, f"✓ Clave privada cargada desde {ruta}\n")
            self.set_status("Clave privada cargada.")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo cargar la clave privada:\n{e}")

    def _cargar_publica(self):
        ruta = filedialog.askopenfilename(filetypes=[("PEM", "*.pem"), ("Todos", "*.*")])
        if not ruta:
            return
        try:
            self.public_key = cargar_clave_publica_pem(ruta)
            self.info_text.insert(tk.END, f"✓ Clave pública cargada desde {ruta}\n")
            self.set_status("Clave pública cargada.")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo cargar la clave pública:\n{e}")

    def _build_crypto_tab(self):
        frame = self.tab_crypto

        left = ttk.LabelFrame(frame, text="Entrada (texto / archivo)")
        left.pack(side="left", fill="both", expand=True, padx=10, pady=10)

        self.input_text = scrolledtext.ScrolledText(left, height=12, wrap="word")
        self.input_text.pack(fill="both", expand=True, padx=5, pady=5)

        btns = ttk.Frame(left)
        btns.pack(fill="x", padx=5, pady=5)
        ttk.Button(btns, text="Cargar archivo...", command=self._load_file_into_input).pack(side="left", padx=3)
        ttk.Button(btns, text="Guardar entrada...", command=self._save_input_to_file).pack(side="left", padx=3)

        right = ttk.LabelFrame(frame, text="Salida (paquete cifrado JSON-Base64)")
        right.pack(side="right", fill="both", expand=True, padx=10, pady=10)

        self.output_text = scrolledtext.ScrolledText(right, height=12, wrap="word")
        self.output_text.pack(fill="both", expand=True, padx=5, pady=5)

        btns2 = ttk.Frame(right)
        btns2.pack(fill="x", padx=5, pady=5)
        ttk.Button(btns2, text="Guardar salida...", command=self._save_output_to_file).pack(side="left", padx=3)

        controls = ttk.Frame(frame)
        controls.pack(fill="x", padx=10, pady=5)
        ttk.Button(controls, text="CIFRAR (híbrido, con pública)", command=self._encrypt).pack(side="left", padx=5)
        ttk.Button(controls, text="DESCIFRAR (híbrido, con privada)", command=self._decrypt).pack(side="left", padx=5)

        hashes_box = ttk.LabelFrame(frame, text="Hashes de la entrada")
        hashes_box.pack(fill="x", padx=10, pady=10)
        self.hash_fnv_var = tk.StringVar(value="")
        self.hash_sha_var = tk.StringVar(value="")
        ttk.Label(hashes_box, text="FNV-1a 64:").grid(row=0, column=0, sticky="w", padx=5, pady=3)
        ttk.Entry(hashes_box, textvariable=self.hash_fnv_var, state="readonly", width=80).grid(row=0, column=1, sticky="w", padx=5, pady=3)
        ttk.Label(hashes_box, text="SHA-256:").grid(row=1, column=0, sticky="w", padx=5, pady=3)
        ttk.Entry(hashes_box, textvariable=self.hash_sha_var, state="readonly", width=80).grid(row=1, column=1, sticky="w", padx=5, pady=3)
        ttk.Button(hashes_box, text="Calcular", command=self._calc_hashes).grid(row=0, column=2, rowspan=2, padx=5, pady=3)

    def _load_file_into_input(self):
        ruta = filedialog.askopenfilename()
        if not ruta:
            return
        try:
            with open(ruta, "rb") as f:
                data = f.read()
            try:
                txt = data.decode("utf-8")
            except UnicodeDecodeError:
                txt = base64.b64encode(data).decode("ascii")
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert(tk.END, txt)
            self.set_status(f"Archivo cargado: {ruta}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo leer el archivo:\n{e}")

    def _save_input_to_file(self):
        ruta = filedialog.asksaveasfilename(defaultextension=".txt")
        if not ruta:
            return
        try:
            contenido = self.input_text.get("1.0", tk.END).encode("utf-8")
            with open(ruta, "wb") as f:
                f.write(contenido)
            self.set_status(f"Entrada guardada en: {ruta}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo guardar:\n{e}")

    def _save_output_to_file(self):
        ruta = filedialog.asksaveasfilename(defaultextension=".json")
        if not ruta:
            return
        try:
            contenido = self.output_text.get("1.0", tk.END).encode("utf-8")
            with open(ruta, "wb") as f:
                f.write(contenido)
            self.set_status(f"Salida guardada en: {ruta}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo guardar:\n{e}")

    def _encrypt(self):
        if not self.public_key:
            messagebox.showwarning("Atención", "Debes cargar o generar una clave pública.")
            return
        data = self.input_text.get("1.0", tk.END).encode("utf-8")
        try:
            paquete = cifrar_hibrido(self.public_key, data)
            json_str = json.dumps(paquete, indent=2)
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert(tk.END, json_str)
            self.set_status("Entrada cifrada (híbrido).")
        except Exception as e:
            messagebox.showerror("Error", f"Fallo al cifrar:\n{e}")

    def _decrypt(self):
        if not self.private_key:
            messagebox.showwarning("Atención", "Debes cargar o generar una clave privada.")
            return
        raw = self.output_text.get("1.0", tk.END).strip()
        if not raw:
            messagebox.showwarning("Atención", "No hay paquete cifrado para descifrar.")
            return
        try:
            payload = json.loads(raw)
            plano = descifrar_hibrido(self.private_key, payload)
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert(tk.END, plano.decode("utf-8", errors="replace"))
            self.set_status("Salida descifrada (híbrido).")
        except Exception as e:
            messagebox.showerror("Error", f"Fallo al descifrar:\n{e}")

    def _calc_hashes(self):
        data = self.input_text.get("1.0", tk.END).encode("utf-8")
        self.hash_fnv_var.set(f"0x{fnv1a_64(data):016x}")
        self.hash_sha_var.set(sha256_hex(data))
        self.set_status("Hashes calculados.")


    def _build_sign_tab(self):
        frame = self.tab_sign

        in_box = ttk.LabelFrame(frame, text="Mensaje a firmar / verificar")
        in_box.pack(fill="both", expand=True, padx=10, pady=10)

        self.sign_input = scrolledtext.ScrolledText(in_box, height=10, wrap="word")
        self.sign_input.pack(fill="both", expand=True, padx=5, pady=5)

        btns = ttk.Frame(in_box)
        btns.pack(fill="x", padx=5, pady=5)
        ttk.Button(btns, text="Cargar archivo...", command=self._sign_load_file).pack(side="left", padx=3)

        sig_box = ttk.LabelFrame(frame, text="Firma (Base64)")
        sig_box.pack(fill="both", expand=True, padx=10, pady=10)

        self.signature_text = scrolledtext.ScrolledText(sig_box, height=8, wrap="word")
        self.signature_text.pack(fill="both", expand=True, padx=5, pady=5)

        controls = ttk.Frame(frame)
        controls.pack(fill="x", padx=10, pady=5)
        ttk.Button(controls, text="FIRMAR (con privada)", command=self._sign).pack(side="left", padx=5)
        ttk.Button(controls, text="VERIFICAR (con pública)", command=self._verify).pack(side="left", padx=5)

        hash_box = ttk.LabelFrame(frame, text="Hashes del mensaje")
        hash_box.pack(fill="x", padx=10, pady=10)
        self.hash_msg_fnv = tk.StringVar(value="")
        self.hash_msg_sha = tk.StringVar(value="")
        ttk.Label(hash_box, text="FNV-1a 64:").grid(row=0, column=0, sticky="w", padx=5, pady=3)
        ttk.Entry(hash_box, textvariable=self.hash_msg_fnv, state="readonly", width=80).grid(row=0, column=1, sticky="w", padx=5, pady=3)
        ttk.Label(hash_box, text="SHA-256:").grid(row=1, column=0, sticky="w", padx=5, pady=3)
        ttk.Entry(hash_box, textvariable=self.hash_msg_sha, state="readonly", width=80).grid(row=1, column=1, sticky="w", padx=5, pady=3)
        ttk.Button(hash_box, text="Calcular", command=self._sign_hashes).grid(row=0, column=2, rowspan=2, padx=5, pady=3)

    def _sign_load_file(self):
        ruta = filedialog.askopenfilename()
        if not ruta:
            return
        try:
            with open(ruta, "rb") as f:
                data = f.read()
            try:
                txt = data.decode("utf-8")
            except UnicodeDecodeError:
                txt = base64.b64encode(data).decode("ascii")
            self.sign_input.delete("1.0", tk.END)
            self.sign_input.insert(tk.END, txt)
            self.set_status(f"Archivo cargado: {ruta}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo leer el archivo:\n{e}")

    def _sign(self):
        if not self.private_key:
            messagebox.showwarning("Atención", "Debes cargar o generar una clave privada.")
            return
        data = self.sign_input.get("1.0", tk.END).encode("utf-8")
        try:
            sig = firmar_bytes(self.private_key, data)
            self.signature_text.delete("1.0", tk.END)
            self.signature_text.insert(tk.END, base64.b64encode(sig).decode("ascii"))
            self.set_status("Mensaje firmado con clave privada.")
        except Exception as e:
            messagebox.showerror("Error", f"Fallo al firmar:\n{e}")

    def _verify(self):
        if not self.public_key:
            messagebox.showwarning("Atención", "Debes cargar o generar una clave pública.")
            return
        data = self.sign_input.get("1.0", tk.END).encode("utf-8")
        b64sig = self.signature_text.get("1.0", tk.END).strip()
        if not data.strip() or not b64sig:
            messagebox.showwarning("Atención", "Faltan datos para verificar (mensaje y firma).")
            return
        try:
            firma = base64.b64decode(b64sig)
            ok = verificar_firma(self.public_key, data, firma)
            if ok:
                messagebox.showinfo("Verificación", "✓ La firma es VÁLIDA para el mensaje y la clave pública.")
                self.set_status("Firma válida.")
            else:
                messagebox.showwarning("Verificación", "✗ La firma NO es válida.")
                self.set_status("Firma no válida.")
        except Exception as e:
            messagebox.showerror("Error", f"Fallo al verificar:\n{e}")

    def _sign_hashes(self):
        data = self.sign_input.get("1.0", tk.END).encode("utf-8")
        self.hash_msg_fnv.set(f"0x{fnv1a_64(data):016x}")
        self.hash_msg_sha.set(sha256_hex(data))
        self.set_status("Hashes del mensaje calculados.")


def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()