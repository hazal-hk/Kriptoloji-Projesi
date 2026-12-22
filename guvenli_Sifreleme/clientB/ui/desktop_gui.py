import os
import threading
import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext, messagebox

from clientB.config import (
    DEFAULT_SERVER_HOST,
    DEFAULT_SERVER_PORT,
    CLIENT_NAME,
    DEFAULT_ROOM_ID,
)
from clientB.protocol.packet_handler import OperationCode, KeyExchangeAlgorithm
from clientB.core.session_manager import ClientBSessionManager
from clientB.core.metrics import BenchmarkMetrics
from clientB.crypto.aes_cipher import AESCipher
from clientB.crypto.aes_manual import ManualAES128


class ClientBDesktopApp:
    """
    Client B icin Tkinter tabanli masaustu kullanici arayuzu:
      - Sunucu IP, Port, Oda Adi, Mod (Guvensiz/Guvenli) ve Anahtar Yontemi secimi
      - Gercek zamanli mesajlasma ve PDF dosya gonderme/alma ekrani
      - Rapor icin 10 olcumluk Benchmark tablosu ve Manuel AES karsilastirma araci
    """

    # Kullanici arayuzundeki secenekleri protokol sabitleriyle eslestiren sozluk
    KX_OPTIONS = {
        "RSA-2048": KeyExchangeAlgorithm.RSA_2048,
        "Diffie-Hellman (2048-bit)": KeyExchangeAlgorithm.DH_2048,
        "ECC (ECDH P-256)": KeyExchangeAlgorithm.ECDH_P256,
        "Kyber (ML-KEM-768)": KeyExchangeAlgorithm.KYBER_768,
    }

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("KTU Kriptografi Projesi - Client B (Masaustu Istemcisi)")
        self.root.geometry("820x640")
        self.root.minsize(760, 580)

        # Oturum yoneticisini arayuz geri bildirim fonksiyonlariyla baslat
        self.session = ClientBSessionManager(
            client_name=CLIENT_NAME,
            on_text_received=self._handle_incoming_text,
            on_file_received=self._handle_incoming_file,
            on_status_update=self._handle_status_update,
            on_error=self._handle_error,
        )

        self._build_ui()

    def _build_ui(self) -> None:
        """Tum arayuz bilesenlerini (baglanti paneli, mesaj ekrani, araclar) olusturur."""
        # --- 1. UST PANEL: Baglanti ve Guvenlik Ayarlari ---
        conn_frame = ttk.LabelFrame(self.root, text="Baglanti ve Sifreleme Ayarlari", padding=10)
        conn_frame.pack(fill="x", padx=10, pady=(10, 5))

        # Satir 0: Sunucu IP, Port ve Oda Adi
        ttk.Label(conn_frame, text="Sunucu IP:").grid(row=0, column=0, sticky="w", padx=4, pady=4)
        self.host_var = tk.StringVar(value=DEFAULT_SERVER_HOST)
        ttk.Entry(conn_frame, textvariable=self.host_var, width=16).grid(row=0, column=1, padx=4, pady=4)

        ttk.Label(conn_frame, text="Port:").grid(row=0, column=2, sticky="w", padx=4, pady=4)
        self.port_var = tk.StringVar(value=str(DEFAULT_SERVER_PORT))
        ttk.Entry(conn_frame, textvariable=self.port_var, width=7).grid(row=0, column=3, padx=4, pady=4)

        ttk.Label(conn_frame, text="Oda:").grid(row=0, column=4, sticky="w", padx=4, pady=4)
        self.room_var = tk.StringVar(value=DEFAULT_ROOM_ID)
        ttk.Entry(conn_frame, textvariable=self.room_var, width=12).grid(row=0, column=5, padx=4, pady=4)

        # Satir 1: Calisma Modu (Guvensiz / Guvenli) ve Anahtar Dagitim Yontemi
        ttk.Label(conn_frame, text="Mod:").grid(row=1, column=0, sticky="w", padx=4, pady=4)
        self.mode_var = tk.StringVar(value="SECURE")
        mode_combo = ttk.Combobox(
            conn_frame,
            textvariable=self.mode_var,
            values=["INSECURE", "SECURE"],
            state="readonly",
            width=14,
        )
        mode_combo.grid(row=1, column=1, padx=4, pady=4)
        mode_combo.bind("<<ComboboxSelected>>", self._on_mode_changed)

        ttk.Label(conn_frame, text="Anahtar Yontemi:").grid(row=1, column=2, sticky="w", padx=4, pady=4)
        self.kx_var = tk.StringVar(value="RSA-2048")
        self.kx_combo = ttk.Combobox(
            conn_frame,
            textvariable=self.kx_var,
            values=list(self.KX_OPTIONS.keys()),
            state="readonly",
            width=24,
        )
        self.kx_combo.grid(row=1, column=3, columnspan=2, sticky="w", padx=4, pady=4)

        # Baglan ve Baglantiyi Kes butonlari
        self.connect_btn = ttk.Button(conn_frame, text="Baglan", command=self._connect_clicked)
        self.connect_btn.grid(row=0, column=6, padx=6, pady=4, sticky="ew")

        self.disconnect_btn = ttk.Button(
            conn_frame, text="Kes", command=self._disconnect_clicked, state="disabled"
        )
        self.disconnect_btn.grid(row=1, column=6, padx=6, pady=4, sticky="ew")

        # --- 2. ORTA PANEL: Mesaj ve Sistem Log Alani ---
        chat_frame = ttk.LabelFrame(self.root, text="Haberlesme ve Sistem Kayitlari (Client B)", padding=10)
        chat_frame.pack(fill="both", expand=True, padx=10, pady=5)

        self.log_area = scrolledtext.ScrolledText(chat_frame, wrap="word", state="disabled", font=("Consolas", 10))
        self.log_area.pack(fill="both", expand=True)

        # --- 3. ALT PANEL: Metin ve PDF Gonderme ---
        send_frame = ttk.Frame(self.root, padding=(10, 5))
        send_frame.pack(fill="x")

        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(send_frame, textvariable=self.msg_var)
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.msg_entry.bind("<Return>", lambda _: self._send_text_clicked())

        self.send_text_btn = ttk.Button(
            send_frame, text="Metin Gonder", command=self._send_text_clicked, state="disabled"
        )
        self.send_text_btn.pack(side="left", padx=3)

        self.send_pdf_btn = ttk.Button(
            send_frame, text="PDF Sec ve Gonder", command=self._send_pdf_clicked, state="disabled"
        )
        self.send_pdf_btn.pack(side="left", padx=3)

        # --- 4. EN ALT PANEL: Rapor ve Test Araclari ---
        tools_frame = ttk.LabelFrame(self.root, text="Rapor Olcum ve Dogrulama Araclari", padding=8)
        tools_frame.pack(fill="x", padx=10, pady=(5, 10))

        ttk.Button(
            tools_frame,
            text="4 Yontem Benchmark Calistir (10 Olcum Ortalamasi)",
            command=self._run_benchmark_clicked,
        ).pack(side="left", padx=4)

        ttk.Button(
            tools_frame,
            text="Manuel AES-128 vs Kutuphaneli AES Karsilastir",
            command=self._run_manual_aes_test_clicked,
        ).pack(side="left", padx=4)

    def _append_log(self, line: str) -> None:
        """Mesaj penceresine thread-safe sekilde yeni bir satir ekler."""
        def _insert():
            self.log_area.configure(state="normal")
            self.log_area.insert("end", line + "\n")
            self.log_area.see("end")
            self.log_area.configure(state="disabled")

        self.root.after(0, _insert)

    def _on_mode_changed(self, _event=None) -> None:
        """Guvensiz mod secildiginde anahtar dagitim secimini pasif hale getirir."""
        if self.mode_var.get() == "INSECURE":
            self.kx_combo.configure(state="disabled")
        else:
            self.kx_combo.configure(state="readonly")

    def _connect_clicked(self) -> None:
        """Sunucuya baglanti islemini arayuzu kilitlemeden baslatir."""
        host = self.host_var.get().strip()
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showerror("Gecersiz Port", "Port numarasi tam sayi olmalidir.")
            return

        mode = OperationCode.SECURE if self.mode_var.get() == "SECURE" else OperationCode.INSECURE
        kx_alg = (
            self.KX_OPTIONS[self.kx_var.get()]
            if mode == OperationCode.SECURE
            else KeyExchangeAlgorithm.NONE
        )
        room_id = self.room_var.get().strip() or DEFAULT_ROOM_ID

        self.connect_btn.configure(state="disabled")
        self._append_log(f"[SISTEM] {host}:{port} adresine baglaniliyor...")

        def _worker():
            try:
                self.session.connect(host=host, port=port, mode=mode, kx_alg=kx_alg, room_id=room_id)
                self.root.after(0, self._set_connected_state, True)
            except Exception as exc:
                self._append_log(f"[HATA] Baglanti kurulamadi: {exc}")
                self.root.after(0, self._set_connected_state, False)

        threading.Thread(target=_worker, daemon=True).start()

    def _disconnect_clicked(self) -> None:
        """Aktif sunucu baglantisini sonlandirir."""
        self.session.disconnect()
        self._set_connected_state(False)
        self._append_log("[SISTEM] Sunucu baglantisi kapatildi.")

    def _set_connected_state(self, connected: bool) -> None:
        """Baglanti durumuna gore butonlarin aktif/pasif durumunu gunceller."""
        if connected:
            self.connect_btn.configure(state="disabled")
            self.disconnect_btn.configure(state="normal")
            self.send_text_btn.configure(state="normal")
            self.send_pdf_btn.configure(state="normal")
        else:
            self.connect_btn.configure(state="normal")
            self.disconnect_btn.configure(state="disabled")
            self.send_text_btn.configure(state="disabled")
            self.send_pdf_btn.configure(state="disabled")

    def _send_text_clicked(self) -> None:
        """Giris kutusundaki metni sunucuya gonderir."""
        text = self.msg_var.get().strip()
        if not text:
            return
        try:
            sent_bytes = self.session.send_text(text)
            tag = "SIFRELI" if self.session.mode == OperationCode.SECURE else "ACIK"
            self._append_log(f"[BEN -> SUNUCU] ({tag} | {sent_bytes} B): {text}")
            self.msg_var.set("")
        except Exception as exc:
            self._append_log(f"[HATA] Mesaj gonderilemedi: {exc}")

    def _send_pdf_clicked(self) -> None:
        """Dosya secici acarak secilen PDF dosyasini sunucuya gonderir."""
        file_path = filedialog.askopenfilename(
            title="Gonderilecek PDF Dosyasini Secin",
            filetypes=[("PDF Dosyalari", "*.pdf"), ("Tum Dosyalar", "*.*")],
        )
        if not file_path:
            return

        def _worker():
            try:
                self.session.send_pdf_file(file_path)
            except Exception as exc:
                self._append_log(f"[HATA] PDF gonderim hatasi: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _run_benchmark_clicked(self) -> None:
        """4 anahtar dagitim yontemini 10 tekrar ile olcup sonuclari ekrana basar."""
        self._append_log("\n[BENCHMARK] 4 anahtar yontemi icin 10 tekrarli olcum baslatildi...")

        def _worker():
            try:
                results = BenchmarkMetrics.run_all_benchmarks(iterations=10)
                lines = [
                    "-" * 68,
                    f"{'Yontem':<15} | {'KeyGen (ms)':<13} | {'Degisim (ms)':<14} | {'Paket (Byte)':<12}",
                    "-" * 68,
                ]
                for row in results:
                    lines.append(
                        f"{row['algorithm']:<15} | {row['avg_keygen_ms']:<13.3f} | "
                        f"{row['avg_exchange_ms']:<14.3f} | {row['wire_bytes']:<12}"
                    )
                lines.append("-" * 68)
                self._append_log("\n".join(lines))
            except Exception as exc:
                self._append_log(f"[HATA] Benchmark calistirilamadi: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _run_manual_aes_test_clicked(self) -> None:
        """Kutuphanesiz ManualAES128 ile kutuphaneli AESCipher ciktilarini karsilastirir."""
        sample_key = b"KTU-OFTF-2026-16"  # Tam 16 byte (128-bit) test anahtari
        sample_iv = b"0123456789ABCDEF"   # Tam 16 byte sabit IV (karsilastirma icin)
        sample_text = b"KTU Yazilim Muhendisligi Kriptoloji Projesi Test Metni"

        # 1. Kutuphanesiz (Manuel) AES-128-CBC sifreleme
        manual_aes = ManualAES128(sample_key)
        manual_out = manual_aes.encrypt_cbc(sample_text, sample_iv)
        manual_decrypted = manual_aes.decrypt_cbc(manual_out)

        # 2. Kutuphaneli AES-128-CBC sifreleme (rastgele IV uretir)
        lib_aes = AESCipher(sample_key)
        lib_out = lib_aes.encrypt(sample_text)

        report = [
            "\n[MANUEL AES-128 VS KUTUPHANELI AES KARSILASTIRMASI]",
            f"Girdi Metni       : {sample_text.decode('utf-8')}",
            f"Anahtar (Hex)     : {sample_key.hex()}",
            f"Manuel Cikti (Hex): {manual_out.hex()[:64]}... ({len(manual_out)} byte)",
            f"Kutuphane (Hex)   : {lib_out.hex()[:64]}... ({len(lib_out)} byte)",
            f"Manuel Cozumleme  : {'BASARILI (Birebir Eslesme)' if manual_decrypted == sample_text else 'HATALI'}",
            "Fark Nedeni       : Kutuphaneli sinif her sifrelemede os.urandom(16) ile farkli IV uretir; ayni IV ve PKCS#7 kullanildiginda sifreli bloklar birebir aynidir.",
        ]
        self._append_log("\n".join(report))

    # --- Oturum Yoneticisi Geri Bildirim (Callback) Fonksiyonlari ---
    def _handle_incoming_text(self, text: str) -> None:
        tag = "SIFRELI COZULDU" if self.session.mode == OperationCode.SECURE else "ACIK METIN"
        self._append_log(f"[CLIENT A -> BEN] ({tag}): {text}")

    def _handle_incoming_file(self, saved_path: str, size: int) -> None:
        self._append_log(f"[DOSYA ALINDI] Kaydedildi: {saved_path} ({size} byte)")

    def _handle_status_update(self, status: str) -> None:
        self._append_log(f"[DURUM] {status}")

    def _handle_error(self, error_msg: str) -> None:
        self._append_log(f"[HATA] {error_msg}")
        self.root.after(0, self._set_connected_state, False)


def launch_gui() -> None:
    """Tkinter ana penceresini baslatir."""
    root = tk.Tk()
    app = ClientBDesktopApp(root)
    root.protocol("WM_DELETE_WINDOW", lambda: (app.session.disconnect(), root.destroy()))
    root.mainloop()