"""
Sertifika Otoritesi ile Şifreli Mesajlaşma
ca.py : SERTİFİKA OTORİTESİ (Certificate Authority)  ->  1. laptop

Görevi:
  - Kendi RSA anahtar çiftini (PU_CA, PR_CA) üretir.
  - İstemcilere kendi açık anahtarını verir (istemcilerin "güvenilen kökü").
  - İstemciden gelen (ID, açık anahtar) bilgisini basitleştirilmiş X.509 sertifikasına koyar
    ve gizli anahtarıyla imzalar:  C_A = E(PR_CA, [T || ID_A || PU_A])
  - İmzalamadan önce iki şeyi kontrol eder: isteği gönderen gizli anahtara sahip mi
    (istek imzalıdır) ve bu kimliği gerçekten kullanabilir mi (CA görevlisi onaylar).
    Kimlik kontrolü olmasaydı saldırgan "Client2" adına geçerli sertifika alabilirdi.

Not: Client 1 ile Client 2 arasındaki protokol trafiği CA'dan GEÇMEZ. CA sadece başta
sertifika verir; bu yüzden CA ekranında yalnızca sertifika istekleri görünür.
"""

import datetime
import socket
import threading
import tkinter as tk
from tkinter import messagebox

from common import (SecurityError, b64e, cert_summary, cert_tbs, expect, fingerprint,
                    friendly_error, generate_rsa, local_ips, pub_to_pem, recv_msg, send_msg,
                    sha256, short_hex, sign, verify_cert_request)
from common import b64d
from gui import (BG, BORDER, FAINT, GREEN, MUTED, NODE_COLORS, PURPLE, RED, SUBTLE, SURFACE,
                 Banner, LogView, NetworkMap, Ui, detail_window, tint)


class CAApp(Ui):
    def __init__(self):
        super().__init__("Sertifika Otoritesi", PURPLE, 0)
        self.header("CA", "Sertifika Otoritesi", "İstemcilerin açık anahtarlarını imzalayıp "
                                                 "sertifika verir")
        p = self.px
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=p(16), pady=p(16))
        left = tk.Frame(body, bg=BG, width=p(400))
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        right = tk.Frame(body, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(p(16), 0))

        # ---------- ayarlar + başlat
        c = self.card(left, "Ayarlar")
        form = tk.Frame(c, bg=SURFACE)
        form.pack(fill="x")
        for r, (key, label, default, width) in enumerate((
                ("name", "CA adı", "Demo-Root-CA", 20), ("port", "Port", "5000", 8),
                ("days", "Geçerlilik (gün)", "365", 8))):
            self.label(form, label, 9, fg=MUTED).grid(row=r, column=0, sticky="w", pady=p(4),
                                                      padx=(0, p(10)))
            e = self.entry(form, default, width)
            e.grid(row=r, column=1, sticky="we", pady=p(4), ipady=p(4))
            self.fields[key] = e
        form.columnconfigure(1, weight=1)
        self.start_btn = self.button(c, "CA'yı başlat", self.on_start)
        self.start_btn.pack(fill="x", pady=(p(12), 0))
        self.banner = Banner(self, c)

        # ---------- verilen sertifikalar
        self.list_box = self.card(left, "Verilen sertifikalar", "ayrıntı için tıklayın",
                                  expand=True)
        self.empty = self.label(self.list_box, "Henüz sertifika verilmedi", 9, fg=FAINT)
        self.empty.pack(anchor="w")

        # ---------- ağ haritası + log
        m = self.card(right, "Ağ haritası", "CA sadece sertifika verir, sohbet trafiği "
                                            "CA'dan geçmez")
        self.net = NetworkMap(self, m, "CA", height=200)
        lg = self.card(right, "Olay kaydı", expand=True)
        self.button(lg.head, "Temizle", lambda: self.logview.clear(), "ghost", small=True).pack(
            side="right")
        self.logview = LogView(self, lg)

        self.priv = None
        self.serial = 1000
        self.approved = {}   # onaylanan kimlik -> açık anahtar (aynı istek tekrar sorulmaz)
        self.lock = threading.Lock()
        self.log("CA'yı başlatmak için soldaki butona basın.", "dim")

    # ------------------------------------------------------------------ başlatma
    def on_start(self):
        self.snapshot()
        self.banner.hide()
        self.set_enabled(self.start_btn, False, "Başlatılıyor…")

        def worker():
            try:
                self.start()
            except Exception as e:
                title, hint = friendly_error(e, "listen")
                self.log(f"✗ {title}", "err")
                self.set_status("Başlatılamadı", RED)
                self.ui(lambda: (self.banner.show("error", title, hint),
                                 self.set_enabled(self.start_btn, True, "Tekrar dene")))
        threading.Thread(target=worker, daemon=True).start()

    def start(self):
        self.name = self.v("name")
        self.days = int(self.v("days"))
        port = int(self.v("port"))

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(5)

        if not self.priv:
            self.phase("CA anahtar çifti")
            self.priv = generate_rsa(2048)
            self.pub = self.priv.public_key()
            n = self.pub.public_numbers()
            self.log(f"PU_CA = (e={n.e}, n={str(n.n)[:40]}...)")
            self.log("PR_CA gizli tutuluyor; sertifikalar bununla imzalanacak", "dim")
            self.log(f"✓ CA parmak izi: {fingerprint(self.pub)}", "ok")

        ip = local_ips()[0]
        self.phase(f"CA çalışıyor · {ip}:{port}")
        self.log("İstemcilerdeki 'CA IP' kutusuna bu IP yazılmalı (tek PC'de 127.0.0.1).",
                 "dim")
        self.set_status("Çevrimiçi", GREEN)
        self.mark("CA", f"çevrimiçi · {ip}:{port}", GREEN)
        fp = fingerprint(self.pub)
        self.ui(lambda: (self.set_enabled(self.start_btn, False, "CA çalışıyor"),
                         self.banner.show("ok", f"CA çalışıyor · {ip} : {port}",
                                          f"CA parmak izi: {fp}")))
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=self.handle, args=(conn, addr), daemon=True).start()

    # ------------------------------------------------------------------ istekler
    def handle(self, conn, addr):
        self.phase(f"Bağlantı: {addr[0]}")
        try:
            with conn:
                while True:
                    try:
                        msg = recv_msg(conn)
                    except ConnectionError:
                        break
                    if msg["type"] == "GET_CA_PUBKEY":
                        self.log("← CA açık anahtarı istendi", "recv")
                        send_msg(conn, {"type": "CA_PUBKEY", "public_key": pub_to_pem(self.pub),
                                        "ca_name": self.name})
                        self.log("→ PU_CA gönderildi", "send")
                    elif msg["type"] == "CERT_REQUEST":
                        node = self.node_of(msg["subject_id"])
                        if node:
                            self.anim(node, "CA", f"ID_{node} ‖ PU_{node}")
                        try:
                            cert = self.issue(msg, addr[0])
                        except SecurityError as e:
                            self.log(f"✗ {e.title}", "err")
                            send_msg(conn, {"type": "CERT_DENIED",
                                            "reason": f"{e.title}. {e.hint}"})
                            continue
                        send_msg(conn, {"type": "CERTIFICATE", "certificate": cert})
                        self.log(f"→ Sertifika {cert['subject_id']}'e gönderildi", "send")
                        if node:
                            self.anim("CA", node, f"C_{node}")
                            self.mark(node, f"{cert['subject_id']} · #{cert['serial_number']}",
                                      GREEN)
                    else:
                        self.log(f"Bilinmeyen mesaj: {msg['type']}", "err")
        except Exception as e:
            title, hint = friendly_error(e)
            self.log(f"✗ {addr[0]}: {title}", "err")

    @staticmethod
    def node_of(subject):
        """Ağ haritasında hangi düğüm? ('1' ile biten A, '2' ile biten B, diğerleri yok)"""
        if subject.endswith("1"):
            return "A"
        if subject.endswith("2"):
            return "B"
        return None

    def approve(self, subject, pub, ip):
        """Kimlik kontrolü: CA görevlisi, istekteki parmak izini istemcinin ekranında
        yazanla karşılaştırıp onaylar. Bu istek thread'i cevap gelene kadar bekler."""
        if self.approved.get(subject) == pub_to_pem(pub):
            return
        warning = ("\n\nDİKKAT: Bu kimliğe daha önce BAŞKA bir anahtar için sertifika verildi. "
                   "İstemci yeniden başlatılmadıysa bu bir saldırı olabilir."
                   if subject in self.approved else "")
        done, answer = threading.Event(), []

        def ask():
            try:
                answer.append(messagebox.askyesno(
                    "Sertifika isteği",
                    f"'{subject}' adına sertifika isteniyor.\n\n"
                    f"İsteyen bilgisayar: {ip}\n"
                    f"Anahtar parmak izi:\n{fingerprint(pub)}\n\n"
                    f"Parmak izi, {subject} ekranında yazanla aynıysa onaylayın.{warning}\n\n"
                    "Sertifika verilsin mi?",
                    default="no", icon="warning" if warning else "question", parent=self.root))
            finally:
                done.set()
        self.log(f"? {subject} ({ip}) için onay bekleniyor · parmak izi {fingerprint(pub)}",
                 "step")
        self.ui(ask)
        done.wait()
        if not (answer and answer[0]):
            raise SecurityError("Sertifika isteği CA görevlisi tarafından reddedildi",
                                f"'{subject}' kimliği onaylanmadı.")
        self.approved[subject] = pub_to_pem(pub)

    def issue(self, req, ip):
        expect(req, "CERT_REQUEST")
        subject = str(req["subject_id"])[:64]
        self.log(f"← Sertifika isteği: Subject ID = {subject}", "recv")
        pub = verify_cert_request(req)
        self.log("✓ İstek imzalı: gönderen, gizli anahtarın sahibi", "ok")
        self.approve(subject, pub, ip)

        with self.lock:
            self.serial += 1
            serial = self.serial
        now = datetime.datetime.now(datetime.timezone.utc)
        # not_before 5 dk geriye alınır: laptopların saatleri biraz farklı olabilir
        cert = {
            "version": "v3 (basitleştirilmiş)",
            "serial_number": serial,
            "signature_algorithm": "RSA-PSS with SHA-256",
            "issuer": self.name,
            "validity": {
                "not_before": (now - datetime.timedelta(minutes=5)).isoformat(),
                "not_after": (now + datetime.timedelta(days=self.days)).isoformat(),
            },
            "subject_id": subject,
            "subject_public_key_info": {
                "algorithm_id": "RSA-2048 (e=65537)",
                "public_key": req["public_key"],
            },
        }
        # Diyagramdaki adımlar: imzasız sertifika -> H (hash) -> E (PR_CA ile) -> imza
        tbs = cert_tbs(cert)
        self.log(f"[H] İmzasız sertifikanın SHA-256 özeti: {short_hex(sha256(tbs))}", "step")
        cert["ca_signature"] = b64e(sign(self.priv, tbs))
        self.log("[E] Özet PR_CA ile imzalandı → sertifika hazır:", "ok")
        self.log(cert_summary(cert), "dim")
        self.ui(lambda: self.add_row(cert))
        return cert

    def add_row(self, cert):
        p = self.px
        self.empty.pack_forget()
        node = self.node_of(cert["subject_id"])
        row = tk.Frame(self.list_box, bg=SURFACE, cursor="hand2")
        row.pack(fill="x", pady=p(3))
        inner = tk.Frame(row, bg=SURFACE)
        inner.pack(fill="x", padx=p(6), pady=p(5))
        initials = {"A": "C1", "B": "C2"}.get(node, cert["subject_id"][:2].upper())
        self.avatar(inner, initials, NODE_COLORS.get(node, MUTED), 32).pack(side="left")
        t = tk.Frame(inner, bg=SURFACE)
        t.pack(side="left", padx=p(10))
        self.label(t, cert["subject_id"], 10, True).pack(anchor="w")
        self.label(t, f"Seri #{cert['serial_number']} · {cert['validity']['not_after'][:10]} "
                      f"tarihine kadar", 8, fg=MUTED).pack(anchor="w")
        self.label(inner, "geçerli", 8, True, GREEN, tint(GREEN, 0.88), padx=p(8),
                   pady=p(2)).pack(side="right")

        def paint(bg):
            for w in [row, inner, t] + list(inner.winfo_children()) + list(t.winfo_children()):
                if w.cget("bg") in (SURFACE, SUBTLE):
                    w.config(bg=bg)

        for w in [row, inner, t] + list(inner.winfo_children()) + list(t.winfo_children()):
            w.bind("<Button-1>", lambda e, c=cert: self.show_cert(c))
            w.bind("<Enter>", lambda e: paint(SUBTLE))
            w.bind("<Leave>", lambda e: paint(SURFACE))

    def show_cert(self, cert):
        """Verilen sertifikanın tüm alanları (basitleştirilmiş X.509)."""
        from common import cert_tbs
        pem = cert["subject_public_key_info"]["public_key"]
        key_b64 = "".join(l for l in pem.splitlines() if "-----" not in l)
        detail_window(self, f"Sertifika #{cert['serial_number']}",
                      f"{cert['subject_id']} adına · basitleştirilmiş X.509", [
                          ("Version", cert["version"], False),
                          ("Serial Number", str(cert["serial_number"]), False),
                          ("Signature Algorithm", cert["signature_algorithm"], False),
                          ("Issuer (CA)", cert["issuer"], False),
                          ("Validity", cert["validity"]["not_before"][:19].replace("T", " ")
                           + "  →  " + cert["validity"]["not_after"][:19].replace("T", " ")
                           + " (UTC)", False),
                          ("Subject ID", cert["subject_id"], False),
                          ("Algorithm ID", cert["subject_public_key_info"]["algorithm_id"],
                           False),
                          ("Public Key", key_b64, True),
                          ("İmzasız sertifika özeti", sha256(cert_tbs(cert)).hex(), True),
                          ("CA Digital Signature", b64d(cert["ca_signature"]).hex(), True),
                      ],
                      note="CA, imzasız sertifikanın SHA-256 özetini kendi gizli anahtarı "
                           "PR_CA ile imzaladı. İstemciler bu imzayı CA'nın açık anahtarı "
                           "PU_CA ile doğrular. Sertifikadaki tek bir harf değişirse özet "
                           "değişir, imza tutmaz ve sertifika reddedilir.")


if __name__ == "__main__":
    CAApp().run()
