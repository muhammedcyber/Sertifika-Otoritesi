"""
Sertifika Otoritesi ile Şifreli Mesajlaşma
saldirgan.py : ORTADAKİ ADAM (Man-in-the-Middle, MITM) SALDIRI GÖSTERİMİ

Bu program projenin zorunlu bir parçası değildir; protokolün NEDEN güvenli olduğunu
canlı göstermek için yazıldı. Client 1 ile Client 2'nin arasına girer:

    Client 1  ──►  Saldırgan (port 7000)  ──►  Client 2 (port 6000)

Gerçek hayatta saldırgan araya ARP zehirleme gibi yöntemlerle girer. Burada bunu
basitçe Client 1'deki "Client 2 IP / Port" kutularına saldırganın adresini yazarak
taklit ediyoruz. Client 1 karşısındakini Client 2 sanır.

Saldırı modları ve protokolün verdiği cevap:
  1) Pasif dinleme          : Her şeyi görür ama Ks'yi bilmediği için mesajları okuyamaz.
  2) Sahte sertifika        : Client 2'nin sertifikasına kendi anahtarını koyar ve kendisi
                              imzalar. Client 1 CA imzasını doğrular -> REDDEDER.
  3) Kendi gerçek sertifikası: CA'dan "Saldirgan" adına geçerli sertifika alır ve onu
                              gönderir. İmza geçerlidir ama kimlik "Client2" değil -> REDDEDİLİR.
  4) Mesaj değiştirme       : Şifreli sohbet mesajının bir bitini değiştirir.
                              AES-GCM etiketi tutmaz -> alıcı REDDEDER.
  5) Tekrar gönderme        : Bir şifreli mesajı kopyalayıp yeniden gönderir (replay).
                              Alıcı aynı IV'yi daha önce gördüğü için -> REDDEDER.
"""

import copy
import socket
import threading
import time
import tkinter as tk

from common import (b64d, b64e, cert_tbs, expect, fingerprint, friendly_error, generate_rsa,
                    local_ips, make_cert_request, pub_to_pem, recv_msg, send_msg, short_hex, sign)
from gui import (AMBER, BG, BORDER, FAINT, FONT, GREEN, MUTED, RED, SUBTLE, SURFACE, TEXT,
                 Banner, LogView, NetworkMap, Ui, tint)

MODES = [
    ("pasif", "1 · Pasif dinleme",
     "Trafiği sadece izler ve okumaya çalışır. Beklenen: hiçbir sohbet mesajı okunamaz."),
    ("sahte", "2 · Sahte sertifika",
     "Client 2'nin sertifikasına kendi açık anahtarını koyup kendisi imzalar. "
     "Beklenen: Client 1 'CA imzası geçersiz' der."),
    ("gercek", "3 · Kendi geçerli sertifikası",
     "CA'dan 'Saldirgan' adına gerçek bir sertifika alıp Client 2'ninkinin yerine koyar. "
     "Beklenen: Client 1 'kimlik uyuşmuyor' der."),
    ("degistir", "4 · Şifreli mesajı değiştir",
     "Protokole dokunmaz, sohbet mesajlarının şifreli hâlinde bir bit değiştirir. "
     "Beklenen: alıcı 'değiştirilmiş mesaj reddedildi' der."),
    ("replay", "5 · Mesajı tekrar gönder",
     "Bir şifreli mesajı kopyalayıp 2 sn sonra yeniden gönderir. "
     "Beklenen: alıcı 'tekrar gönderilmiş mesaj reddedildi' der."),
]

# Protokol mesajlarının saldırgan gözünden açıklaması
WHAT = {
    "CERT": "sertifika (herkese açık bilgi)",
    "KM1": "E(PU_B, [N1 || ID_A]) — PR_B olmadan okunamaz",
    "KM2": "E(PU_A, [N1 || N2]) — PR_A olmadan okunamaz",
    "KM3": "E(PU_B, N2) — PR_B olmadan okunamaz",
    "KM4": "E(PU_B, E(PR_A, Km)) — Km'yi göremez",
    "KS1": "ID_A || N1 — bu adım zaten açık gönderilir, sır içermez",
    "KS2": "E(Km, [Ks || …]) — Km'yi bilmediği için Ks'yi göremez",
    "KS3": "E(Ks, f(N2)) — Ks'yi bilmediği için okuyamaz",
    "CHAT": "E(Ks, mesaj) — Ks'yi bilmediği için okuyamaz",
    "ACK": "E(Ks, teslim onayı) — sahte onay üretemez",
}


class Attacker(Ui):
    ANIM_TIME = 0.5  # saldırgan ekranında paketler biraz daha hızlı geçer

    def __init__(self):
        super().__init__("Saldırgan (MITM)", RED, 1)
        self.header("M", "Saldırgan · Ortadaki Adam (MITM)",
                    "Client 1 ile Client 2'nin arasına girip protokolü kırmaya çalışır")
        p = self.px
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=p(16), pady=p(16))
        left = tk.Frame(body, bg=BG, width=p(430))
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        right = tk.Frame(body, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(p(16), 0))

        # ---------- ayarlar
        c = self.card(left, "Ayarlar")
        form = tk.Frame(c, bg=SURFACE)
        form.pack(fill="x")
        rows = [
            [("listen", "Dinleme portu", "7000", 7)],
            [("b_ip", "Gerçek Client 2 IP", "127.0.0.1", 14), ("b_port", "Port", "6000", 6)],
            [("ca_ip", "CA IP", "127.0.0.1", 14), ("ca_port", "Port", "5000", 6)],
        ]
        for r, row in enumerate(rows):
            for col, (key, label, default, width) in enumerate(row):
                self.label(form, label, 9, fg=MUTED).grid(
                    row=r, column=col * 2, sticky="w", pady=p(4),
                    padx=(0 if col == 0 else p(10), p(8)))
                e = self.entry(form, default, width)
                e.grid(row=r, column=col * 2 + 1, sticky="we", pady=p(4), ipady=p(3),
                       columnspan=3 if len(row) == 1 else 1)
                self.fields[key] = e
        form.columnconfigure(1, weight=1)

        # ---------- saldırı modu
        m = self.card(left, "Saldırı türü")
        self.mode = tk.StringVar(value="pasif")
        for key, title, _ in MODES:
            tk.Radiobutton(m, text=title, value=key, variable=self.mode, bg=SURFACE, fg=TEXT,
                           selectcolor="#050709", activebackground=SURFACE,
                           activeforeground=RED, font=(FONT, 10), anchor="w",
                           highlightthickness=0, bd=0,
                           command=self.show_mode).pack(fill="x", pady=p(1))
        self.mode_desc = self.label(m, "", 9, fg=MUTED, wraplength=p(380), justify="left")
        self.mode_desc.pack(fill="x", pady=(p(8), 0))
        self.start_btn = self.button(m, "Saldırıyı başlat", self.on_start)
        self.start_btn.pack(fill="x", pady=(p(12), 0))
        self.banner = Banner(self, m)
        self.show_mode()

        # ---------- harita
        mc = self.card(right, "Ağ haritası", "Client 1, saldırganı Client 2 sanıyor")
        self.net = NetworkMap(self, mc, "M", height=200)

        # ---------- sayaçlar (yan yana 4 kutu)
        row = tk.Frame(right, bg=BG)
        row.pack(fill="x", pady=(0, p(12)))
        self.counts = {}
        for i, (k, t) in enumerate((("seen", "Yakalanan paket"),
                                    ("read", "Okunabilen mesaj"),
                                    ("tamper", "Değiştirilen paket"),
                                    ("caught", "Fark edilen saldırı"))):
            box = tk.Frame(row, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
            box.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else p(8), 0))
            row.columnconfigure(i, weight=1, uniform="stat")
            v = self.label(box, "0", 16, True, mono=True)
            v.pack(anchor="w", padx=p(12), pady=(p(8), 0))
            self.label(box, t, 9, fg=MUTED).pack(anchor="w", padx=p(12), pady=(0, p(8)))
            self.counts[k] = [0, v]
        lg = self.card(right, "Yakalanan trafik", expand=True)
        self.button(lg.head, "Temizle", lambda: self.logview.clear(), "ghost", small=True).pack(
            side="right")
        self.logview = LogView(self, lg)

        self.priv = None
        self.my_cert = None
        self.active = False
        self.mode_now = "pasif"
        self.log("Saldırı türünü seçip 'Saldırıyı başlat'a basın.", "dim")
        self.log("Sonra Client 1'de 'Client 2 IP' kutusuna bu bilgisayarın IP'sini, "
                 "'Port' kutusuna 7000 yazın.", "dim")

    # ------------------------------------------------------------------ arayüz yardımcıları
    def show_mode(self):
        desc = next(d for k, _, d in MODES if k == self.mode.get())
        self.mode_desc.config(text=desc)
        # Saldırı zaten çalışıyorsa yeni tür bir sonraki Client 1 bağlantısında uygulanır
        if getattr(self, "active", False) and self.mode.get() != self.mode_now:
            title = next(t for k, t, _ in MODES if k == self.mode.get())
            self.log(f"Saldırı türü değişti → {title}. Client 1 yeniden bağlandığında "
                     f"uygulanacak.", "step")

    def count(self, key, n=1):
        def do():
            self.counts[key][0] += n
            self.counts[key][1].config(text=str(self.counts[key][0]),
                                       fg=RED if key == "read" and self.counts[key][0] else
                                       GREEN if key == "caught" and self.counts[key][0] else TEXT)
        self.ui(do)

    # ------------------------------------------------------------------ başlatma
    def on_start(self):
        self.snapshot()
        self.mode_now = self.mode.get()
        self.banner.hide()
        self.set_enabled(self.start_btn, False, "Saldırı hazırlanıyor…")

        def worker():
            try:
                self.start()
            except Exception as e:
                title, hint = friendly_error(e, "ca" if self.mode_now == "gercek" else "listen")
                self.log(f"✗ {title}", "err")
                self.set_status("Başlatılamadı", RED)
                self.ui(lambda: (self.banner.show("error", title, hint),
                                 self.set_enabled(self.start_btn, True, "Tekrar dene")))
        threading.Thread(target=worker, daemon=True).start()

    def start(self):
        mode = self.mode_now
        title = next(t for k, t, _ in MODES if k == mode)
        self.phase(f"Saldırı: {title}")

        # Saldırganın kendi RSA anahtar çifti (sahte sertifika için gerekiyor)
        self.priv = generate_rsa(2048)
        self.pub = self.priv.public_key()
        self.log(f"Saldırganın kendi anahtar çifti üretildi: {fingerprint(self.pub)[:19]}", "dim")

        if mode == "gercek":
            self.get_own_cert()

        port = int(self.v("listen"))
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(1)
        ip = local_ips()[0]
        self.set_status("Pusuda", AMBER)
        self.mark("M", f"pusuda · {ip}:{port}", AMBER)
        self.log(f"Client 1 bekleniyor → Client 1'de 'Client 2 IP' = {ip}, 'Port' = {port}",
                 "step")
        self.ui(lambda: (self.set_enabled(self.start_btn, False, "Saldırı aktif"),
                         self.banner.show("wait", f"Pusuda · {ip} : {port}",
                                          f"Client 1'de 'Client 2 IP' kutusuna {ip}, 'Port' "
                                          f"kutusuna {port} yazıp bağlanın. Saldırgan trafiği "
                                          f"gerçek Client 2'ye ({self.v('b_ip')}:"
                                          f"{self.v('b_port')}) iletecek.")))
        self.active = True
        while True:
            a, addr = srv.accept()
            # Kullanıcı tür seçimini değiştirdiyse yeni bağlantıda yeni türü uygula
            new_mode = self.mode.get()
            if new_mode != self.mode_now:
                self.mode_now = new_mode
                self.phase(f"Saldırı: {next(t for k, t, _ in MODES if k == new_mode)}")
                if new_mode == "gercek" and self.my_cert is None:
                    try:
                        self.get_own_cert()
                    except Exception as e:
                        title, hint = friendly_error(e, "ca")
                        self.log(f"✗ CA'dan sertifika alınamadı: {title}", "err")
                        a.close()
                        continue
            mode = self.mode_now
            self.phase(f"Client 1 yakalandı ({addr[0]}) — gerçek Client 2'ye bağlanılıyor")
            try:
                b = socket.create_connection((self.v("b_ip"), int(self.v("b_port"))), timeout=8)
                b.settimeout(None)
            except Exception as e:
                title, hint = friendly_error(e)
                self.log(f"✗ Gerçek Client 2'ye ulaşılamadı: {title}", "err")
                self.log("  Client 2'de 'Bağlantı beklemeye başla'ya basıldı mı?", "dim")
                a.close()
                continue
            self.mark("A", "bağlandı (beni B sanıyor)", AMBER)
            self.mark("B", "bağlandı (beni A sanıyor)", AMBER)
            self.set_status("Araya girildi", RED)
            self.ui(lambda: self.banner.show("error", "Araya girildi",
                                             "Client 1 ve Client 2 birbirleriyle konuştuklarını "
                                             "sanıyor; bütün trafik saldırgandan geçiyor."))
            self.session_over = False
            threading.Thread(target=self.relay, args=(a, b, "A", "B", mode), daemon=True).start()
            threading.Thread(target=self.relay, args=(b, a, "B", "A", mode), daemon=True).start()

    def get_own_cert(self):
        """CA'dan 'Saldirgan' adına GERÇEK, geçerli bir sertifika al."""
        self.where = "ca"
        addr = (self.v("ca_ip"), int(self.v("ca_port")))
        self.log(f"CA'dan 'Saldirgan' adına gerçek sertifika isteniyor ({addr[0]}:{addr[1]})",
                 "send")
        with socket.create_connection(addr, timeout=8) as s:
            send_msg(s, make_cert_request(self.priv, "Saldirgan"))
            self.log(f"  CA görevlisinin onayı bekleniyor · parmak izi {fingerprint(self.pub)}",
                     "dim")
            s.settimeout(180)
            self.anim("M", "CA", "ID_M ‖ PU_M")
            self.my_cert = expect(recv_msg(s), "CERTIFICATE")["certificate"]
            self.anim("CA", "M", "C_M")
        self.log(f"✓ Geçerli sertifika alındı: Seri #{self.my_cert['serial_number']}, "
                 f"Subject ID = Saldirgan (CA imzası gerçek!)", "ok")
        self.mark("CA", "saldırgana da sertifika verdi", MUTED)

    # ------------------------------------------------------------------ aktarma (relay)
    def relay(self, src, dst, s_node, d_node, mode):
        """src'den gelen her mesajı yakala, incele, (moda göre değiştir) ve dst'ye ilet."""
        try:
            while True:
                m = recv_msg(src)
                t = m.get("type")
                self.count("seen")
                self.anim(s_node, "M", t)
                self.inspect(m, s_node, d_node)

                if t == "CERT" and s_node == "B" and mode in ("sahte", "gercek"):
                    m = self.swap_cert(m, mode)
                if t == "CHAT" and mode == "degistir":
                    m = self.tamper(m)

                changed = m.pop("_x", None)   # iç işaret: karşı tarafa gönderilmez
                send_msg(dst, m)
                self.anim("M", d_node, t + (" ✎" if changed else ""), wait=False)

                if t == "CHAT" and mode == "replay":
                    threading.Thread(target=self.replay, args=(dict(m), dst, d_node),
                                     daemon=True).start()
        except Exception:
            pass
        finally:
            # shutdown: karşı tarafa hemen "bağlantı bitti" (FIN) gönderir ve diğer
            # thread'in beklemekte olduğu recv'yi de uyandırır; sadece close() yetmez.
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
            self.session_end(s_node)

    def inspect(self, m, s_node, d_node):
        """Saldırganın gördüğünü log'a yaz: neyi okuyabiliyor, neyi okuyamıyor?"""
        t = m.get("type")
        self.log(f"{s_node} → {d_node} : {t}  ·  {WHAT.get(t, '')}", "recv")
        if t == "CERT":
            c = m["certificate"]
            self.log(f"    Subject ID = {c['subject_id']}, seri #{c['serial_number']} "
                     f"(sertifika gizli değildir, okunabilir)", "dim")
        elif t == "KS1":
            self.log(f"    ID_A = {m['id']}, N1 = {b64d(m['n1']).hex()} (açık ama işe yaramaz: "
                     f"Km olmadan f(N1) üretilemez)", "dim")
        elif "data" in m:
            raw = b64d(m["data"])
            self.log(f"    gördüğü: {short_hex(raw, 18)}", "dim")
            if t == "CHAT":
                self.log("    ✗ Düz metne çevrilemedi: Ks bilinmiyor", "err")

    def swap_cert(self, m, mode):
        """Client 2'nin sertifikasını saldırganın sertifikasıyla değiştir."""
        real = m["certificate"]
        if mode == "sahte":
            fake = copy.deepcopy(real)
            fake["subject_public_key_info"]["public_key"] = pub_to_pem(self.pub)
            fake["issuer"] = real["issuer"]                   # CA'yı taklit ediyor
            fake["ca_signature"] = b64e(sign(self.priv, cert_tbs(fake)))  # ama kendi imzası!
            self.log("✎ SALDIRI: C_B içine saldırganın açık anahtarı kondu ve saldırgan "
                     "kendisi imzaladı (CA'nın gizli anahtarı onda yok).", "step")
            m = {"type": "CERT", "certificate": fake, "_x": 1}
        else:
            self.log("✎ SALDIRI: C_B yerine saldırganın CA'dan aldığı GERÇEK sertifika "
                     "gönderildi (Subject ID = Saldirgan).", "step")
            m = {"type": "CERT", "certificate": self.my_cert, "_x": 1}
        self.count("tamper")
        self.mark("M", "sertifikayı değiştirdi", RED)
        self.expect_catch = "cert"
        return m

    def tamper(self, m):
        """Şifreli sohbet mesajının ortasında 1 bit değiştir."""
        raw = bytearray(b64d(m["data"]))
        i = min(len(raw) - 17, 14)          # IV'den sonra, şifreli metnin içinde bir bayt
        raw[i] ^= 0x01
        self.log(f"✎ SALDIRI: şifreli mesajın {i}. baytı değiştirildi "
                 f"({short_hex(bytes(raw), 12)})", "step")
        self.count("tamper")
        self.count("caught")   # GCM her değişikliği yakalar (alıcı ekranında görünür)
        self.mark("M", "mesajı değiştirdi", RED)
        return {"type": "CHAT", "data": b64e(bytes(raw)), "_x": 1}

    def replay(self, m, dst, d_node):
        """Aynı şifreli mesajı 2 sn sonra yeniden gönder."""
        time.sleep(2)
        try:
            send_msg(dst, m)
        except OSError:
            return
        self.anim("M", d_node, "CHAT (kopya)", wait=False)
        self.log("✎ SALDIRI: aynı şifreli mesaj kopyalanıp tekrar gönderildi (replay).", "step")
        self.count("tamper")
        self.count("caught")   # alıcı aynı IV'yi tanıyıp reddeder
        self.mark("M", "mesajı tekrar gönderdi", RED)

    def session_end(self, s_node):
        if getattr(self, "session_over", True):
            return
        self.session_over = True
        mode = self.mode_now
        self.phase("Bağlantı kapandı — saldırı sonucu")
        if mode in ("sahte", "gercek"):
            self.count("caught")
            why = ("CA imzası doğrulanamadı: saldırganın elinde CA'nın gizli anahtarı yok."
                   if mode == "sahte" else
                   "İmza geçerliydi ama sertifikadaki kimlik 'Saldirgan', beklenen 'Client2'.")
            self.log("✓ Client 1 değiştirilmiş sertifikayı reddetti ve bağlantıyı kesti.", "ok")
            self.log(f"  {why}", "dim")
            self.ui(lambda: self.banner.show("ok", "Saldırı başarısız: sertifika reddedildi", why))
        else:
            read = self.counts["read"][0]
            self.log(f"✓ Okunabilen sohbet mesajı: {read}. Saldırgan hiçbir mesajı çözemedi.",
                     "ok")
            if mode == "pasif":
                msg = "Bütün trafik görüldü ama Ks bilinmediği için hiçbir mesaj okunamadı."
            elif mode == "degistir":
                msg = "Değiştirilen her mesaj alıcıda GCM etiketi sayesinde reddedildi."
            else:
                msg = "Tekrar gönderilen her mesaj alıcıda IV kontrolü sayesinde reddedildi."
            self.ui(lambda: self.banner.show("ok", "Saldırı başarısız", msg))
        self.set_status("Saldırı başarısız", GREEN)
        self.mark("A", "bağlantı kapandı", MUTED)
        self.mark("B", "bağlantı kapandı", MUTED)
        self.mark("M", "pusuda (yeni bağlantı bekleniyor)", AMBER)


if __name__ == "__main__":
    Attacker().run()
