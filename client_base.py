"""
Sertifika Otoritesi ile Şifreli Mesajlaşma
client_base.py : Client 1 ve Client 2'nin ortak kısmı

Ekran yapısı (mesajlaşma uygulaması gibi):
  ┌──────────── üst çubuk: avatar, isim, durum, [Güvenlik paneli] ────────────┐
  │  BAĞLANMA EKRANI  ──(bağlantı kurulunca)──>  SOHBET EKRANI │ GÜVENLİK PANELİ│
  │  ayarlar, [Bağlan], adımlar, hata kutusu        balonlar    │ ağ haritası    │
  │                                                              │ protokol akışı │
  │                                                              │ sertifikalar   │
  └─────────────────────────────────────────────────────────────────────────────┘

Ortak kriptografik işler:
  - RSA anahtar çifti üretme
  - CA'dan sertifika alma ve doğrulama, karşı tarafın sertifikasını doğrulama
  - Protokol bitince Ks (AES-256-GCM) ile şifreli mesajlaşma
"""

import datetime
import socket
import threading
import tkinter as tk

from common import (SecurityError, aes_decrypt, aes_encrypt, b64d, b64e, cert_summary, direction,
                    expect, fingerprint, friendly_error, generate_rsa, make_cert_request,
                    pem_to_pub, pub_to_pem, recv_msg,
                    send_msg, sha256, short_hex, verify_certificate)
from gui import (AMBER, BG, BORDER, FAINT, FONT, GREEN, MUTED, NODE_COLORS, RED, SUBTLE,
                 SURFACE, TEXT, Banner, ChatView, LogView, NetworkMap, StepList, Ui,
                 detail_window, tint)


class ClientApp(Ui):
    def __init__(self, *, title, subtitle, initials, accent, slot, me, fields, connect_text):
        super().__init__(title, accent, slot)
        self.me = me                                 # ağ haritasındaki düğümüm: "A" ya da "B"
        self.peer_node = "B" if me == "A" else "A"
        self.initials = initials
        self.priv = self.pub = None
        self.cert = self.ca_pub = self.peer_cert = None
        self.peer_pub = None
        self.Km = self.Ks = None
        self.sock = None
        self.send_lock = threading.Lock()            # iki thread aynı anda yazmasın
        self.msg_no = {}                             # gönderilen mesaj id -> balon no
        self.seen_ivs = set()                        # replay koruması: görülen IV'ler
        self.where = ""                              # hata mesajı için: o an ne yapılıyordu

        right = self.header(initials, title, subtitle)
        self.panel_btn = self.button(right, "Güvenlik paneli", self.toggle_panel, "secondary",
                                     small=True)
        self.panel_btn.pack(side="right", padx=(0, self.px(10)))

        # sohbet | panel arası sürüklenebilir ayraç (paneli fareyle genişletebilirsin)
        self.paned = tk.PanedWindow(self.root, orient="horizontal", bg=BORDER, bd=0,
                                    sashwidth=self.px(6), sashrelief="flat", showhandle=False)
        self.paned.pack(fill="both", expand=True)
        self.stage = tk.Frame(self.paned, bg=BG)
        self.panel = tk.Frame(self.paned, bg=SURFACE)
        self.paned.add(self.stage, stretch="always", minsize=self.px(470))
        self.paned.add(self.panel, stretch="never", minsize=self.px(380), width=self.px(600))

        self.build_panel()
        self.build_connect(fields, connect_text)
        self.build_chat()
        self.show("connect")

    # ================================================================ EKRANLAR
    def show(self, view):
        for v in (self.connect_view, self.chat_view):
            v.pack_forget()
        (self.connect_view if view == "connect" else self.chat_view).pack(fill="both",
                                                                         expand=True)

    def toggle_panel(self):
        if str(self.panel) in [str(w) for w in self.paned.panes()]:
            self.paned.forget(self.panel)
        else:
            self.paned.add(self.panel, stretch="never", minsize=self.px(380),
                           width=self.px(600))

    # ---------------------------------------------------------------- bağlanma ekranı
    def build_connect(self, fields, connect_text):
        p = self.px
        self.connect_view = tk.Frame(self.stage, bg=BG)
        card = tk.Frame(self.connect_view, bg=SURFACE, highlightthickness=1,
                        highlightbackground=BORDER)
        card.pack(pady=p(22), padx=p(22))
        inner = tk.Frame(card, bg=SURFACE)
        inner.pack(padx=p(28), pady=p(22))

        top = tk.Frame(inner, bg=SURFACE)
        top.pack(fill="x")
        self.avatar(top, self.initials, self.accent, 52).pack(side="left")
        t = tk.Frame(top, bg=SURFACE)
        t.pack(side="left", padx=p(14))
        self.label(t, "Güvenli bağlantı", 14, True, mono=True).pack(anchor="w")
        self.label(t, "[ RSA-2048 · X.509 · AES-256-GCM ]", 8, fg=self.accent, mono=True).pack(anchor="w")
        self.label(t, "CA sertifikası + anahtar değişimi ile uçtan uca şifreleme", 9,
                   fg=MUTED).pack(anchor="w")

        form = tk.Frame(inner, bg=SURFACE)
        form.pack(fill="x", pady=(p(18), p(4)))
        for r, row in enumerate(fields):
            for c, (key, label, default, width) in enumerate(row):
                self.label(form, label, 9, fg=MUTED).grid(
                    row=r, column=c * 2, sticky="w", pady=p(4),
                    padx=(0 if c == 0 else p(14), p(8)))
                e = self.entry(form, default, width)
                e.grid(row=r, column=c * 2 + 1, sticky="we", pady=p(4), ipady=p(4),
                       columnspan=3 if len(row) == 1 else 1)
                self.fields[key] = e
        form.columnconfigure(1, weight=1)

        self.connect_btn = self.button(inner, connect_text, self.on_connect)
        self.connect_btn.pack(fill="x", pady=(p(12), 0))
        self.banner = Banner(self, inner)

        tk.Frame(inner, bg=BORDER, height=1).pack(fill="x", pady=(p(16), p(10)))
        self.label(inner, "// Bağlantı adımları", 9, True, MUTED, mono=True).pack(anchor="w",
                                                                   pady=(0, p(4)))
        self.steps = StepList(self, inner, [
            ("keys", "RSA anahtar çifti"),
            ("cert", "CA'dan sertifika"),
            ("p1", "Aşama 1 · Sertifika değişimi"),
            ("p2", "Aşama 2 · Ana anahtar Km"),
            ("p3", "Aşama 3 · Oturum anahtarı Ks"),
        ])
        self.tamper = tk.BooleanVar(value=False)
        tk.Checkbutton(inner, text="Test: karşı tarafa sahte (değiştirilmiş) sertifika gönder",
                       variable=self.tamper, bg=SURFACE, fg=MUTED, selectcolor="#060b15",
                       activebackground=SURFACE, font=(FONT, 9), highlightthickness=0,
                       bd=0).pack(anchor="w", pady=(p(12), 0))

    # ---------------------------------------------------------------- sohbet ekranı
    def build_chat(self):
        p = self.px
        self.chat_view = tk.Frame(self.stage, bg=BG)
        hdr = tk.Frame(self.chat_view, bg=SURFACE)
        hdr.pack(fill="x")
        tk.Frame(self.chat_view, bg=BORDER, height=1).pack(fill="x")
        inner = tk.Frame(hdr, bg=SURFACE)
        inner.pack(fill="x", padx=p(16), pady=p(8))
        peer_init = "C2" if self.me == "A" else "C1"
        self.avatar(inner, peer_init, NODE_COLORS[self.peer_node], 36).pack(side="left")
        t = tk.Frame(inner, bg=SURFACE)
        t.pack(side="left", padx=p(10))
        self.chat_name = self.label(t, "", 11, True)
        self.chat_name.pack(anchor="w")
        self.chat_sub = self.label(t, "🔒 Uçtan uca şifreli · AES-256-GCM", 9, fg=GREEN)
        self.chat_sub.pack(anchor="w")
        self.reconnect_btn = self.button(inner, "Yeniden bağlan", self.reconnect, "secondary",
                                         small=True)

        bar = tk.Frame(self.chat_view, bg=SURFACE)
        bar.pack(fill="x", side="bottom")
        tk.Frame(self.chat_view, bg=BORDER, height=1).pack(fill="x", side="bottom")
        self.msgs = ChatView(self, self.chat_view, self.show_message_detail)
        binner = tk.Frame(bar, bg=SURFACE)
        binner.pack(fill="x", padx=p(14), pady=p(10))
        self.chat = tk.Entry(binner, bg="#060b15", fg=TEXT, insertbackground=self.accent, relief="flat",
                             font=(FONT, 12), highlightthickness=1, highlightbackground=BORDER,
                             highlightcolor=self.accent, disabledbackground=SUBTLE)
        self.chat.pack(side="left", fill="x", expand=True, ipady=p(7))
        self.chat.bind("<Return>", lambda e: self.send_chat())
        self.send_btn = self.button(binner, "Gönder", self.send_chat)
        self.send_btn.pack(side="left", padx=(p(10), 0))
        self.set_chat_enabled(False)

    def set_chat_enabled(self, on):
        self.chat.config(state="normal" if on else "disabled")
        self.set_enabled(self.send_btn, on)
        if on:
            self.chat.focus_set()

    def add_message(self, text, out, cipher):
        """Balon ekler; balon numarasını döner (✓✓ işaretini güncellemek için)."""
        info = {"text": text, "out": out, "cipher": cipher,
                "time": datetime.datetime.now().strftime("%H:%M:%S"),
                "ks": sha256(self.Ks).hex()[:10] if self.Ks else "—"}
        return self.msgs.message(text, out, self.accent, info)

    def system_message(self, text, color=MUTED):
        self.msgs.pill(text, color, tint(color, 0.85) if color != MUTED else "#121c30")

    def show_message_detail(self, info):
        """Balona tıklayınca: bu mesaj ağda nasıl gitti?"""
        ct = info["cipher"]
        iv, body, tag = ct[:12], ct[12:-16], ct[-16:]
        who = "Gönderen: ben → " + self.v("peer") if info["out"] else \
            "Gönderen: " + self.v("peer") + " → ben"
        detail_window(self, "Mesaj ayrıntıları", who + " · " + info["time"], [
            ("Mesaj (düz metin)", info["text"], False),
            ("Algoritma", "AES-256-GCM (kimlik doğrulamalı şifreleme)", False),
            ("Anahtar", f"Ks · parmak izi {info['ks']}", True),
            ("IV / nonce (12 bayt)", iv.hex(), True),
            ("Şifreli metin", f"{body.hex()}  ({len(body)} bayt)", True),
            ("GCM etiketi (16 bayt)", tag.hex(), True),
            ("Ağda giden toplam", f"{len(ct)} bayt = IV + şifreli metin + etiket", False),
        ], note="Ağı dinleyen biri sadece IV, şifreli metin ve etiketi görür. Ks'yi bilmeden "
                "içeriği okuyamaz. Etiket sayesinde mesajın tek bir biti bile değiştirilirse "
                "çözme başarısız olur ve sahte mesaj reddedilir. IV her mesajda yeniden "
                "rastgele üretildiği için aynı metin iki kez gönderilse bile şifreli hâli farklı "
                "olur.")

    # ---------------------------------------------------------------- güvenlik paneli
    def build_panel(self):
        p = self.px
        head = tk.Frame(self.panel, bg=SURFACE)
        head.pack(fill="x", padx=p(16), pady=(p(14), p(6)))
        self.label(head, "// Güvenlik ayrıntıları", 12, True, mono=True).pack(anchor="w")
        self.label(head, "Bağlantının arka planında olanlar", 9, fg=MUTED).pack(anchor="w")

        tabs = tk.Frame(self.panel, bg=SUBTLE, highlightthickness=1, highlightbackground=BORDER)
        tabs.pack(fill="x", padx=p(16), pady=(p(6), p(10)))
        self.tab_frames, self.tab_btns = {}, {}
        for key, text in (("proto", "Protokol"), ("certs", "Sertifikalar ve anahtarlar")):
            b = tk.Button(tabs, text=text, relief="flat", bd=0, cursor="hand2",
                          font=(FONT, 10), pady=p(6), command=lambda k=key: self.select_tab(k))
            b.pack(side="left", fill="x", expand=True, padx=p(2), pady=p(2))
            self.tab_btns[key] = b
            self.tab_frames[key] = tk.Frame(self.panel, bg=SURFACE)

        f = self.tab_frames["proto"]
        self.net = NetworkMap(self, f, self.me)
        lh = tk.Frame(f, bg=SURFACE)
        lh.pack(fill="x", padx=p(16), pady=(p(10), p(4)))
        self.label(lh, "root@" + self.initials.lower() + ":~$ protokol_akisi", 10, True, self.accent, mono=True).pack(side="left")
        self.button(lh, "Temizle", lambda: self.logview.clear(), "ghost", small=True).pack(
            side="right")
        lf = tk.Frame(f, bg=SURFACE)
        lf.pack(fill="both", expand=True, padx=(p(14), p(4)), pady=(0, p(10)))
        self.logview = LogView(self, lf)

        f = self.tab_frames["certs"]
        self.my_card = CertCard(self, f, "Benim sertifikam")
        self.peer_card = CertCard(self, f, "Karşı tarafın sertifikası")
        self.keys_card = KeyCard(self, f)
        self.select_tab("proto")

    def select_tab(self, key):
        for k, fr in self.tab_frames.items():
            fr.pack_forget()
            on = k == key
            self.tab_btns[k].config(bg=SURFACE if on else SUBTLE, fg=TEXT if on else MUTED,
                                    activebackground=SURFACE,
                                    font=(FONT, 10, "bold" if on else "normal"))
        self.tab_frames[key].pack(fill="both", expand=True)

    # ================================================================ AKIŞ KONTROLÜ
    def on_connect(self):
        """Bağlan butonu: ayarları al, butonu kilitle, akışı arka planda çalıştır."""
        self.snapshot()
        self.banner.hide()
        self.set_enabled(self.connect_btn, False, "Bağlanıyor…")

        def worker():
            try:
                self.connect_flow()          # Client1 / Client2 kendi akışını tanımlar
            except Exception as e:
                self.fail(e)
        threading.Thread(target=worker, daemon=True).start()

    def fail(self, e, retry_text="Tekrar dene"):
        """Hatayı anlaşılır şekilde göster: kutu + log + adım işareti + durum."""
        title, hint = friendly_error(e, self.where)
        self.log(f"✗ {title}", "err")
        if hint:
            self.log(f"  {hint}", "dim")
        if self.active_step:
            self.set_step(self.active_step, "error")
        self.set_status("Bağlantı kurulamadı", RED)
        self.ui(lambda: (self.show("connect"), self.banner.show("error", title, hint),
                         self.set_enabled(self.connect_btn, True, retry_text)))

    def reconnect(self):
        self.reconnect_btn.pack_forget()
        self.show("connect")
        self.on_connect()

    # ================================================================ 1) ANAHTAR
    def gen_keys(self):
        self.set_step("keys", "active")
        self.phase("RSA anahtar çifti")
        self.priv = generate_rsa(2048)
        self.pub = self.priv.public_key()
        n = self.pub.public_numbers()
        self.log(f"PU = (e={n.e}, n={str(n.n)[:40]}...)")
        self.log("PR = (d, n) bu bilgisayardan hiç çıkmaz", "dim")
        self.log(f"✓ Açık anahtar parmak izi: {fingerprint(self.pub)}", "ok")
        self.set_step("keys", "done", fingerprint(self.pub)[:9])

    # ================================================================ 2) SERTİFİKA
    def get_cert(self):
        self.set_step("cert", "active")
        my_id = self.v("id")
        self.where = "ca"
        addr = (self.v("ca_ip"), int(self.v("ca_port")))
        self.phase(f"CA'dan sertifika ({addr[0]}:{addr[1]})")
        with socket.create_connection(addr, timeout=8) as s:
            send_msg(s, {"type": "GET_CA_PUBKEY"})
            self.anim(self.me, "CA", "PU_CA ?")
            m = expect(recv_msg(s), "CA_PUBKEY")
            self.anim("CA", self.me, "PU_CA")
            self.ca_pub = pem_to_pub(m["public_key"])
            self.mark("CA", "çevrimiçi", GREEN)
            self.log(f"← PU_CA alındı ({m['ca_name']})", "recv")
            self.log(f"  CA parmak izi: {fingerprint(self.ca_pub)} (CA ekranındakiyle aynı olmalı)",
                     "dim")
            send_msg(s, make_cert_request(self.priv, my_id))
            self.log(f"→ Sertifika isteği: (ID = {my_id}, PU), PR ile imzalı", "send")
            self.log("  CA görevlisinin onayı bekleniyor (CA penceresindeki parmak izi "
                     "yukarıdakiyle aynı olmalı)", "dim")
            s.settimeout(180)   # onayı bir insan verir, 8 saniye yetmez
            self.anim(self.me, "CA", f"ID_{self.me} ‖ PU_{self.me}")
            cert = expect(recv_msg(s), "CERTIFICATE")["certificate"]
            self.anim("CA", self.me, f"C_{self.me}")
        self.where = ""
        self.log("← Sertifika alındı:", "recv")
        self.log(cert_summary(cert), "dim")
        pub_in_cert = verify_certificate(cert, self.ca_pub, my_id)
        if pub_to_pem(pub_in_cert) != pub_to_pem(self.pub):
            raise SecurityError("CA'dan gelen sertifika hatalı",
                                "Sertifikadaki açık anahtar bu programınki değil.")
        self.cert = cert
        self.log("✓ CA imzası, süre, kimlik ve açık anahtar doğrulandı", "ok")
        self.set_step("cert", "done", f"#{cert['serial_number']}")
        self.mark(self.me, f"sertifika #{cert['serial_number']}", GREEN)
        self.ui(lambda: (self.my_card.show(cert, "CA imzası geçerli", GREEN),
                         self.keys_card.set("ca", fingerprint(self.ca_pub))))

    def prepare(self):
        """Bağlanmadan önce: anahtar ve sertifika yoksa (ya da ID değiştiyse) hazırla."""
        if not self.priv:
            self.gen_keys()
        if not self.cert or self.cert["subject_id"] != self.v("id"):
            self.get_cert()

    # ================================================================ PROTOKOL YARDIMCILARI
    def reset_protocol(self):
        """Yeni bağlantı denemesinden önce eski oturumun izlerini temizle."""
        self.Km = self.Ks = None
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        for k in ("p1", "p2", "p3"):
            self.set_step(k, "pending", "")
        self.mark(self.peer_node, "", MUTED)
        self.ui(lambda: (self.peer_card.clear(), self.keys_card.set("km", "—"),
                         self.keys_card.set("ks", "—"), self.set_chat_enabled(False)))

    def my_cert_to_send(self):
        if self.tamper.get():
            fake = dict(self.cert)
            fake["subject_id"] = fake["subject_id"] + "-SAHTE"
            self.log("! TEST: Sertifikadaki Subject ID değiştirildi (imza aynı kaldı)", "err")
            return fake
        return self.cert

    def check_peer_cert(self, cert):
        """Aşama 1'in sonu: karşı tarafın sertifikasını CA'nın açık anahtarıyla doğrula."""
        peer_id = self.v("peer")
        self.log("Karşı tarafın sertifikası:", "recv")
        self.log(cert_summary(cert), "dim")
        try:
            self.peer_pub = verify_certificate(cert, self.ca_pub, peer_id)
        except SecurityError as e:
            self.ui(lambda: self.peer_card.show(cert, "REDDEDİLDİ", RED))
            self.mark(self.peer_node, "sertifika reddedildi", RED)
            raise e
        self.peer_cert = cert
        self.log("✓ D(PU_CA, imza) = H(sertifika) → imza geçerli", "ok")
        self.log(f"✓ Süre geçerli, kimlik {peer_id} → açık anahtarına güvenilebilir", "ok")
        self.set_step("p1", "done", f"{peer_id} ✓")
        self.mark(self.peer_node, "sertifika doğrulandı", GREEN)
        self.ui(lambda: self.peer_card.show(cert, "CA imzası geçerli", GREEN))
        return self.peer_pub

    def finish(self, sock):
        """Protokol bitti: sohbet ekranına geç ve gelen mesajları dinle."""
        km, ks = sha256(self.Km).hex()[:10], sha256(self.Ks).hex()[:10]
        self.phase("Güvenli kanal kuruldu ✓")
        self.log(f"Km parmak izi: {km}   Ks parmak izi: {ks}", "ok")
        self.log("İki tarafta parmak izleri aynı olmalı (anahtarın kendisi gösterilmez).", "dim")
        self.set_status("Uçtan uca şifreli", GREEN)
        self.mark(self.me, "Ks hazır · güvenli", GREEN)
        self.mark(self.peer_node, "Ks hazır · güvenli", GREEN)
        self.sock = sock
        peer = self.v("peer")

        def go():
            self.keys_card.set("km", km)
            self.keys_card.set("ks", ks)
            self.chat_name.config(text=peer)
            self.chat_sub.config(text="🔒 Uçtan uca şifreli · AES-256-GCM", fg=GREEN)
            self.reconnect_btn.pack_forget()
            self.show("chat")
            self.system_message(f"Güvenli oturum kuruldu · Ks {ks}", GREEN)
            self.set_chat_enabled(True)
        self.ui(go)
        threading.Thread(target=self.chat_loop, args=(sock,), daemon=True).start()

    # ================================================================ SOHBET
    def send_chat(self):
        text = self.chat.get().strip()
        if not text or not self.sock:
            return
        self.chat.delete(0, "end")
        # her mesajda yeni rastgele IV; mesajın yönü de GCM etiketiyle korunur
        ct = aes_encrypt(self.Ks, text.encode(), direction("CHAT", self.me))
        n = self.add_message(text, True, ct)
        mid = b64e(ct[:8])                          # mesaj kimliği (✓✓ için)
        self.msg_no[mid] = n
        try:
            with self.send_lock:
                send_msg(self.sock, {"type": "CHAT", "data": b64e(ct)})
        except OSError:
            self.system_message("Mesaj gönderilemedi: bağlantı yok", RED)
            return
        self.anim(self.me, self.peer_node, "E(Ks, mesaj)", wait=False)
        self.log(f"→ Mesaj: \"{text}\"", "send")
        self.log(f"  ağa giden şifreli veri: {short_hex(ct, 20)}", "dim")

    def chat_loop(self, sock):
        self.seen_ivs = set()
        try:
            while True:
                m = recv_msg(sock)
                if m["type"] == "ACK":   # karşı taraf mesajımı aldı ve çözebildi
                    try:
                        mid = aes_decrypt(self.Ks, b64d(m["data"]),
                                          direction("ACK", self.peer_node)).decode()
                    except Exception:
                        continue         # sahte onay: ✓✓ gösterme
                    n = self.msg_no.pop(mid, None)
                    if n:
                        self.ui(lambda n=n: self.msgs.delivered(n))
                    continue
                m = expect(m, "CHAT")
                ct = b64d(m["data"])
                # 1) Replay koruması: aynı IV ile gelen mesaj daha önce kabul edildiyse,
                #    biri ağdan kopyalayıp tekrar göndermiştir.
                if ct[:12] in self.seen_ivs:
                    self.reject_message("Tekrar gönderilmiş (replay) mesaj reddedildi",
                                        "Bu şifreli mesaj daha önce alınmıştı; biri ağdan "
                                        "kopyalayıp yeniden göndermiş.", ct)
                    continue
                # 2) Bütünlük: GCM etiketi tutmazsa mesaj yolda değiştirilmiştir ya da
                #    karşı taraftan değil, bize geri yansıtılan kendi mesajımızdır.
                try:
                    text = aes_decrypt(self.Ks, ct,
                                       direction("CHAT", self.peer_node)).decode()
                except Exception:
                    self.reject_message("Değiştirilmiş mesaj reddedildi",
                                        "GCM doğrulama etiketi tutmadı: mesaj yolda "
                                        "değiştirilmiş ya da karşı taraftan gelmiyor.", ct)
                    continue
                self.seen_ivs.add(ct[:12])
                with self.send_lock:
                    # Onay da Ks ile şifrelenir; saldırgan sahte ✓✓ üretemez
                    ack = aes_encrypt(self.Ks, b64e(ct[:8]).encode(), direction("ACK", self.me))
                    send_msg(sock, {"type": "ACK", "data": b64e(ack)})
                self.anim(self.peer_node, self.me, "E(Ks, mesaj)", wait=False)
                self.log(f"← ağdan gelen şifreli veri: {short_hex(ct, 20)}", "recv")
                self.log(f"  Ks ile çözüldü: \"{text}\"", "dim")
                self.ui(lambda t=text, c=ct: self.add_message(t, False, c))
        except Exception:
            if sock is self.sock:  # yeni bir oturum başlamadıysa
                self.sock = None
                self.set_status("Bağlantı yok", MUTED)
                self.mark(self.peer_node, "bağlantı kapandı", MUTED)
                self.ui(lambda: (self.set_chat_enabled(False),
                                 self.chat_sub.config(text="Bağlantı kapandı", fg=MUTED)))
                self.on_disconnected()

    def reject_message(self, title, why, ct):
        """Sahte / değiştirilmiş / tekrar gönderilmiş mesaj: gösterme, uyar, sohbete devam et."""
        self.anim(self.peer_node, self.me, "E(Ks, ?) ✕", wait=False)
        self.log(f"✗ {title}", "err")
        self.log(f"  {why} Gelen veri: {short_hex(ct, 16)}", "dim")
        self.ui(lambda: self.system_message(f"⚠ {title}", RED))

    def on_disconnected(self):
        """Alt sınıf ezer (Client 1: yeniden bağlan butonu, Client 2: beklemeye devam)."""


# ================================================================ PANEL KARTLARI
class CertCard:
    """Sertifikayı kimlik kartı gibi gösterir."""

    def __init__(self, ui, parent, title):
        self.ui = ui
        p = ui.px
        self.f = tk.Frame(parent, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        self.f.pack(fill="x", padx=p(16), pady=(0, p(10)))
        head = tk.Frame(self.f, bg=SURFACE)
        head.pack(fill="x", padx=p(12), pady=(p(10), p(4)))
        ui.label(head, title, 10, True).pack(side="left")
        self.badge = ui.label(head, "", 8, True, padx=p(8), pady=p(2))
        self.badge.pack(side="right")
        self.body = tk.Frame(self.f, bg=SURFACE)
        self.body.pack(fill="x", padx=p(12), pady=(0, p(10)))
        self.clear()

    def clear(self):
        for w in self.body.winfo_children():
            w.destroy()
        self.badge.config(text="", bg=SURFACE)
        self.ui.label(self.body, "Henüz yok", 9, fg=FAINT).pack(anchor="w")

    def show(self, cert, status, color):
        for w in self.body.winfo_children():
            w.destroy()
        self.badge.config(text=status, fg=color, bg=tint(color, 0.88))
        pub = pem_to_pub(cert["subject_public_key_info"]["public_key"])
        rows = [
            ("Seri No", str(cert["serial_number"])),
            ("Subject ID", cert["subject_id"]),
            ("Issuer", cert["issuer"]),
            ("Algoritma", cert["subject_public_key_info"]["algorithm_id"]),
            ("Açık anahtar", fingerprint(pub)[:19] + "…"),
            ("Geçerlilik", cert["validity"]["not_before"][:10] + " → "
             + cert["validity"]["not_after"][:10]),
            ("CA imzası", b64d(cert["ca_signature"])[:8].hex() + "…"),
        ]
        for r, (k, v) in enumerate(rows):
            self.ui.label(self.body, k, 9, fg=MUTED).grid(row=r, column=0, sticky="w")
            self.ui.label(self.body, v, 9, mono=True).grid(row=r, column=1, sticky="w",
                                                           padx=(self.ui.px(10), 0))


class KeyCard:
    """CA parmak izi ve oturum anahtarlarının (Km, Ks) parmak izleri."""

    def __init__(self, ui, parent):
        p = ui.px
        f = tk.Frame(parent, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        f.pack(fill="x", padx=p(16), pady=(0, p(10)))
        ui.label(f, "Anahtarlar (parmak izi)", 10, True).pack(anchor="w", padx=p(12),
                                                               pady=(p(10), p(4)))
        body = tk.Frame(f, bg=SURFACE)
        body.pack(fill="x", padx=p(12), pady=(0, p(10)))
        self.vals = {}
        for r, (k, t) in enumerate((("ca", "CA açık anahtarı"), ("km", "Km (ana anahtar)"),
                                    ("ks", "Ks (oturum anahtarı)"))):
            ui.label(body, t, 9, fg=MUTED).grid(row=r, column=0, sticky="w")
            v = ui.label(body, "—", 9, mono=True)
            v.grid(row=r, column=1, sticky="w", padx=(p(10), 0))
            self.vals[k] = v
        ui.label(f, "İki istemcide Km ve Ks değerleri aynı olmalı.", 8, fg=FAINT).pack(
            anchor="w", padx=p(12), pady=(0, p(10)))

    def set(self, key, value):
        self.vals[key].config(text=value)
