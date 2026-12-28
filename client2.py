"""
Sertifika Otoritesi ile Şifreli Mesajlaşma
client2.py : CLIENT 2 = RESPONDER (B)  ->  3. laptop

"Bağlantı beklemeye başla" butonuna basınca:
  Hazırlık: RSA anahtar çifti üret, CA'dan sertifika al, porttan dinlemeye başla
Client 1 bağlanınca:
  Aşama 1 : C_A al ve doğrula, C_B gönder
  Aşama 2 : Km  (1) ← E(PUb,[N1||IDA])  (2) E(PUa,[N1||N2])  (3) ← E(PUb,N2)  (4) ← E(PUb,E(PRa,Km))
  Aşama 3 : Ks  (1) ← IDA||N1  (2) E(Km,[Ks||IDA||IDB||f(N1)||N2])  (3) ← E(Ks,f(N2))
Sonra Ks ile şifreli sohbet ekranı açılır. Bağlantı başarısız olursa beklemeye devam eder.
"""

import json
import socket

from client_base import ClientApp
from common import (SecurityError, aes_decrypt, aes_encrypt, close_now, b64d, b64e, expect, f,
                    friendly_error, local_ips, new_nonce, recv_msg, rsa_decrypt, rsa_encrypt,
                    rsa_public_decrypt, send_msg, sha256)
from gui import AMBER, GREEN, RED, TEAL


class Client2(ClientApp):
    def __init__(self):
        super().__init__(
            title="Client 2", subtitle="Responder (B) · bağlantı bekleyen taraf", initials="C2",
            accent=TEAL, slot=2, me="B", connect_text="Bağlantı beklemeye başla",
            fields=[
                [("id", "Benim ID", "Client2", 12), ("peer", "Karşı ID", "Client1", 12)],
                [("ca_ip", "CA IP", "127.0.0.1", 14), ("ca_port", "Port", "5000", 7)],
                [("listen", "Dinleme portu", "6000", 7)],
            ])

    def connect_flow(self):
        self.prepare()            # anahtar + sertifika (yoksa)
        port = int(self.v("listen"))
        self.where = "listen"
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(1)
        self.where = ""
        ip = local_ips()[0]
        self.phase(f"Client 1 bekleniyor ({ip}:{port})")
        self.log("Client 1'deki 'Client 2 IP' kutusuna bu IP yazılmalı (tek PC'de 127.0.0.1).",
                 "dim")
        self.waiting(ip, port)

        # Bağlantı başarısız olsa bile (ör. sahte sertifika) beklemeye devam eder
        while True:
            conn, addr = srv.accept()
            self.log(f"Client 1 bağlandı: {addr[0]}", "recv")
            self.reset_protocol()
            self.ui(lambda: (self.banner.hide(), self.show("connect")))
            try:
                self.protocol(conn)
            except Exception as e:
                close_now(conn)
                title, hint = friendly_error(e)
                self.log(f"✗ {title}", "err")
                if hint:
                    self.log(f"  {hint}", "dim")
                if self.active_step:
                    self.set_step(self.active_step, "error")
                self.set_status("Hata · tekrar bekleniyor", RED)
                self.ui(lambda t=title, h=hint: (
                    self.show("connect"),
                    self.banner.show("error", t, h + " Client 1'in yeniden denemesi bekleniyor.")))

    def waiting(self, ip, port):
        self.set_status("Client 1 bekleniyor", AMBER)
        self.ui(lambda: (self.set_enabled(self.connect_btn, False, "Client 1 bekleniyor…"),
                         self.banner.show("wait", f"Bağlantı bekleniyor · {ip} : {port}",
                                          "Client 1'de 'Client 2 IP' kutusuna bu adresi yazıp "
                                          "'Client 2'ye bağlan'a basın.")))

    def on_disconnected(self):
        self.ui(lambda: self.system_message("Client 1 ayrıldı · yeni bağlantı bekleniyor"))
        self.set_status("Client 1 bekleniyor", AMBER)

    def protocol(self, s):
        s.settimeout(30)   # protokol sırasında karşı taraf 30 sn susarsa vazgeç
        my_id = self.v("id")
        self.set_status("Bağlanıyor", AMBER)

        # ============================ AŞAMA 1: SERTİFİKA DEĞİŞ TOKUŞU
        self.set_step("p1", "active")
        self.phase("Aşama 1 · Sertifika değiş tokuşu")
        m = expect(recv_msg(s), "CERT")
        self.anim("A", "B", "(1) C_A")
        self.log("(1) A → B : C_A alındı", "recv")
        PU_A = self.check_peer_cert(m["certificate"])
        ID_A = m["certificate"]["subject_id"]
        send_msg(s, {"type": "CERT", "certificate": self.my_cert_to_send()})
        self.log("(2) B → A : C_B  (kendi sertifikam)", "send")
        self.anim("B", "A", "(2) C_B")

        # ============================ AŞAMA 2: ANA ANAHTAR Km
        self.set_step("p2", "active")
        self.phase("Aşama 2 · Açık anahtarlarla ana anahtar Km")
        try:
            c1 = b64d(expect(recv_msg(s), "KM1")["data"])
        except ConnectionError:
            raise SecurityError("Client 1 bağlantıyı kesti",
                                "Client 1, kendisine ulaşan sertifikayı kabul etmedi. 'Sahte "
                                "sertifika' testi açıksa ya da araya biri girip sertifikayı "
                                "değiştirdiyse bu beklenen sonuçtur.")
        self.anim("A", "B", "(1) E(PUb,[N1‖IDa])")
        p1 = rsa_decrypt(self.priv, c1)
        N1, id_in_msg = p1[:16], p1[16:].decode()
        self.log("(1) A → B : E(PU_B, [N1 || ID_A]) → PR_B ile çözüldü", "recv")
        self.log(f"    N1 = {N1.hex()}   ID_A = {id_in_msg}", "dim")
        if id_in_msg != ID_A:
            raise SecurityError("Kimlik uyuşmuyor",
                                "Mesajdaki ID_A, sertifikadaki kimlikle aynı değil.")

        N2 = new_nonce()
        send_msg(s, {"type": "KM2", "data": b64e(rsa_encrypt(PU_A, N1 + N2))})
        self.log("(2) B → A : E(PU_A, [N1 || N2])", "send")
        self.log(f"    N2 = {N2.hex()}", "dim")
        self.anim("B", "A", "(2) E(PUa,[N1‖N2])")

        p3 = rsa_decrypt(self.priv, b64d(expect(recv_msg(s), "KM3")["data"]))
        self.anim("A", "B", "(3) E(PUb,N2)")
        self.log("(3) A → B : E(PU_B, N2) → PR_B ile çözüldü", "recv")
        if p3 != N2:
            raise SecurityError("Karşı taraf doğrulanamadı",
                                "Geri gelen N2 gönderilenle aynı değil; karşıdaki A olmayabilir.")
        self.log("    ✓ N2 doğru döndü → sadece PR_A sahibi açabilirdi: A doğrulandı", "ok")

        c4 = b64d(expect(recv_msg(s), "KM4")["data"])
        self.anim("A", "B", "(4) E(PUb,E(PRa,Km))")
        inner = rsa_decrypt(self.priv, c4)            # dış katman: PR_B ile
        try:
            rec = rsa_public_decrypt(PU_A, inner, 48)     # iç katman: PU_A ile
        except OverflowError:
            raise SecurityError("Km doğrulanamadı",
                                "E(PR_A, …) A'nın gizli anahtarıyla yapılmamış.")
        Km, check = rec[:32], rec[32:]
        self.log("(4) A → B : E(PU_B, E(PR_A, Km))", "recv")
        self.log("    PR_B ile dış katman, PU_A ile iç katman açıldı", "dim")
        if sha256(Km)[:16] != check:
            raise SecurityError("Km doğrulanamadı",
                                "E(PR_A, …) A'nın gizli anahtarıyla yapılmamış.")
        self.Km = Km
        self.log("    ✓ Km gerçekten A'dan geliyor ve sadece ben okuyabildim", "ok")
        self.set_step("p2", "done", sha256(Km).hex()[:8])

        # ============================ AŞAMA 3: OTURUM ANAHTARI Ks
        self.set_step("p3", "active")
        self.phase("Aşama 3 · Km ile oturum anahtarı Ks")
        m = expect(recv_msg(s), "KS1")
        self.anim("A", "B", "(1) IDa‖N1")
        if m["id"] != ID_A:
            raise SecurityError("Kimlik uyuşmuyor",
                                "Aşama 3'teki ID_A, sertifikadaki kimlikle aynı değil.")
        N1 = b64d(m["n1"])
        self.log(f"(1) A → B : ID_A || N1 → ID_A = {m['id']}, N1 = {N1.hex()}", "recv")

        Ks = new_nonce() + new_nonce()  # 256 bit oturum anahtarı (B üretir)
        N2 = new_nonce()
        payload = json.dumps({"ks": b64e(Ks), "id_a": m["id"], "id_b": my_id,
                              "f_n1": b64e(f(N1)), "n2": b64e(N2)}).encode()
        send_msg(s, {"type": "KS2", "data": b64e(aes_encrypt(self.Km, payload))})
        self.log("(2) B → A : E(Km, [Ks || ID_A || ID_B || f(N1) || N2])", "send")
        self.log(f"    Ks üretildi · f(N1) = {f(N1).hex()}", "dim")
        self.anim("B", "A", "(2) E(Km,[Ks‖…‖N2])")

        c3 = b64d(expect(recv_msg(s), "KS3")["data"])
        self.anim("A", "B", "(3) E(Ks,f(N2))")
        p3 = aes_decrypt(Ks, c3)
        self.log("(3) A → B : E(Ks, f(N2)) → Ks ile çözüldü", "recv")
        if p3 != f(N2):
            raise SecurityError("f(N2) yanlış", "A, Ks'yi alamamış.")
        self.log("    ✓ f(N2) doğru → A, Ks'yi aldı ve kullanabiliyor", "ok")
        self.Ks = Ks
        self.set_step("p3", "done", sha256(Ks).hex()[:8])
        self.ui(lambda: self.banner.hide())

        s.settimeout(None)  # sohbette mesajlar arası süre sınırsız
        self.finish(s)


if __name__ == "__main__":
    Client2().run()
