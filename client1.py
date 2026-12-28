"""
Sertifika Otoritesi ile Şifreli Mesajlaşma
client1.py : CLIENT 1 = INITIATOR (A)  ->  2. laptop

"Bağlan" butonuna basınca sırasıyla:
  Hazırlık: RSA anahtar çifti üret, CA'dan sertifika al
  Aşama 1 : sertifika değiş tokuşu (C_A gönder, C_B al ve doğrula)
  Aşama 2 : Km   (1) E(PUb,[N1||IDA])  (2) ← E(PUa,[N1||N2])  (3) E(PUb,N2)  (4) E(PUb,E(PRa,Km))
  Aşama 3 : Ks   (1) IDA||N1  (2) ← E(Km,[Ks||IDA||IDB||f(N1)||N2])  (3) E(Ks,f(N2))
Sonra Ks ile şifreli sohbet ekranı açılır.
"""

import json
import socket

from client_base import ClientApp
from common import (SecurityError, aes_decrypt, close_now, aes_encrypt, b64d, b64e, expect, f, new_nonce,
                    recv_msg, rsa_decrypt, rsa_encrypt, rsa_private_encrypt, send_msg, sha256)
from gui import AMBER, BLUE


class Client1(ClientApp):
    def __init__(self):
        super().__init__(
            title="Client 1", subtitle="Initiator (A) · protokolü başlatan taraf", initials="C1",
            accent=BLUE, slot=1, me="A", connect_text="Client 2'ye bağlan",
            fields=[
                [("id", "Benim ID", "Client1", 12), ("peer", "Karşı ID", "Client2", 12)],
                [("ca_ip", "CA IP", "127.0.0.1", 14), ("ca_port", "Port", "5000", 7)],
                [("peer_ip", "Client 2 IP", "127.0.0.1", 14), ("peer_port", "Port", "6000", 7)],
            ])

    def connect_flow(self):
        self.prepare()            # anahtar + sertifika (yoksa)
        self.reset_protocol()
        self.run_protocol()

    def on_disconnected(self):
        self.ui(lambda: (self.system_message("Bağlantı kapandı"),
                         self.reconnect_btn.pack(side="right")))

    def run_protocol(self):
        my_id, peer_id = self.v("id"), self.v("peer")
        addr = (self.v("peer_ip"), int(self.v("peer_port")))
        self.set_status("Bağlanıyor", AMBER)
        self.where = "peer"
        self.set_step("p1", "active")
        self.phase(f"Client 2'ye bağlanılıyor ({addr[0]}:{addr[1]})")
        s = socket.create_connection(addr, timeout=8)
        s.settimeout(30)   # protokol sırasında karşı taraf 30 sn susarsa vazgeç
        self.where = ""

        # ============================ AŞAMA 1: SERTİFİKA DEĞİŞ TOKUŞU
        self.phase("Aşama 1 · Sertifika değiş tokuşu")
        send_msg(s, {"type": "CERT", "certificate": self.my_cert_to_send()})
        self.log("(1) A → B : C_A  (kendi sertifikam)", "send")
        self.anim("A", "B", "(1) C_A")
        try:
            m = expect(recv_msg(s), "CERT")
        except ConnectionError:
            close_now(s)
            raise SecurityError("Client 2 sertifikanı reddetti",
                                "Client 2'ye ulaşan sertifikanın doğrulaması tutmadı. 'Sahte "
                                "sertifika' testi açıksa ya da araya biri girip sertifikayı "
                                "değiştirdiyse bu beklenen sonuçtur.")
        self.anim("B", "A", "(2) C_B")
        self.log("(2) B → A : C_B alındı", "recv")
        try:
            PU_B = self.check_peer_cert(m["certificate"])
        except Exception:
            close_now(s)  # sahte sertifika -> bağlantıyı hemen kes
            raise

        # ============================ AŞAMA 2: ANA ANAHTAR Km
        self.set_step("p2", "active")
        self.phase("Aşama 2 · Açık anahtarlarla ana anahtar Km")
        N1 = new_nonce()
        send_msg(s, {"type": "KM1", "data": b64e(rsa_encrypt(PU_B, N1 + my_id.encode()))})
        self.log("(1) A → B : E(PU_B, [N1 || ID_A])", "send")
        self.log(f"    N1 = {N1.hex()}", "dim")
        self.anim("A", "B", "(1) E(PUb,[N1‖IDa])")

        p2 = rsa_decrypt(self.priv, b64d(expect(recv_msg(s), "KM2")["data"]))
        self.anim("B", "A", "(2) E(PUa,[N1‖N2])")
        N1_back, N2 = p2[:16], p2[16:32]
        self.log("(2) B → A : E(PU_A, [N1 || N2]) → PR_A ile çözüldü", "recv")
        if N1_back != N1:
            raise SecurityError("Karşı taraf doğrulanamadı",
                                "Geri gelen N1 gönderilenle aynı değil; karşıdaki B olmayabilir.")
        self.log("    ✓ N1 doğru döndü → mesajı sadece PR_B sahibi açabilirdi: B doğrulandı", "ok")
        self.log(f"    N2 = {N2.hex()}", "dim")

        send_msg(s, {"type": "KM3", "data": b64e(rsa_encrypt(PU_B, N2))})
        self.log("(3) A → B : E(PU_B, N2)  (B, A'nın kimliğini böyle doğrular)", "send")
        self.anim("A", "B", "(3) E(PUb,N2)")

        self.Km = new_nonce() + new_nonce()  # 32 bayt = 256 bit rastgele Km
        # İç katman: E(PR_A, Km). B'nin açınca doğrulayabilmesi için Km'nin özeti de eklenir.
        inner = rsa_private_encrypt(self.priv, self.Km + sha256(self.Km)[:16])
        # Dış katman: E(PU_B, ...). İç katman 256 bayt -> OAEP ile 2 blokta şifrelenir.
        send_msg(s, {"type": "KM4", "data": b64e(rsa_encrypt(PU_B, inner))})
        self.log("(4) A → B : E(PU_B, E(PR_A, Km))", "send")
        self.log("    E(PR_A, …) → Km'yi sadece A gönderebilir (kimlik doğrulama)", "dim")
        self.log("    E(PU_B, …) → Km'yi sadece B açabilir (gizlilik)", "dim")
        self.anim("A", "B", "(4) E(PUb,E(PRa,Km))")
        self.log("✓ Km iki tarafta da kuruldu", "ok")
        self.set_step("p2", "done", sha256(self.Km).hex()[:8])

        # ============================ AŞAMA 3: OTURUM ANAHTARI Ks
        self.set_step("p3", "active")
        self.phase("Aşama 3 · Km ile oturum anahtarı Ks")
        N1 = new_nonce()
        send_msg(s, {"type": "KS1", "id": my_id, "n1": b64e(N1)})
        self.log(f"(1) A → B : ID_A || N1  (açık)  N1 = {N1.hex()}", "send")
        self.anim("A", "B", "(1) IDa‖N1")

        c2 = b64d(expect(recv_msg(s), "KS2")["data"])
        self.anim("B", "A", "(2) E(Km,[Ks‖…‖N2])")
        p = json.loads(aes_decrypt(self.Km, c2))  # Km yanlışsa GCM burada hata verir
        Ks, N2 = b64d(p["ks"]), b64d(p["n2"])
        self.log("(2) B → A : E(Km, [Ks || ID_A || ID_B || f(N1) || N2]) → Km ile çözüldü",
                 "recv")
        if p["id_a"] != my_id or p["id_b"] != peer_id:
            raise SecurityError("Kimlikler uyuşmuyor",
                                "Ks mesajındaki ID_A / ID_B beklenen değerlerle aynı değil.")
        if b64d(p["f_n1"]) != f(N1):
            raise SecurityError("f(N1) yanlış",
                                "Mesaj eski (replay saldırısı) ya da sahte olabilir.")
        self.log(f"    ✓ ID_A = {p['id_a']}, ID_B = {p['id_b']} doğru", "ok")
        self.log("    ✓ f(N1) = N1 + 1 doğru → mesaj taze ve Km'yi bilen B'den geldi", "ok")
        self.Ks = Ks

        send_msg(s, {"type": "KS3", "data": b64e(aes_encrypt(self.Ks, f(N2)))})
        self.log("(3) A → B : E(Ks, f(N2)) → B'ye 'Ks bana ulaştı' kanıtı", "send")
        self.anim("A", "B", "(3) E(Ks,f(N2))")
        self.set_step("p3", "done", sha256(self.Ks).hex()[:8])

        s.settimeout(None)  # sohbette mesajlar arası süre sınırsız
        self.finish(s)


if __name__ == "__main__":
    Client1().run()
