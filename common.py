"""
Sertifika Otoritesi ile Şifreli Mesajlaşma
common.py : Üç programın (CA, Client 1, Client 2) ortak kullandığı yardımcılar

Kriptografik seçimler:
  - Açık anahtar sistemi : RSA-2048 (CA ve istemcilerin hepsinde)
  - İmza                 : RSA-PSS + SHA-256   (CA'nın sertifika imzası)
  - Açık anahtarla şifre : RSA-OAEP + SHA-256  (E(PU, ...) adımları)
  - E(PRa, Km)           : dolgusuz (textbook) RSA, m^d mod n (gizli anahtarla şifreleme)
  - Simetrik şifre       : AES-256-GCM (Km ve Ks 256 bit)
  - Nonce'lar            : 16 bayt (128 bit) rastgele, os.urandom
  - f(N)                 : N + 1
"""

import base64
import datetime
import hashlib
import json
import os
import socket
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------- hatalar
class SecurityError(Exception):
    """Güvenlik kontrolü başarısız oldu (imza, nonce, kimlik...). Başlık + açıklama taşır."""

    def __init__(self, title, hint=""):
        super().__init__(title)
        self.title, self.hint = title, hint


def friendly_error(e, where=""):
    """Teknik hatayı kullanıcının anlayacağı (başlık, ne yapmalı) çiftine çevirir.
    where: "ca" (CA'ya bağlanırken), "peer" (Client 2'ye bağlanırken), "listen" (port açarken)"""
    from cryptography.exceptions import InvalidTag
    win = getattr(e, "winerror", None)
    if isinstance(e, SecurityError):
        return e.title, e.hint
    if isinstance(e, ConnectionRefusedError) or win == 10061:
        if where == "ca":
            return ("CA'ya ulaşılamadı",
                    "CA programı açık mı ve 'CA'yı başlat'a basıldı mı? CA IP ve port doğru mu?")
        return ("Client 2'ye ulaşılamadı",
                "Client 2'de 'Bağlantı beklemeye başla' butonuna basıldığından ve "
                "Client 2 IP / port bilgisinin doğru olduğundan emin olun.")
    if isinstance(e, (socket.timeout, TimeoutError)) or win == 10060:
        return ("Bağlantı zaman aşımına uğradı",
                "IP adresi yanlış olabilir, bilgisayarlar aynı ağda olmayabilir ya da "
                "Windows güvenlik duvarı bağlantıyı engelliyor olabilir.")
    if isinstance(e, socket.gaierror) or win == 11001:
        return "IP adresi geçersiz", "IP adresini 192.168.1.20 biçiminde yazın."
    if win == 10048 or getattr(e, "errno", None) == 98:
        return ("Port zaten kullanımda",
                "Bu port başka bir pencerede açık kalmış olabilir. Eski pencereleri kapatın "
                "ya da farklı bir port deneyin.")
    if win == 10049 or getattr(e, "errno", None) == 99:
        return "Bu IP adresi kullanılamıyor", "IP adresini kontrol edin."
    if isinstance(e, ConnectionError):
        return ("Bağlantı koptu",
                "Karşı taraf bağlantıyı kapattı. Program kapatılmış ya da gönderdiğiniz "
                "sertifika reddedilmiş olabilir.")
    if isinstance(e, InvalidTag):
        return ("Şifreli mesaj çözülemedi",
                "Anahtarlar uyuşmuyor ya da mesaj yolda değiştirilmiş.")
    if isinstance(e, ValueError) and "invalid literal for int" in str(e):
        return "Port bir sayı olmalı", "Örneğin 5000 ya da 6000."
    if isinstance(e, OSError):
        return "Ağ hatası", str(e)
    return "Beklenmeyen hata", str(e)


# ---------------------------------------------------------------- yardımcılar
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def short_hex(b: bytes, n: int = 16) -> str:
    """Log için kısaltılmış hex gösterimi."""
    h = b.hex()
    return h if len(h) <= n * 2 else h[: n * 2] + f"... ({len(b)} bayt)"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------- ağ (TCP)
# Her mesaj: 4 baytlık uzunluk + JSON. Böylece TCP akışında mesajlar karışmaz.
def send_msg(sock: socket.socket, msg: dict) -> None:
    data = json.dumps(msg).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Bağlantı karşı taraf tarafından kapatıldı")
        buf += chunk
    return buf


MAX_MSG = 1_000_000  # 1 MB: daha büyük mesaj gelirse saldırı say (bellek doldurma)


def recv_msg(sock: socket.socket) -> dict:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_MSG:
        raise SecurityError("Çok büyük mesaj reddedildi",
                            f"{n} baytlık mesaj sınırı aşıyor; bağlantı kesildi.")
    return json.loads(_recv_exact(sock, n).decode())


def close_now(sock: socket.socket) -> None:
    """Bağlantıyı hemen kapat: karşı taraf beklemede kalmadan durumu anlar."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def expect(msg: dict, msg_type: str) -> dict:
    """Protokolde sıradaki mesajın türü belli; farklı bir şey gelirse protokol bozulmuştur."""
    if msg.get("type") == "CERT_DENIED":
        raise SecurityError("CA sertifika vermedi", msg.get("reason", ""))
    if msg.get("type") != msg_type:
        raise SecurityError("Protokol sırası bozuldu",
                            f"Beklenen mesaj {msg_type}, gelen {msg.get('type')}.")
    return msg


def local_ips() -> list:
    """Bu bilgisayarın IP adreslerini bulur (diğer laptoplara söylemek için).
    İlk eleman asıl ağ (Wi-Fi / Ethernet) adresidir. VirtualBox (192.168.56.x) ve
    otomatik (169.254.x) adresler sona atılır, çünkü diğer bilgisayarlar onlara ulaşamaz."""
    primary, others = [], []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # paket gönderilmez, sadece çıkış arayüzü seçilir
        primary.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith("127.") and ip not in primary + others:
                others.append(ip)
    except OSError:
        pass

    def weak(ip):
        return ip.startswith("192.168.56.") or ip.startswith("169.254.")
    others.sort(key=weak)
    ips = [ip for ip in primary if not weak(ip)] + others + [ip for ip in primary if weak(ip)]
    return ips or ["127.0.0.1"]


# ---------------------------------------------------------------- RSA
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def generate_rsa(bits: int = 2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def pub_to_pem(pub) -> str:
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def pem_to_pub(pem: str):
    return serialization.load_pem_public_key(pem.encode())


def fingerprint(pub) -> str:
    """Açık anahtarın SHA-256 parmak izi (ekranda karşılaştırmak için)."""
    h = hashlib.sha256(pub_to_pem(pub).encode()).hexdigest()[:24].upper()
    return ":".join(h[i : i + 4] for i in range(0, len(h), 4))


def sign(priv, data: bytes) -> bytes:
    """İmza = hash(data)'nın gizli anahtarla işlenmesi (RSA-PSS, SHA-256)."""
    return priv.sign(data, PSS, hashes.SHA256())


def verify(pub, signature: bytes, data: bytes) -> bool:
    try:
        pub.verify(signature, data, PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def rsa_encrypt(pub, data: bytes) -> bytes:
    """E(PU, data): RSA-OAEP. 2048 bit RSA tek blokta en fazla 190 bayt şifreler,
    bu yüzden uzun veri bloklara bölünür (4. adımdaki 256 baytlık imza için gerekli)."""
    max_len = pub.key_size // 8 - 2 * 32 - 2  # OAEP-SHA256 sınırı = 190 bayt
    return b"".join(pub.encrypt(data[i : i + max_len], OAEP) for i in range(0, len(data), max_len))


def rsa_decrypt(priv, data: bytes) -> bytes:
    size = priv.key_size // 8  # her şifreli blok 256 bayt
    return b"".join(priv.decrypt(data[i : i + size], OAEP) for i in range(0, len(data), size))


def rsa_private_encrypt(priv, data: bytes) -> bytes:
    """E(PR, m) = m^d mod n  -> 'gizli anahtarla şifreleme'.
    Bunu sadece gizli anahtarın sahibi yapabilir; herkes açık anahtarla geri açabilir.
    Yani bu işlem gizlilik değil KİMLİK DOĞRULAMA sağlar (imzanın temel mantığı)."""
    nums = priv.private_numbers()
    n = nums.public_numbers.n
    m = int.from_bytes(data, "big")
    if m >= n:
        raise ValueError("Veri RSA modülünden büyük")
    return pow(m, nums.d, n).to_bytes(priv.key_size // 8, "big")


def rsa_public_decrypt(pub, data: bytes, length: int) -> bytes:
    """D(PU, c) = c^e mod n  -> rsa_private_encrypt'in tersi."""
    nums = pub.public_numbers()
    m = pow(int.from_bytes(data, "big"), nums.e, nums.n)
    return m.to_bytes(length, "big")


# ---------------------------------------------------------------- AES
def aes_encrypt(key: bytes, data: bytes, aad: bytes = None) -> bytes:
    """AES-256-GCM. Çıktı = 12 bayt IV + şifreli metin + 16 bayt doğrulama etiketi.
    GCM, mesaj değiştirilirse çözme sırasında hata verir (bütünlük de sağlar).
    aad: gizli olmayan ama etiketle korunan ek bilgi (ör. mesajın yönü)."""
    iv = os.urandom(12)
    return iv + AESGCM(key).encrypt(iv, data, aad)


def aes_decrypt(key: bytes, data: bytes, aad: bytes = None) -> bytes:
    return AESGCM(key).decrypt(data[:12], data[12:], aad)


def direction(kind: str, sender: str) -> bytes:
    """Sohbet paketinin yönü: "CHAT|A" = A'nın gönderdiği mesaj. İki yönde de aynı Ks
    kullanıldığı için yön etikete katılmazsa, saldırgan A'nın mesajını A'ya geri yollayıp
    B'den gelmiş gibi gösterebilir (yansıtma / reflection saldırısı)."""
    return f"{kind}|{sender}".encode()


def new_nonce() -> bytes:
    return os.urandom(16)


def f(n: bytes) -> bytes:
    """Protokoldeki f() fonksiyonu: f(N) = N + 1 (aynı uzunlukta)."""
    return ((int.from_bytes(n, "big") + 1) % (1 << (8 * len(n)))).to_bytes(len(n), "big")


# ---------------------------------------------------------------- sertifika
# Basitleştirilmiş X.509: JSON sözlüğü. "ca_signature" dışındaki alanlar imzalanır.
def cert_tbs(cert: dict) -> bytes:
    """TBS = 'to be signed' -> imzasız sertifika (alanlar sıralı, sabit biçimde)."""
    body = {k: v for k, v in cert.items() if k != "ca_signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def verify_certificate(cert: dict, ca_pub, expected_subject: str = None):
    """Sertifikayı doğrular; geçerliyse içindeki açık anahtarı döner, değilse hata fırlatır.
    Kontroller: (1) CA imzası  (2) geçerlilik süresi  (3) kimlik (Subject ID)."""
    signature = b64d(cert["ca_signature"])
    if not verify(ca_pub, signature, cert_tbs(cert)):
        raise SecurityError("Sertifika reddedildi: CA imzası geçersiz",
                            "Sertifikanın içeriği CA'nın imzaladığı hâlinden farklı. "
                            "Sertifika değiştirilmiş ya da sahte.")
    now = datetime.datetime.now(datetime.timezone.utc)
    nb = datetime.datetime.fromisoformat(cert["validity"]["not_before"])
    na = datetime.datetime.fromisoformat(cert["validity"]["not_after"])
    if not (nb <= now <= na):
        raise SecurityError("Sertifika reddedildi: süresi geçerli değil",
                            "Sertifikanın geçerlilik tarihleri dışındayız. Bilgisayarların "
                            "saatlerini kontrol edin.")
    if expected_subject and cert["subject_id"] != expected_subject:
        raise SecurityError("Sertifika reddedildi: kimlik uyuşmuyor",
                            f"Sertifika '{cert['subject_id']}' adına, ama beklenen "
                            f"'{expected_subject}'. 'Karşı ID' alanını kontrol edin.")
    return pem_to_pub(cert["subject_public_key_info"]["public_key"])


def request_tbs(subject_id: str, public_key_pem: str) -> bytes:
    """Sertifika isteğinde imzalanan kısım (CSR mantığı): kimlik + açık anahtar."""
    return json.dumps(["CERT_REQUEST", subject_id, public_key_pem]).encode()


def make_cert_request(priv, subject_id: str) -> dict:
    """İsteği kendi gizli anahtarımızla imzalarız: anahtarın bize ait olduğunun kanıtı."""
    pem = pub_to_pem(priv.public_key())
    return {"type": "CERT_REQUEST", "subject_id": subject_id, "public_key": pem,
            "proof": b64e(sign(priv, request_tbs(subject_id, pem)))}


def verify_cert_request(req: dict):
    """CA tarafı: isteği gönderen, açık anahtarın gizli eşine gerçekten sahip mi?"""
    pub = pem_to_pub(req["public_key"])
    proof = b64d(req.get("proof", ""))
    if not verify(pub, proof, request_tbs(req["subject_id"], req["public_key"])):
        raise SecurityError("Sertifika isteği reddedildi: anahtar kanıtı geçersiz",
                            "İsteği gönderen, açık anahtarın gizli eşine sahip değil.")
    return pub


def cert_summary(cert: dict) -> str:
    pub = pem_to_pub(cert["subject_public_key_info"]["public_key"])
    return (
        f"    Seri No        : {cert['serial_number']}\n"
        f"    Subject ID     : {cert['subject_id']}\n"
        f"    Issuer (CA)    : {cert['issuer']}\n"
        f"    Algoritma      : {cert['subject_public_key_info']['algorithm_id']}\n"
        f"    Açık anahtar   : parmak izi {fingerprint(pub)}\n"
        f"    Geçerlilik     : {cert['validity']['not_before'][:19]}  ->  "
        f"{cert['validity']['not_after'][:19]}\n"
        f"    İmza algoritm. : {cert['signature_algorithm']}\n"
        f"    CA imzası      : {short_hex(b64d(cert['ca_signature']))}"
    )
