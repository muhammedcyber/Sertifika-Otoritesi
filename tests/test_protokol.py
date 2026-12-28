"""Protokolün arayüzsüz testleri. Çalıştırmak için: python -m pytest -q"""

import datetime
import socket
import sys
import threading
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
pytest.importorskip("tkinter")

from ca import CAApp  # noqa: E402
from client1 import Client1  # noqa: E402
from client2 import Client2  # noqa: E402
from common import (SecurityError, aes_encrypt, b64d, b64e, direction, generate_rsa,  # noqa: E402
                    make_cert_request, pub_to_pem, recv_msg, send_msg, verify_certificate)


def sessiz(cls):
    """Pencere açmadan nesne oluşturur; arayüz çağrıları hiçbir şey yapmaz."""
    o = object.__new__(cls)
    for ad in ("log", "phase", "set_step", "set_status", "mark", "anim", "ui"):
        setattr(o, ad, lambda *a, **k: None)
    return o


@pytest.fixture(scope="module")
def ca():
    o = sessiz(CAApp)
    o.priv = generate_rsa()
    o.pub = o.priv.public_key()
    o.name, o.days, o.serial, o.lock = "Test-CA", 1, 1000, threading.Lock()
    o.approve = lambda subject, pub, ip: None
    return o


def istemci(cls, ca, ben, karsi, port=0):
    o = sessiz(cls)
    ayar = {"id": ben, "peer": karsi, "peer_ip": "127.0.0.1", "peer_port": str(port)}
    o.v = ayar.__getitem__
    o.me, o.peer_node = ("A", "B") if cls is Client1 else ("B", "A")
    o.priv = generate_rsa()
    o.pub, o.ca_pub = o.priv.public_key(), ca.pub
    o.cert = ca.issue(make_cert_request(o.priv, ben), "127.0.0.1")
    o.tamper = types.SimpleNamespace(get=lambda: False)
    o.send_lock, o.msg_no, o.sock, o.active_step = threading.Lock(), {}, None, None
    o.finish = lambda s: setattr(o, "sock", s)
    o.gelen, o.red = [], []
    o.reject_message = lambda baslik, neden, ct: o.red.append(baslik)
    o.on_disconnected = lambda: None
    return o


def bagla(a, b):
    """a (Client 1) ile b'yi (Client 2) yerel soketle konuşturur, iki tarafın hatasını döner."""
    hatalar = []
    with socket.create_server(("127.0.0.1", 0)) as srv:
        eski = a.v
        a.v = lambda k: str(srv.getsockname()[1]) if k == "peer_port" else eski(k)

        def dinle():
            s, _ = srv.accept()
            try:
                b.protocol(s)
            except Exception as e:
                hatalar.append(e)
                s.close()
        t = threading.Thread(target=dinle, daemon=True)
        t.start()
        try:
            a.run_protocol()
        except Exception as e:
            hatalar.append(e)
        t.join(10)
    return hatalar


def test_iki_taraf_ayni_anahtarlara_ulasir(ca):
    a, b = istemci(Client1, ca, "Client1", "Client2"), istemci(Client2, ca, "Client2", "Client1")
    assert bagla(a, b) == []
    assert a.Km == b.Km and a.Ks == b.Ks and len(a.Ks) == 32


def test_sahte_sertifika_reddedilir(ca):
    a, b = istemci(Client1, ca, "Client1", "Client2"), istemci(Client2, ca, "Client2", "Client1")
    a.tamper = types.SimpleNamespace(get=lambda: True)
    assert any("CA imzası geçersiz" in str(h) for h in bagla(a, b))


def test_baska_kimlikteki_gecerli_sertifika_reddedilir(ca):
    a, m = istemci(Client1, ca, "Client1", "Client2"), istemci(Client2, ca, "Saldirgan", "Client1")
    assert any("kimlik uyuşmuyor" in str(h) for h in bagla(a, m))


def test_suresi_gecmis_sertifika_reddedilir(ca):
    ca.days = -1
    try:
        cert = ca.issue(make_cert_request(generate_rsa(), "X"), "127.0.0.1")
    finally:
        ca.days = 1
    assert datetime.datetime.fromisoformat(cert["validity"]["not_after"])
    with pytest.raises(SecurityError, match="süresi"):
        verify_certificate(cert, ca.pub, "X")


def test_ca_anahtar_kaniti_ister(ca):
    """Başkasının açık anahtarını gönderen, ona ait sertifika alamaz."""
    istek = make_cert_request(generate_rsa(), "Client2")
    istek["public_key"] = pub_to_pem(generate_rsa().public_key())
    with pytest.raises(SecurityError, match="kanıtı"):
        ca.issue(istek, "127.0.0.1")


@pytest.mark.parametrize("cevap", [True, False])
def test_ca_gorevlisi_onayi(ca, monkeypatch, cevap):
    o = sessiz(CAApp)
    o.__dict__.update(priv=ca.priv, pub=ca.pub, name="T", days=1, serial=1, approved={},
                      lock=threading.Lock(), root=None, add_row=lambda c: None)
    sorulan = []
    monkeypatch.setattr("ca.messagebox.askyesno", lambda *a, **k: sorulan.append(a[1]) or cevap)
    o.ui = lambda f: f()
    istek = make_cert_request(generate_rsa(), "Client2")
    if cevap:
        o.issue(istek, "127.0.0.1")
        o.issue(istek, "127.0.0.1")
        assert len(sorulan) == 1                      # aynı anahtar tekrar sorulmaz
        o.issue(make_cert_request(generate_rsa(), "Client2"), "127.0.0.1")
        assert "DİKKAT" in sorulan[1]                 # aynı kimlik, farklı anahtar
    else:
        with pytest.raises(SecurityError, match="reddedildi"):
            o.issue(istek, "127.0.0.1")


@pytest.fixture
def sohbet(ca):
    """Sohbet döngüsü çalışan Client 1 ve karşı uçtaki ham soket."""
    a, b = istemci(Client1, ca, "Client1", "Client2"), istemci(Client2, ca, "Client2", "Client1")
    assert bagla(a, b) == []
    a.sock, uc = socket.socketpair()
    uc.settimeout(3)
    a.add_message = lambda metin, out, ct: a.gelen.append(metin)
    a.ui = lambda f: f()
    a.set_chat_enabled = lambda *x: None
    a.chat_sub = types.SimpleNamespace(config=lambda **k: None)
    t = threading.Thread(target=a.chat_loop, args=(a.sock,), daemon=True)
    t.start()

    def bitir():
        uc.close()
        t.join(3)
    yield a, uc, bitir
    bitir()


def paket(a, metin, gonderen):
    return {"type": "CHAT", "data": b64e(aes_encrypt(a.Ks, metin.encode(),
                                                     direction("CHAT", gonderen)))}


def test_normal_mesaj_ve_sifreli_onay(sohbet):
    a, uc, bitir = sohbet
    send_msg(uc, paket(a, "selam", "B"))
    onay = recv_msg(uc)
    assert onay["type"] == "ACK" and set(onay) == {"type", "data"}
    bitir()
    assert a.gelen == ["selam"] and a.red == []


def test_yansitma_saldirisi_reddedilir(sohbet):
    """A'nın kendi mesajı A'ya geri yollanırsa B'den gelmiş gibi görünmemeli."""
    a, uc, bitir = sohbet
    send_msg(uc, paket(a, "A'nın kendi mesajı", "A"))
    bitir()
    assert a.gelen == [] and len(a.red) == 1


def test_tekrar_gonderme_ve_degistirme_reddedilir(sohbet):
    a, uc, bitir = sohbet
    p = paket(a, "bir kez", "B")
    send_msg(uc, p)
    recv_msg(uc)
    send_msg(uc, p)
    bozuk = bytearray(b64d(paket(a, "bozulacak", "B")["data"]))
    bozuk[14] ^= 1
    send_msg(uc, {"type": "CHAT", "data": b64e(bytes(bozuk))})
    bitir()
    assert a.gelen == ["bir kez"] and len(a.red) == 2


def test_sahte_onay_yok_sayilir(sohbet):
    a, uc, bitir = sohbet
    a.msg_no["kimlik"] = 1
    a.msgs = types.SimpleNamespace(delivered=lambda n: a.gelen.append("onaylandı"))
    send_msg(uc, {"type": "ACK", "data": b64e(b"x" * 40)})
    send_msg(uc, {"type": "ACK", "data": b64e(aes_encrypt(a.Ks, b"kimlik", direction("ACK", "B")))})
    bitir()
    assert a.gelen == ["onaylandı"]
