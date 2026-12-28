# 🔐 Sertifika Otoritesi ile Güvenli Anahtar Kurulumu ve Şifreli Mesajlaşma

*Muhammed Sakzeki*

![Şifreli sohbet ekranı](gorseller/1-sohbet.png)

Bu proje, birbirini tanımayan iki bilgisayarın güvensiz bir ağ üzerinden **ortak bir gizli
anahtar** üzerinde anlaşmasını ve bu anahtarla **uçtan uca şifreli** mesajlaşmasını sağlar.
Programlar Python ile yazılmıştır, her birinin grafik arayüzü vardır ve ağ üzerinden
(TCP soketleri) üç ayrı bilgisayarda çalışır.

---

## 1. Dosyalar

| Dosya | Görevi |
|---|---|
| `ca.py` | **Sertifika Otoritesi (CA).** Kendi RSA anahtar çiftini üretir, istemcilerin açık anahtarlarını basitleştirilmiş X.509 sertifikasına koyup imzalar. |
| `client1.py` | **Client 1 (A, Initiator).** Protokolü başlatan taraf. Client 2'ye bağlanır. |
| `client2.py` | **Client 2 (B, Responder).** Bağlantı bekleyen taraf. |
| `client_base.py` | İki istemcinin ortak kısmı: anahtar üretme, CA'dan sertifika alma, sertifika doğrulama, şifreli sohbet, arayüz ekranları. |
| `common.py` | Kriptografi ve ağ fonksiyonları: RSA, AES-GCM, imza, sertifika doğrulama, mesaj gönderme/alma, anlaşılır hata mesajları. |
| `gui.py` | Ortak arayüz parçaları: tema, ağ haritası animasyonu, protokol akışı, sohbet ekranı. |
| `saldirgan.py` | **Ek gösterim:** Ortadaki adam (MITM) saldırganı. Protokolün saldırıları nasıl yakaladığını gösterir. |
| `0_Tek_PC_test.bat` | Üç programı tek bilgisayarda yan yana açar (deneme için). |
| `1_CA_baslat.bat` · `2_Client2_baslat.bat` · `3_Client1_baslat.bat` · `4_Saldirgan_baslat.bat` | Çift tıklayınca ilgili programı açar. Gerekirse `cryptography` kütüphanesini kendisi kurar. |
| `requirements.txt` | Gerekli Python kütüphanesi (`cryptography`). |
| `tests/` | Protokolün ve saldırıların otomatik testleri. |

---

## 2. Kurulum (her bilgisayarda bir kez)

1. **Python 3.10 veya üstünü** kurun (python.org/downloads ya da Microsoft Store → "Python 3.12").
   python.org yükleyicisinde **"Add python.exe to PATH"** kutusunu işaretleyin.
2. Projeyi indirin: `git clone https://github.com/muhammedcyber/sertifika-otoritesi.git`
   (zip olarak indirdiyseniz önce **Tümünü ayıkla**).
3. Hepsi bu. `.bat` dosyaları ilk açılışta `cryptography` kütüphanesini internetten kendileri kurar.
   Elle kurmak isterseniz: `py -m pip install -r requirements.txt`

---

## 3. Çalıştırma

### 3.1 Tek bilgisayarda deneme
`0_Tek_PC_test.bat` dosyasına çift tıklayın. Üç pencere yan yana açılır; IP kutuları
`127.0.0.1` ("bu bilgisayar") olarak kalabilir. Sonra:

1. **CA** penceresinde → **CA'yı başlat**
2. **Client 2** penceresinde → **Bağlantı beklemeye başla**
3. **Client 1** penceresinde → **Client 2'ye bağlan**

CA penceresi her istemci için onay sorar. Kutudaki parmak izi istemcinin ekranındakiyle aynıysa **Evet** deyin.

### 3.2 Üç ayrı bilgisayarda (gerçek ağ düzeni)
Bilgisayarları **aynı ağa** bağlayın (en sorunsuzu telefon hotspot'u; okul Wi-Fi'ı cihazların
birbirini görmesini engelleyebilir).

Aynı proje klasörü üç bilgisayara da kopyalanır; her bilgisayarda yalnızca bir `.bat` çalıştırılır.
Dosya numarası hem bilgisayar numarasını hem de başlatma sırasını gösterir.

| Bilgisayar | Çalıştırılacak dosya | Ne yapılır |
|---|---|---|
| Bilgisayar 1 | `1_CA_baslat.bat` | **CA'yı başlat**. Yeşil kutuda yazan IP'yi not edin (örnek `192.168.1.10`). |
| Bilgisayar 2 | `2_Client2_baslat.bat` | **CA IP** = Bilgisayar 1'in IP'si → **Bağlantı beklemeye başla**. Sarı kutuda yazan IP'yi not edin (örnek `192.168.1.20`). |
| Bilgisayar 3 | `3_Client1_baslat.bat` | **CA IP** = Bilgisayar 1'in IP'si, **Client 2 IP** = Bilgisayar 2'nin IP'si → **Client 2'ye bağlan**. |

Windows Güvenlik Duvarı izin sorarsa **İzin ver** deyin (özel ve ortak ağ kutularının ikisini de işaretleyin).

### 3.3 IP ve port kuralı
Her IP kutusu "**ulaşmak istediğim program nerede?**" sorusunun cevabıdır:
- Program **aynı bilgisayardaysa** → `127.0.0.1`
- **Başka bilgisayardaysa** → o bilgisayarın IP'si (CA ekranında ve Client 2'nin bekleme kutusunda yazar)

Portlar bilgisayara değil programa aittir ve değişmez:

| Port | Kimin | Ne için |
|---|---|---|
| `5000` | CA | İstemciler sertifika almak için bu kapıya bağlanır. |
| `6000` | Client 2 ("Dinleme portu") | Client 1 konuşmak için bu kapıya bağlanır. Protokolün üç aşaması ve sohbet bu bağlantıdan geçer. |
| `7000` | Saldırgan (sadece MITM gösteriminde) | Client 1'i kandırmak için açılan sahte kapı. |

---

## 4. Ekranlar

- **Bağlanma ekranı:** Ayarlar, tek bir bağlan butonu ve beş adımın durumu (✓ tamam, ● sürüyor, ✕ hata).
- **Sohbet ekranı:** Bağlantı kurulunca açılır. Mesajlar Ks ile (AES-256-GCM) şifrelenir.
  - **✓** gönderildi, **✓✓** karşı taraf aldı ve çözebildi.
  - Bir mesaja **tıklayınca** ağda nasıl gittiği görünür (IV, şifreli metin, GCM etiketi).
- **Güvenlik paneli** (sağ taraf, sağ üstteki butonla açılır/kapanır, ayraç sürüklenerek genişletilir):
  - *Protokol* sekmesi: canlı ağ haritası (paketler hat üzerinde uçar) ve adım adım protokol akışı.
  - *Sertifikalar ve anahtarlar* sekmesi: iki sertifika ve Km / Ks parmak izleri (iki istemcide aynı olmalı).
- **CA ekranı:** Verilen sertifikalar listesi; birine tıklayınca tüm X.509 alanları ve CA imzası görünür.
- **Hata mesajları:** Bir şey ters giderse kırmızı bir kutu ne olduğunu ve ne yapılacağını yazar
  (CA kapalı, Client 2 beklemiyor, yanlış IP, port dolu, sertifika reddedildi…).

---

## 5. Protokol

### Aşama 1 – Sertifika alma ve değiş tokuşu
1. Her istemci RSA-2048 anahtar çifti üretir ve açık anahtarını CA'ya gönderir.
   İstek, istemcinin gizli anahtarıyla **imzalıdır**: anahtarın gerçekten ona ait olduğunun kanıtı.
2. CA önce bu imzayı kontrol eder, sonra CA görevlisi kimliği **onaylar** (parmak izi karşılaştırması).
3. CA sertifikayı oluşturur: imzasız sertifikanın **SHA-256 özetini** (H) kendi gizli anahtarı
   **PR_CA** ile imzalar (E). Bu, protokoldeki `C_A = E(PR_CA, [T ‖ ID_A ‖ PU_A])` adımıdır.
4. Client 1 ve Client 2 sertifikalarını birbirine gönderir.
5. Her biri karşı tarafın sertifikasını kontrol eder:
   **CA imzası** (PU_CA ile), **geçerlilik süresi** ve **kimlik** (Subject ID beklenen kişi mi?).

### Aşama 2 – Açık anahtarlarla ana anahtar Km
| Adım | Mesaj | Amacı |
|---|---|---|
| (1) A → B | `E(PU_B, [N1 ‖ ID_A])` | Sadece B açabilir. N1 rastgele bir sayıdır (nonce). |
| (2) B → A | `E(PU_A, [N1 ‖ N2])` | N1'i geri gönderebilen B'dir → **B doğrulandı**. |
| (3) A → B | `E(PU_B, N2)` | N2'yi geri gönderebilen A'dır → **A doğrulandı**. |
| (4) A → B | `E(PU_B, E(PR_A, Km))` | İç katman (PR_A): Km'yi **sadece A gönderebilir**. Dış katman (PU_B): Km'yi **sadece B okuyabilir**. |

### Aşama 3 – Km ile oturum anahtarı Ks
| Adım | Mesaj | Amacı |
|---|---|---|
| (1) A → B | `ID_A ‖ N1` | Açık gönderilir, yeni bir nonce. |
| (2) B → A | `E(Km, [Ks ‖ ID_A ‖ ID_B ‖ f(N1) ‖ N2])` | B, Ks'yi üretip Km ile gönderir. f(N1) mesajın taze olduğunu kanıtlar. |
| (3) A → B | `E(Ks, f(N2))` | A, Ks'yi aldığını kanıtlar. |

Sonuçta iki tarafta da aynı **Ks** bulunur ve sohbet mesajları bu anahtarla şifrelenir. Her mesajın
**yönü** (A'dan mı B'den mi) GCM etiketine katılır; teslim onayları (✓✓) da Ks ile şifrelenir.

---

## 6. Tasarım kararları

| Konu | Seçim | Gerekçe |
|---|---|---|
| Açık anahtar sistemi | **RSA-2048**, e = 65537 (CA ve istemcilerin hepsinde) | Yaygın ve güvenli kabul edilen boyut. |
| CA imzası | **RSA-PSS + SHA-256** | Protokoldeki "H → E" adımının standart karşılığı. |
| E(PU, …) | **RSA-OAEP + SHA-256** | Rastgele dolgu sayesinde aynı mesaj her seferinde farklı şifrelenir. |
| E(PR_A, Km) | **Dolgusuz (textbook) RSA** (m^d mod n) + Km'nin SHA-256 özetinin ilk 16 baytı | Protokoldeki "gizli anahtarla şifreleme"nin birebir karşılığı. Eklenen özet sayesinde B, Km'nin gerçekten A'dan geldiğini kontrol edebilir. |
| 4. adımdaki boyut sorunu | İç katman 256 bayt → **iki OAEP bloğu** | RSA-2048 + OAEP tek blokta en fazla 190 bayt şifreleyebilir. |
| Simetrik şifre | **AES-256-GCM** (Km ve Ks 256 bit) | Hem gizlilik hem bütünlük: mesaj değiştirilirse çözme başarısız olur. |
| Mesaj yönü | GCM ek verisi (AAD) | İki yönde aynı Ks kullanılır; yön etikete katılmazsa bir mesaj göndericisine geri yansıtılabilir. |
| Nonce'lar | 128 bit rastgele (`os.urandom`) | Tahmin edilemez, tekrar etmez. |
| f(N) | **N + 1** | Yaygın kullanılan seçim; N'nin kendisinin geri gönderilmesini (kopyalanmasını) engeller. |
| Sertifika | Basitleştirilmiş X.509, JSON | Zorunlu alanlar: Subject ID, Subject Public Key Info (Algorithm ID + Public Key), Validity Period, Serial Number, CA Digital Signature. Ek: Version, Signature Algorithm, Issuer. |
| Ağ | TCP, her mesaj 4 bayt uzunluk + JSON | Mesajlar akışta karışmaz; 1 MB üstü mesaj reddedilir. |

**Notlar**
- CA'nın açık anahtarı gerçek hayatta işletim sistemine önceden yüklüdür (kök sertifika). Bu projede
  ağdan alınır ve parmak izi CA ekranıyla gözle karşılaştırılır.
- Bilgisayarların saatleri biraz farklı olabileceği için sertifikanın başlangıç zamanı 5 dakika geriye alınır.

---

## 7. Güvenlik gösterimleri

### 7.1 Sahte sertifika testi (iki istemciyle)
Client 1'de **"Test: karşı tarafa sahte sertifika gönder"** kutusunu işaretleyip bağlanın.
Client 2 *"Sertifika reddedildi: CA imzası geçersiz"* der ve beklemeye devam eder.

### 7.2 Ortadaki adam (MITM) saldırısı – `saldirgan.py`
Saldırgan, Client 1 ile Client 2'nin arasına girer. (Gerçekte ARP zehirleme gibi yöntemlerle
yapılır; burada Client 1'e saldırganın adresini yazarak taklit edilir.)

**Kurulum:** CA ve Client 2'yi normal başlatın → `4_Saldirgan_baslat.bat` → saldırı türünü seçip
**Saldırıyı başlat** → Client 1'de **Client 2 IP** = saldırganın IP'si, **Port** = `7000` → bağlan.
Saldırı türü çalışırken de değiştirilebilir; yeni tür Client 1'in bir sonraki bağlantısında uygulanır.

| Saldırı | Saldırgan ne yapar? | Protokolün cevabı |
|---|---|---|
| 1 · Pasif dinleme | Bütün trafiği görür ve okumaya çalışır. | Ks bilinmediği için **hiçbir mesaj okunamaz**. |
| 2 · Sahte sertifika | Client 2'nin sertifikasına kendi anahtarını koyar ve kendisi imzalar. | Client 1: **"CA imzası geçersiz"** — saldırganda CA'nın gizli anahtarı yok. |
| 3 · Kendi geçerli sertifikası | CA'dan "Saldirgan" adına gerçek sertifika alıp onu gönderir. | Client 1: **"kimlik uyuşmuyor"** — imza gerçek ama sertifika Client2'ye ait değil. |
| 4 · Şifreli mesajı değiştir | Sohbet mesajının şifreli hâlinde bir bit değiştirir. | Alıcı: **"değiştirilmiş mesaj reddedildi"** — GCM etiketi tutmaz. |
| 5 · Mesajı tekrar gönder | Şifreli bir mesajı kopyalayıp yeniden gönderir (replay). | Alıcı: **"tekrar gönderilmiş mesaj reddedildi"** — aynı IV daha önce görülmüş. |

3. saldırıda CA, "Saldirgan" kimliği için onay sorar; gösterim için **Evet** deyin.

![Saldırgan ekranı](gorseller/3-saldirgan.png)

### 7.3 İlk sürümden sonra kapatılan iki açık

Projeyi yayınlamadan önce yeniden incelerken, yukarıdaki beş testin yakalamadığı iki açık bulundu ve kapatıldı:

| Açık | Ne yapılabiliyordu? | Çözüm |
|---|---|---|
| **CA kimlik kontrolü yapmıyordu** | Saldırgan CA'dan "Client2" adına *geçerli* sertifika alıp iki tarafla ayrı ayrı anahtar kurabiliyor, yani araya tamamen girebiliyordu. | Sertifika isteği imzalı olmalı (anahtar kanıtı) ve CA görevlisi parmak izini karşılaştırıp onaylamalı. Aynı kimlik için farklı anahtar gelirse CA ayrıca uyarır. |
| **Yansıtma (reflection)** | A'nın şifreli mesajı A'ya geri gönderilince B'den gelmiş gibi kabul ediliyordu. | Mesajın yönü AES-GCM ek verisi (AAD) olarak etikete katıldı. |

### 7.4 Bilinen sınırlar

- Eğitim projesidir, gerçek iletişimi korumak için kullanılmamalıdır.
- CA'nın açık anahtarı ağdan alınır; parmak izi CA ekranıyla gözle karşılaştırılmalıdır.
- Güvenlik, CA görevlisinin parmak izini gerçekten karşılaştırmasına bağlıdır.
- Aşama 2'deki E(PR_A, Km) adımı temel şemayı göstermek için dolgusuz (textbook) RSA ile yapılır; gerçek sistemde RSA-PSS imzası kullanılır.
- Sertifika iptali (CRL/OCSP) ve ileriye dönük gizlilik (forward secrecy) yoktur.
- Araya giren biri mesajları okuyamaz ama iletmeyip düşürebilir; düşen mesaj yalnızca ✓✓ gelmemesinden anlaşılır.

### 7.5 Testler

```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

Testler pencere açmadan gerçek protokolü çalıştırır; sahte sertifika, yanlış kimlik, tekrar gönderme, değiştirme, yansıtma ve sahte onay saldırılarını dener.

---

## 8. Sık sorulan sorular

**Sohbet sırasında CA'da neden hiçbir şey olmuyor?** Çünkü olmaması gerekir. CA sadece başta
sertifika verir; konuşma Client 1 ile Client 2 arasında doğrudan geçer. CA bile mesajları göremez.

**Nonce ne işe yarar?** Mesajın taze olduğunu kanıtlar ve eski mesajların tekrar gönderilmesini
(replay) engeller. Ayrıca karşı tarafın gizli anahtarı gerçekten elinde tuttuğunu gösterir.

**4. adımda neden iki kez şifreleme var?** İç katman (PR_A) kimlik doğrulama, dış katman (PU_B) gizlilik sağlar.

**Neden Km ve Ks ayrı?** RSA yavaştır ve bir kez kullanılarak uzun ömürlü Km kurulur. Her oturum için
hızlı AES ile yeni bir Ks üretilir. Bir Ks ele geçirilse bile sadece o oturum açığa çıkar.

**"CA'ya ulaşılamadı" hatası alıyorum.** CA başlatıldı mı, IP doğru mu, bilgisayarlar aynı ağda mı?
Güvenlik duvarını test etmek için: `Test-NetConnection <CA IP> -Port 5000` (PowerShell).
Gerekirse CA bilgisayarında yönetici PowerShell'de:
`New-NetFirewallRule -DisplayName "SertifikaOtoritesi" -Direction Inbound -Protocol TCP -LocalPort 5000,6000,7000 -Action Allow`
(İşiniz bitince silmek için: `Remove-NetFirewallRule -DisplayName "SertifikaOtoritesi"`)

**"Sertifika süresi geçerli değil" hatası.** Bilgisayarların saatleri farklı; saati otomatik ayarlayın.

---

## Lisans

© 2026 **Muhammed Sakzeki**. Tüm hakları saklıdır. Kod incelenebilir ve kişisel olarak denenebilir; yazılı izin olmadan kopyalanamaz, değiştirilemez, dağıtılamaz veya başka bir projede kullanılamaz. Ayrıntılar: [LICENSE](LICENSE)
