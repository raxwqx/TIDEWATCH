# TIDEWATCH 🌊

**Rust ile yazılmış çevrimdışı Linux log tehdit avcılığı ve olay triyajı.**

[![Rust](https://img.shields.io/badge/Rust-1.85%2B-58A6FF?logo=rust\&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-58A6FF?logo=linux\&logoColor=white)](https://www.linux.org/)
[![License](https://img.shields.io/badge/License-MIT-58A6FF?logo=opensourceinitiative\&logoColor=white)](LICENSE)
[![Rust CI](https://img.shields.io/github/actions/workflow/status/raxwqx/TIDEWATCH/ci.yml?label=Rust%20CI\&logo=githubactions\&logoColor=white\&color=58A6FF)](https://github.com/raxwqx/TIDEWATCH/actions/workflows/ci.yml)

[English](README.md) | **Türkçe**

TIDEWATCH, Linux kimlik doğrulama ve sistem loglarını analiz eden, yerel öncelikli bir komut satırı aracıdır. Klasik authlog/syslog, ISO-8601 önekli syslog ve JSON Lines (JSONL) kayıtlarını normalleştirilmiş olaylara dönüştürür, yapılandırılabilir TOML tespit kurallarını değerlendirir, ilgili etkinlikleri zaman içinde ilişkilendirir ve kanıta dayalı bulguları terminal veya JSON biçiminde üretir. 0.3.0 sürümü analiste yönelik iki yeni görünüm ekler: **Tide Gauge** hangi kuralların neredeyse tetiklendiğini ve ayarların sonucu nasıl değiştireceğini gösterir; **Fog Bank** ise ayrıştırıcı görünürlüğünü, eksik alanları, zaman damgası boşluklarını ve sıralamayı denetler.

Savunma amaçlı güvenlik araştırmaları, olay müdahalesi pratiği ve sahip olduğunuz ya da inceleme yetkiniz bulunan logların tekrarlanabilir triyajı için tasarlanmıştır.

> **Analist notu:** Bir tespit, ihlal kanıtı değil bir inceleme ipucudur. Bulguları çevredeki telemetri, beklenen yönetici etkinliği ve kurum politikasıyla doğrulayın.

## İçindekiler

* [Neden TIDEWATCH](#neden-tidewatch)
* [Yetenekler](#yetenekler)
* [Tespit kapsamı](#tespit-kapsamı)
* [Nasıl çalışır](#nasıl-çalışır)
* [Gereksinimler](#gereksinimler)
* [Derleme ve kurulum](#derleme-ve-kurulum)
* [Hızlı başlangıç](#hızlı-başlangıç)
* [Komut satırı referansı](#komut-satırı-referansı)
* [Giriş biçimleri](#giriş-biçimleri)
* [Tespit kuralları](#tespit-kuralları)
* [Olay özeti](#olay-özeti)
* [Tide Gauge: neredeyse tetiklenenler ve karşı-olgu analizi](#tide-gauge-neredeyse-tetiklenenler-ve-karşı-olgu-analizi)
* [Fog Bank: görünürlük ve kronoloji denetimi](#fog-bank-görünürlük-ve-kronoloji-denetimi)
* [Raporlar ve kanıtlar](#raporlar-ve-kanıtlar)
* [Test ve geliştirme](#test-ve-geliştirme)
* [Mimari](#mimari)
* [Sınırlamalar](#sınırlamalar)
* [Sorumlu kullanım ve veri işleme](#sorumlu-kullanım-ve-veri-işleme)
* [Yol haritası fikirleri](#yol-haritası-fikirleri)
* [Lisans](#lisans)

## Neden TIDEWATCH

Güvenlik logları, ilişkili olaylar birlikte incelenebildiğinde en yararlı hale gelir. TIDEWATCH küçük ve şeffaf bir tespit hattına odaklanır: **neyin eşleştiğini, hangi kaynak satırların bulguyu desteklediğini ve bulguyu hangi kuralın ürettiğini** görmek kolaydır.

* **Tasarım gereği çevrimdışı:** yerel dosyaları veya standart girdiyi okur; uzak makinelere bağlanmaz, log verisi yüklemez.
* **Kanıt odaklı çıktı:** bulgular kaynak satır numaralarını, olay mesajlarını, varsa zaman damgalarını, gruplama anahtarlarını ve yapılandırılmış MITRE ATT&CK referanslarını korur.
* **Yapılandırılabilir tespitler:** her eşik değişikliği için Rust kodunu düzenlemek yerine TOML kurallarını düzenleyin.
* **Yalnızca hüküm değil, kural hassasiyeti:** `--sensitivity` neredeyse tetiklenen grupları gösterir ve aday eşik/pencere değişikliklerini gerçek ayrıştırılmış girdi üzerinde yeniden çalıştırır.
* **Görünürlük dürüstlüğü:** `--blind-spots` ayrıştırıcı kapsamını, eksik pivotları, zaman damgası boşluklarını ve sıra dışı olayları raporlar; her satırın eşit anlaşıldığını varsaymaz.
* **Otomasyona uygun:** JSON raporları ve önem derecesine dayalı çıkış kodları betikler ve CI iş akışlarıyla uyumludur.
* **Test edilebilir temel:** ayrıştırma ve korelasyon mantığı, komut satırı arayüzüne sıkı bağlı olmadan birim ve CLI entegrasyon testleriyle ayrı modüllerde tutulur.
* **Olay özeti (0.2.0):** `--summary` ile zaman aralığını, olay türü dağılımını ve en yoğun kaynak IP/kullanıcıları tek bakışta görün.

## Yetenekler

| **Alan**             | **Mevcut yetenek**                                                                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Girişler             | Yaygın Linux authlog/syslog metni (klasik BSD ve ISO-8601 önekli başlıklar) ve JSON Lines (JSONL)                                                      |
| Normalleştirme       | Olay türü, ayrıştırılabilirse zaman damgası, host, program, PID, kullanıcı, kaynak IP, komut, mesaj ve özgün satır numarası                            |
| Tespit               | Eşik pencereleri ve başarısızlık-sonra-başarı sıra korelasyonu                                                                                         |
| Kural gruplama       | Kaynak IP, kullanıcı adı veya kaynak IP ve kullanıcı adı birleşimi                                                                                     |
| Olay özeti           | İsteğe bağlı `--summary`; zaman aralığı, tür sayıları ve `--top` ile sınırlanan kaynak IP/kullanıcı sıralamaları                                      |
| Kural hassasiyeti    | İsteğe bağlı `--sensitivity` (Tide Gauge): neredeyse tetiklenen gruplar ve karşı-olgu eşik/pencere ayar sonuçları, `--top` ile sınırlı                     |
| Görünürlük denetimi  | İsteğe bağlı `--blind-spots` (Fog Bank): görünürlük skoru, eksik alanlar, sıra dışı olaylar, en büyük zaman boşluğu ve en sık sınıflandırılamayan programlar |
| Zaman işleme         | UTC'ye normalize edilen ofsetli ISO-8601; yıl içermeyen klasik syslog zaman damgaları için `--year`                                                    |
| Sonuçlar             | İnsan tarafından okunabilir terminal raporu veya yapılandırılmış JSON (şema sürümü `3`)                                                                 |
| İş akışı entegrasyonu | Standart girdi, çıktı dosyası ve yapılandırılabilir önem derecesi çıkış eşiği                                                                          |
| ATT&CK bağlamı       | İlgili paket kurallarına eklenmiş teknik kimlikleri                                                                                                    |

## Tespit kapsamı

TIDEWATCH, [`rules/default.toml`](https://github.com/raxwqx/TIDEWATCH/blob/main/rules/default.toml) içinde başlangıç kurallarıyla gelir. Eşikler bilinçli olarak yapılandırılabilir ve ortama göre ayarlanmalıdır.

| **Kural**     | **Önem**  | **Neyi işaretler**                                              | **Varsayılan mantık**                                                                          |
| ------------- | --------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `SSH-001`     | Yüksek    | Tek kaynaktan SSH kimlik doğrulama hatası patlaması             | 300 saniye içinde 8 hata, kaynak IP'ye göre gruplanır                                          |
| `SSH-002`     | Kritik    | Tekrarlanan hatalardan sonra SSH giriş başarısı                 | 600 saniye içinde 5 hata ardından yapılandırılmış başarı olayı, kaynak IP'ye göre gruplanır     |
| `SSH-003`     | Yüksek    | root için başarılı SSH girişi                                   | Tek eşleşen olay                                                                               |
| `SSH-004`     | Orta      | Tek kaynaktan tekrarlanan geçersiz SSH kullanıcı adları         | 300 saniye içinde 5 geçersiz kullanıcı olayı, kaynak IP'ye göre gruplanır                      |
| `ACCOUNT-001` | Orta      | Yerel hesap oluşturma olayı                                     | Tek eşleşen olay, kullanıcı adına göre gruplanır                                               |
| `PRIV-001`    | Orta      | Bir kullanıcı tarafından kaydedilen sudo komutu patlaması       | 300 saniye içinde 10 olay, kullanıcı adına göre gruplanır                                      |

Bu kurallar doğrulanmış saldırıları değil, incelemeye değer desenleri tanımlar. Meşru yöneticiler, otomasyon, test etkinliği ve yanlış yapılandırılmış istemciler benzer bulgular üretebilir.

## Nasıl çalışır

```text
Yerel log dosyası veya standart girdi
             |
             v
   Biçim seçimi ve ayrıştırma
             |
             v
     Normalleştirilmiş olaylar
       /             \
      v               v
 İsteğe bağlı özet   İsteğe bağlı Fog Bank denetimi
 (--summary)         (--blind-spots)
             |
             v
    TOML kural yükleme/doğrulama
             |
             v
  Eşik ve sıra korelasyonu
             |
             +--> İsteğe bağlı Tide Gauge hassasiyeti (--sensitivity)
             |
             v
     Kanıta dayalı bulgular
          /          \
         v            v
   Terminal metni   JSON raporu
```

Hat, tek tek aşamaların komut satırı işleyişine sıkı bağlı kalmadan test edilip genişletilebilmesi için bilinçli olarak yalındır. Tide Gauge karşı-olgu değerlendirmesi için aynı tespit motorunu yeniden kullanır; Fog Bank ise normalleştirilmiş akışı ve ayrıştırıcı istatistiklerini okur.

## Gereksinimler

* Linux veya desteklenen bir Rust araç zincirine sahip başka bir ortam.
* `Cargo.toml` içinde belirtilen Rust 1.85 veya daha yeni sürüm.
* Okunabilir bir log dosyası veya standart girdiye aktarılmış bir akış.

## Derleme ve kurulum

Depoyu klonlayıp optimize edilmiş ikiliyi derleyin:

```bash
git clone https://github.com/raxwqx/TIDEWATCH.git
cd TIDEWATCH
cargo build --release
```

Çalıştırılabilir dosya `target/release/tidewatch` yoluna yazılır. Depo dizininden çalıştırabilir veya ikiliyi `PATH` içindeki bir dizine kopyalayabilirsiniz.

Normal dosya analizi için arka plan servisi, ayrıcalıklı hizmet veya ağ bağlantısı gerekmez. Korumalı sistem loglarını okumak uygun yerel izinler gerektirebilir.

## Hızlı başlangıç

### 1. Paketle gelen kimlik doğrulama logu örneğini analiz edin

```bash
cargo run --release -- --input examples/sample-auth.log
```

Örnek, sentetik eğitim verisidir. Rapor biçimini ve paket tespitleri tanımak için güvenle kullanılabilir.

### 2. JSON raporu kaydedin

```bash
cargo run --release -- \
  --input examples/sample-auth.log \
  --output-format json \
  --output report.json
```

### 3. JSONL örneğini analiz edin

```bash
cargo run --release -- \
  --input examples/sample-jsonl.jsonl \
  --format jsonl \
  --output-format json
```

### 4. Logları standart girdiden okuyun

```bash
cat /var/log/auth.log | target/release/tidewatch --format authlog
```

Dosyayı doğrudan `--input /yol/logdosyasi` ile de yönlendirebilirsiniz. Yalnızca erişim yetkiniz olan logları kullanın.

### 5. Uyarıları incelemeden önce olay akışını özetleyin

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --summary \
  --top 5
```

`--summary`, girdiye dair kompakt bir genel bakış ekler: gözlenen zaman aralığı, zaman damgası kapsamı, olay türü sayıları ve en yoğun kaynak IP'ler ile kullanıcı adları. Hem metin hem JSON raporlarında çalışır.

### 6. Önem eşiği aşıldığında sıfır olmayan durum döndürün

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --fail-on-severity high
```

Çıkış kodları:

| **Kod** | **Anlam**                                                                                         |
| ------- | ------------------------------------------------------------------------------------------------- |
| `0`     | Analiz tamamlandı ve seçilen önem eşiğini karşılayan uyarı yok, ya da eşik yapılandırılmadı       |
| `1`     | Yürütme veya girdi hatası oluştu                                                                  |
| `2`     | En az bir uyarı `--fail-on-severity` değerini karşıladı veya aştı, ya da `--fail-on-malformed` ile bozuk JSONL bulundu |

JSONL otomasyonu için `--fail-on-malformed`, bozuk satırlar varken kısmi raporu yine de üretirken durum `2` döndürür. Bozuk satırlar raporda sınıflandırılmamış olaylar olarak görünmeye devam eder.

```bash
target/release/tidewatch \
  --input events.jsonl \
  --format jsonl \
  --output-format json \
  --fail-on-malformed
```

### 7. Neredeyse tetiklenenleri ve ayar etkisini görün (Tide Gauge)

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --sensitivity \
  --top 5
```

`--sensitivity` kural bazında bir hassasiyet görünümü ekler: eşiğin altında kalan neredeyse tetiklenen gruplar ve daha düşük eşik ya da daha geniş pencerenin kaç ek uyarı üreteceğini gösteren karşı-olgu değerlendirmeleri. Uyarıları veya çıkış durumunu değiştirmez. JSON raporlarında aynı veri `sensitivity` nesnesindedir.

### 8. Ayrıştırıcı görünürlüğünü ve kronolojiyi denetleyin (Fog Bank)

```bash
target/release/tidewatch \
  --input examples/sample-iso-syslog.log \
  --summary \
  --blind-spots
```

`--blind-spots` görünürlük skorunu, ayrıştırıcı kapsamını, eksik host/program/kullanıcı/kaynak IP/zaman damgası sayılarını, sıra dışı olayları, en büyük sessiz zaman boşluğunu ve en yoğun sınıflandırılamayan programları ekler. JSON raporlarında aynı veri `blind_spots` nesnesindedir. Ayrıştırılmış akışın size söyleyemediklerini görünür kılar; hiç loglanmamış satırları tespit ettiğini iddia etmez.

### 9. Klasik syslog yılını sabitleyin veya ISO-8601 başlıkları kullanın

Klasik BSD syslog zaman damgaları yılı içermez. Geçmiş logları incelerken veya yıl sınırında yılı açıkça sabitleyin:

```bash
target/release/tidewatch \
  --input /var/log/auth.log \
  --year 2024 \
  --summary
```

`--year` `1970` ile `9999` arasında değer alır ve yalnızca klasik syslog zaman damgalarına uygulanır. ISO-8601 önekli syslog satırları yılı ve isteğe bağlı UTC ofsetini zaten taşır; ofsetler UTC'ye normalize edilir. Paketteki örneği deneyin:

```bash
target/release/tidewatch \
  --input examples/sample-iso-syslog.log \
  --summary
```

## Komut satırı referansı

CLI seçeneklerini görmek için `tidewatch --help` veya `cargo run -- --help` çalıştırın.

| **Seçenek**                     | **Varsayılan**  | **Açıklama**                                                                                       |
| ------------------------------- | --------------- | -------------------------------------------------------------------------------------------------- |
| `-i, --input <PATH>`            | `-`              | Girdi dosyası yolu; `-` standart girdiyi okur                                                                       |
| `--format <FORMAT>`             | `auto`           | Ayrıştırıcı seçimi: `auto`, `authlog` veya `jsonl`                                                                 |
| `--year <YEAR>`                 | Geçerli UTC yılı | Yıl içermeyen klasik syslog zaman damgalarına atanacak yıl (1970-9999); ISO syslog ve JSONL için yok sayılır        |
| `--rules <PATH>`                | Paket kurallar   | Özel TOML kural dosyası yükle                                                                                      |
| `--output-format <FORMAT>`      | `text`           | Çıktı biçimi: `text` veya `json`                                                                                   |
| `-o, --output <PATH>`           | Standart çıktı   | Raporu standart çıktı yerine dosyaya yaz                                                                           |
| `--fail-on-severity <SEVERITY>` | Kapalı           | Herhangi bir bulgu `info`, `low`, `medium`, `high` veya `critical` eşiğini karşılarsa `2` ile çık                  |
| `--include-events`              | Kapalı           | JSON çıktısına normalleştirilmiş olayları ekle; `--output-format json` gerektirir                                  |
| `--summary`                     | Kapalı           | Zaman aralığı, tür sayıları ve üst sıralamalar içeren olay özeti ekle                                              |
| `--top <N>`                     | `5`              | `--summary`, `--sensitivity` veya `--blind-spots` ile her sıralı listede gösterilecek kayıt sayısı; 1-100 arası    |
| `--sensitivity`                 | Kapalı           | Tide Gauge ekle: neredeyse tetiklenen gruplar ve karşı-olgu eşik/pencere ayar sonuçları                            |
| `--blind-spots`                 | Kapalı           | Fog Bank ekle: görünürlük skoru, eksik alanlar, zaman boşlukları, sıralama denetimi ve sınıflandırılamayan programlar |
| `--fail-on-malformed`           | Kapalı           | JSONL girdisinde bozuk satır varsa durum `2` ile çık; kısmi rapor yine de üretilir                                 |

Örnek yardım komutu:

```bash
cargo run -- --help
```

## Giriş biçimleri

### Linux authlog / syslog tarzı metin

TIDEWATCH, klasik BSD syslog başlıklarını ve ISO-8601 önekli syslog başlıklarını tanır; aşağıdakine benzer yaygın kimlik doğrulama mesajlarını işler:

```text
Oct  9 19:01:01 lab-host sshd[2101]: Failed password for analyst from 203.0.113.77 port 50101 ssh2
2026-10-09T22:01:01.250+03:00 lab-host sshd[2101]: Failed password for analyst from 203.0.113.77 port 50101 ssh2
```

ISO biçimi de klasik biçim gibi host, program, PID, zaman damgası ve mesajı ayrıştırır; varsa UTC ofseti UTC'ye normalize edilir. Ofset içermeyen zaman damgası saf (naive) zaman damgası olarak kalır. ISO syslog ayrıştırması yaygın `zaman damgası host program[pid]: mesaj` düzenini hedefler; RFC 5424 yapılandırılmış veri dilbilgisinin tamamını kapsamaz.

Sınıflandırma desteklenen mesaj desenlerine dayanır. Ayrıştırıcının tanımadığı mesajlar sessizce atılmak yerine `other` olayı olarak görünür kalır. Baştaki UTF-8 BOM, otomatik algılama ve ayrıştırmadan önce kaldırılır.

**Zaman damgası uyarısı:** klasik syslog zaman damgaları genellikle hem yılı hem saat dilimini içermez. TIDEWATCH varsayılan olarak geçerli UTC yılını ya da `--year <YYYY>` (1970-9999) ile verilen yılı atar ve bunu tek bir çalıştırmada bir kez çözümler. Özgün saat dilimi yalnızca satırdan çıkarılamaz. Hostlar veya yıl sınırları arasında korelasyon kurarken dikkatli olun. `--year`, zaten yıl içeren ISO syslog veya JSONL satırlarını etkilemez.

### JSON Lines (JSONL)

JSONL girdisi, satır başına bir JSON nesnesi içerir. Ayrıştırıcı öncelikle `message` alanını tercih eder; ayrıca `MESSAGE`, `msg`, `event.message` ve `event.original` alanlarını tanır. İsteğe bağlı alanlar `timestamp`, `host`, `program`, `pid`, `user`, `source_ip`, `command` ve `event_type` olabilir.

Düz anahtarların yanı sıra iç içe alanlar da desteklenir. Yaygın eşlemeler: `host.name`, `process.name`, `process.pid`, `process.command_line`, `user.name`, `source.ip`, `client.ip`, `event.kind` ve `event.action`. Bir nokta içeren gerçek anahtar varsa, düz anahtar önceliklidir.

RFC 3339, sayısal UTC ofsetli ISO benzeri dizeler, ofsetsiz saf ISO benzeri dizeler ve tam sayı ya da ondalıklı epoch zaman damgaları desteklenir. Ofsetli zaman damgaları UTC'ye normalize edilir; saf zaman damgaları saf kalır. `__REALTIME_TIMESTAMP` mikrosaniye olarak yorumlanır. Bozuk bir JSON satırı sayılır ve raporda sınıflandırılmamış bir olay olarak korunur. Otomasyonun bozuk bir satırı durum `2` koşulu olarak görmesini istiyorsanız `--fail-on-malformed` kullanın; kısmi rapor yine üretilir. Baştaki UTF-8 BOM kabul edilir.

Örnek için [`examples/sample-jsonl.jsonl`](https://github.com/raxwqx/TIDEWATCH/blob/main/examples/sample-jsonl.jsonl) dosyasına bakın.

### ISO syslog örneği

[`examples/sample-iso-syslog.log`](https://github.com/raxwqx/TIDEWATCH/blob/main/examples/sample-iso-syslog.log) `+03:00` ofsetli sentetik ISO önekli satırlar içerir; zaman damgaları raporlarda UTC'ye normalize edilir. Bu örnek üzerinde bir denetim için [Fog Bank](#fog-bank-görünürlük-ve-kronoloji-denetimi) bölümüne bakın.

## Tespit kuralları

Paket kurallar [`rules/default.toml`](https://github.com/raxwqx/TIDEWATCH/blob/main/rules/default.toml) içinde tanımlıdır. Özel bir kural dosyası mevcut tespitleri ayarlayabilir veya desteklenen olay türlerinin yeni birleşimlerini ekleyebilir.

Desteklenen koşullar:

* `threshold`: `window_seconds` içinde `threshold` değerine ulaşan eşleşen olay grubunu bulur.
* `failure_then_success`: aynı grup anahtarından yapılandırılmış sayıda eşleşen olayı ve ardından zaman penceresi içinde yapılandırılmış başarı olay türlerinden birini bulur.

Desteklenen `group_by` değerleri `source_ip`, `user` ve `source_ip_user` şeklindedir. Zaman penceresi ve sıra tespitleri ayrıştırılabilir zaman damgaları gerektirir. Tek olaylı kurallar zaman damgası olmadan da çalışabilir; bir grupta hem zaman damgalı hem de zaman damgasız olay varsa uyarı zaman damgalı olayı tercih eder. Her iki korelasyon penceresi de sınırda kapsayıcıdır.

Kural dosyaları bilinmeyen alanları reddeder. `threshhold = 8` gibi bir yazım hatası sessizce yok sayılmak yerine doğrulamayı başarısız kılar; bu da özel kural incelemesini daha güvenli hale getirir.

### Örnek özel kural

```toml
version = 1

[[rules]]
id = "CUSTOM-SSH-001"
name = "Tek kaynaktan tekrarlanan SSH hataları"
description = "Tek bir kaynak IP'den gelen tekrarlanan SSH kimlik doğrulama hatalarını inceleyin."
severity = "high"
condition = "threshold"
event_kinds = ["ssh_auth_failure"]
threshold = 6
window_seconds = 180
group_by = "source_ip"
mitre = ["T1110.001"]
enabled = true
```

Kuralı örneğin `my-rules.toml` olarak kaydedin, ardından çalıştırın:

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --rules my-rules.toml
```

`failure_then_success` için ayrıca `success_event_kinds` ayarlayın; örneğin `["ssh_auth_success", "ssh_root_login"]`. Tam şema ve korelasyon anlamları [`docs/DETECTION_RULES.md`](https://github.com/raxwqx/TIDEWATCH/blob/main/docs/DETECTION_RULES.md) içinde belgelenmiştir.

### Kural davranışı ve ayarlama

* Kural kimlikleri benzersiz ve boş olmamalıdır; geçersiz kural yapılandırması hata döndürür.
* Bilinmeyen kural alanları reddedilir; yanlış yazılmış bir seçenek bir tespiti sessizce devre dışı bırakamaz.
* Bir eşik kuralı, ilk uygun zaman penceresi gözlendiğinde kural/grup anahtarı başına en fazla bir uyarı üretir.
* Kanıtlar, yapılandırılmış eşiğe ulaşmak veya sırayı tamamlamak için kullanılan olayları içerir.
* ATT&CK referansları inceleme bağlamı sağlar; bir tekniğin kullanıldığını kanıtlamaz.
* Eşikleri hem olumlu hem olumsuz örneklerle ayarlayarak gürültüyü ve yanlış pozitifleri anlayın. Gerçek girdi üzerinde neredeyse tetiklenen grupları ve karşı-olgu eşik/pencere değişikliklerini görmek için `--sensitivity` ([Tide Gauge](#tide-gauge-neredeyse-tetiklenenler-ve-karşı-olgu-analizi)) kullanın.

## Olay özeti

Normalleştirilmiş olay akışına analist odaklı bir genel bakış eklemek için `--summary` kullanın. Özellikle çok sayıda arka plan etkinliği içeren loglarda, tek tek uyarıları okumadan önce yararlıdır.

```bash
target/release/tidewatch --input /var/log/auth.log --summary --top 5
```

Metin raporuna şu bilgileri içeren bir `Event overview` bloğu eklenir:

* ilk ve son ayrıştırılabilir zaman damgaları ile gözlenen süre,
* zaman damgası olan ve olmayan olay sayıları,
* her normalleştirilmiş olay türü için sayılar,
* `--top` ile sınırlanan en yoğun kaynak IP'ler ve kullanıcı adları.

JSON çıktısında aynı veriler, `--include-events` gerekmeden `event_summary` nesnesi olarak görünür:

```json
{
  "event_summary": {
    "events_total": 18,
    "events_with_timestamp": 18,
    "events_without_timestamp": 0,
    "first_timestamp": "2026-10-09T19:01:01",
    "last_timestamp": "2026-10-09T19:03:08",
    "duration_seconds": 127,
    "by_kind": { "ssh_auth_failure": 8, "ssh_invalid_user": 5 },
    "top_source_ips": [{ "value": "203.0.113.77", "count": 14 }],
    "top_users": [{ "value": "analyst", "count": 2 }]
  }
}
```

`--top` 1 ile 100 arasında değer alır ve varsayılanı 5'tir. Eşit sayımlar değere göre sıralanır; böylece çıktı belirleyici kalır. Özet yalnızca ayrıştırılmış olayları yansıtır; kural ayarlamasının veya uyarı incelemesinin yerini tutmaz. Aynı `--top` sınırı [Tide Gauge](#tide-gauge-neredeyse-tetiklenenler-ve-karşı-olgu-analizi) bölümünde kural başına neredeyse tetiklenen grupları ve [Fog Bank](#fog-bank-görünürlük-ve-kronoloji-denetimi) bölümünde sınıflandırılamayan program kayıtlarını da sınırlar.

## Tide Gauge: neredeyse tetiklenenler ve karşı-olgu analizi

`--sensitivity`, uyarıları tamamlayan bir kural ayarlama görünümü ekler. Standart tespitler “ne tetiklendi?” sorusunu yanıtlar. Tide Gauge ise “neyin tetiklenmesine az kaldı ve hangi tek parametreli değişiklik daha fazla uyarı üretirdi?” sorusunu yanıtlar.

```bash
target/release/tidewatch --input examples/sample-auth.log --sensitivity --top 5
```

Etkin her kural için metin raporu temel uyarı sayısını, neredeyse tetiklenen grupları ve karşı-olgu sonuçlarını gösterir. JSON raporları aynı veriyi `sensitivity` altında sunar:

* **Neredeyse tetiklenen gruplar (eşik kuralları):** eşiğe ulaşmayan, eksik miktar, gözlenen tepe ve gereken pencereye göre sıralanan gruplar. `observed_peak`, herhangi bir yapılandırılmış pencere içindeki en yüksek eşleşen olay sayısıdır. `threshold > 1` için tespit davranışıyla uyumlu olarak zaman damgalı olaylar gerekir. `threshold = 1` kurallarında neredeyse tetiklenen grup olmaz; çünkü gruplanmış tek eşleşme zaten uyarı üretir.
* **Neredeyse tetiklenen gruplar (`failure_then_success` kuralları):** yapılandırılmış geriye bakış penceresi içinde eşikten daha az eşleşen başarısızlık içeren bir başarı olayı. `observed_peak`, bir başarıdan önce pencerede görülen en yüksek başarısızlık sayısıdır. Daha önce yeterince başarısızlık varsa ve eşiğe yalnızca daha geniş pencereyle ulaşılabiliyorsa grup `observed_peak: 0` ile görünebilir; bu durumda `min_threshold_to_alert` atlanır ve `min_window_seconds` doldurulur.
* **Ayar alanları:** `shortfall`, mevcut mantık içinde eksik kalan eşleşen olay sayısıdır; `min_threshold_to_alert`, (sıfır olmayan bir tepe varsa) mevcut pencereyle grubu tetikleyecek en yüksek eşiktir; `min_window_seconds`, yeterli olay varsa eşiğe ulaşmak için gereken en küçük pencere uzunluğudur.
* **Karşı-olgular:** kural klonlanıp aday daha düşük eşiklerle (`threshold - 1`, yaklaşık yarısı, `1` ve neredeyse tetiklenen tepe değerleri) ve daha geniş pencerelerle (`+%25`, `+%50`, `+%100`) yeniden çalıştırılır. Yalnızca ek uyarı üreten değişiklikler listelenir. `alerts` değiştirilmiş kuralın toplamıdır; `additional_alerts` temel çizgiye göre kazanımdır.

Karşı-olgular verilen girdi üzerinde yapılan deneylerdir, evrensel öneriler değildir. Yalnızca tek parametreli değişiklikleri kapsar, kurallar arası uyarı etkileşimlerini yok sayar ve yalnızca ayrıştırıcının tanıdığı olayları görür. Kuralları hem olumlu hem olumsuz örneklerle ayarlayın ve ortaya çıkan uyarıları inceleyin. `--top`, kural başına gösterilen neredeyse tetiklenen grup sayısını sınırlar (varsayılan 5, 1-100); karşı-olgu eşik adayları bu raporlanan tepeleri kullanır.

Kısaltılmış JSON örneği:

```json
{
  "sensitivity": {
    "rules": [
      {
        "rule_id": "SSH-001",
        "condition": "threshold",
        "threshold": 8,
        "window_seconds": 300,
        "group_by": "source_ip",
        "baseline_alerts": 0,
        "near_misses": [
          {
            "group": "203.0.113.50",
            "observed_peak": 7,
            "shortfall": 1,
            "min_threshold_to_alert": 7,
            "min_window_seconds": 340
          }
        ],
        "counterfactuals": [
          { "change": "threshold 8 -> 7", "alerts": 1, "additional_alerts": 1 },
          { "change": "window_seconds 300 -> 375 (+25%)", "alerts": 1, "additional_alerts": 1 }
        ]
      }
    ]
  }
}
```

Gerçek kural nesneleri ayrıca `name` ve `severity` içerir. `--sensitivity` hem metin hem JSON raporlarında çalışır, `--include-events` gerektirmez ve uyarıları veya çıkış kodlarını asla değiştirmez.

## Fog Bank: görünürlük ve kronoloji denetimi

`--blind-spots`, ayrıştırılmış akışın gözlemlenebilirlik denetimini ekler. Triyajı dürüst tutmayı amaçlar: düşük uyarı sayısı temiz bir hosta işaret edebileceği gibi ayrıştırıcının anlamadığı satırlara, eksik zaman damgalarına veya birbiriyle uyuşmayan saatlere de işaret edebilir.

```bash
target/release/tidewatch \
  --input examples/sample-iso-syslog.log \
  --summary \
  --blind-spots
```

Metin raporu bir `Fog Bank` bloğu ekler; JSON raporları aynı veriyi `blind_spots` altında sunar:

* `visibility_score` (0-100): ayrıştırılmış olaylar üzerinden `floor((50 * classified + 30 * with_timestamp + 20 * coherent) / events_total)` ile hesaplanan, 100 ile sınırlanan ağırlıklı yapısal skor; burada `coherent = with_timestamp - out_of_order_events`. Boş girdi `0` alır. Eksik host, program, kullanıcı veya kaynak IP alanları raporlanır ancak düşülmez; çünkü bazı meşru olay türleri bu alanları taşımaz (örneğin yerel hesap değişikliklerinde kaynak IP yoktur).
* Ayrıştırıcı kapsamı: `events_total`, `classified_events`, `unclassified_events` ve `malformed_json_lines`.
* Eksik alanlar: zaman damgası, host, program, kullanıcı ve kaynak IP içermeyen olay sayıları.
* Kronoloji: `out_of_order_events`, dosya sırasında bir önceki zaman damgalı olaydan daha eski olan zaman damgalı olayları sayar; `max_backward_seconds` en büyük geriye sıçramadır. `largest_gap`, kronolojik olarak sıralanmış komşu zaman damgaları arasındaki en büyük aralıktır (`start`, `end`, `seconds`); iki zaman damgasından az varsa atlanır.
* Ayrıştırıcı kör noktaları: `top_unclassified_programs`, `other` olaylarına iliştirilmiş en sık programları `--top` ile sınırlı olarak listeler; program adı ayrıştırılamadıysa `(unknown)` kullanılır.

Kısaltılmış JSON örneği:

```json
{
  "blind_spots": {
    "visibility_score": 76,
    "events_total": 3,
    "classified_events": 2,
    "unclassified_events": 1,
    "malformed_json_lines": 0,
    "events_with_timestamp": 3,
    "events_without_timestamp": 0,
    "events_without_host": 0,
    "events_without_program": 0,
    "events_without_user": 1,
    "events_without_source_ip": 1,
    "out_of_order_events": 1,
    "max_backward_seconds": 61,
    "largest_gap": {
      "start": "2026-10-09T19:00:00",
      "end": "2026-10-09T19:01:01",
      "seconds": 61
    },
    "top_unclassified_programs": [{ "value": "custom", "count": 1 }]
  }
}
```

Skor yalnızca ayrıştırma kapsamını, zaman damgası varlığını ve sıralamayı kapsar. Kaynak hostun her ilgili eylemi loglayıp loglamadığını, zaman damgasının doğru olup olmadığını veya sınıflandırılamayan satırın kötü niyetli olup olmadığını bilemez. Eksik alanlar bir olay türü için normal olabilir; sıra dışı veya boşluklu zaman damgaları birden çok hosttan, saat kaymasından ya da klasik syslog yıl çıkarımından kaynaklanabilir. Fog Bank kayıtlarını hüküm değil inceleme hatırlatıcısı olarak değerlendirin. `--blind-spots` hem metin hem JSON raporlarında çalışır, `--include-events` gerektirmez ve uyarıları veya çıkış kodlarını asla değiştirmez.

## Raporlar ve kanıtlar

Metin çıktısı etkileşimli triyaj için tasarlanmıştır. JSON çıktısı otomasyon ve ileri işleme yöneliktir.

Raporlar bir şema sürümü ve araç sürümü, girdi biçimi ve ayrıştırma özeti, uyarılar, önem toplamları ve kanıtlar sağlar. JSON şema sürümü `3`, `--sensitivity` ile üretilen isteğe bağlı `sensitivity` ve `--blind-spots` ile üretilen `blind_spots` nesnelerini, ayrıca şema sürümü `2` ile gelen `--summary` çıktısı `event_summary` nesnesini içerir. İsteğe bağlı bölümler yalnızca istendiğinde eklenir. Her uyarı şunları içerebilir:

* Sabit kural kimliği, başlık, önem derecesi ve analist odaklı açıklama.
* Gözlenen olay sayısı ve varsa kaynak IP veya kullanıcı pivotları.
* Varsa korelasyon başlangıç ve bitiş zamanları.
* Kural için yapılandırılmış MITRE ATT&CK teknik referansları.
* Özgün satır numaraları, olay türleri, varsa zaman damgaları ve kaynak mesajlar.

JSON raporuna normalleştirilmiş olay akışını eklemek için `--output-format json` ile birlikte `--include-events` kullanın.

**Raporları hassas veri olarak ele alın.** Gerçek loglar kullanıcı adları, host adları, IP adresleri, komut satırları ve ham mesajlar içerebilir. Bir raporu yayımlamadan veya herkese açık bir konuya eklemeden önce bu bilgileri gözden geçirin ve redakte edin.

## Test ve geliştirme

Yerel kalite kontrollerini depo kökünden çalıştırın:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Yeniden kontrol etmeden önce Rust biçimlendirmesini uygulamak için:

```bash
cargo fmt
```

GitHub Actions; gönderimler ve pull request'ler için projeyi Ubuntu, Windows ve macOS üzerinde derleyip test eder, ayrıca biçimlendirme, Clippy, sürüm derlemesi ve örnek duman testlerini çalıştırır. Duman testleri klasik authlog ve ISO syslog örneklerinde `--summary`, `--sensitivity` ve `--blind-spots` seçeneklerini, JSONL örneğinde ise JSON çıktısını çalıştırır. Yerel birim ve CLI testleri ayrıştırıcı desenlerini, ISO ofset normalleştirmesini, `--year` seçeneğini, BOM işlemeyi, neredeyse tetiklenen/karşı-olgu mantığını, görünürlük denetimini ve çıkış davranışını kapsar. Yeni bir ayrıştırıcı deseni veya kural eklerken temsili olumlu ve olumsuz örnekler ile zaman damgası ya da eksik alan sınır durumlarını kapsayan testler ekleyin.

## Mimari

Uygulama odaklı Rust modüllerine ayrılmıştır:

| **Modül**   | **Sorumluluk**                                                                                     |
| ----------- | -------------------------------------------------------------------------------------------------- |
| `parser`    | Biçim seçimi, klasik/ISO syslog ve JSONL ayrıştırma, zaman normalleştirme, olay sınıflandırma ve istatistikler |
| `model`     | Normalleştirilmiş olaylar, önem seviyeleri, uyarılar ve kanıt türleri                              |
| `detection` | TOML kural doğrulama, gruplama anahtarları, eşik pencereleri ve sıra korelasyonu                   |
| `insight`   | Tide Gauge neredeyse tetiklenen/karşı-olgu analizi ve Fog Bank görünürlük/kronoloji denetimi        |
| `report`    | İnsan tarafından okunabilir çıktı, JSON rapor oluşturma ve isteğe bağlı analiz bölümleri            |
| `main`      | CLI argümanları, dosya/standart girdi, yıl geçersiz kılma, rapor çıktısı ve çıkış kodları           |

Hat ve tasarım notları için [`docs/ARCHITECTURE.md`](https://github.com/raxwqx/TIDEWATCH/blob/main/docs/ARCHITECTURE.md) dosyasına bakın.

## Sınırlamalar

* TIDEWATCH çevrimdışı bir triyaj yardımcısıdır; tam bir SIEM, EDR veya otomatik olay müdahale platformu değildir.
* Mevcut paket tespitler seçili Linux kimlik doğrulama ve hesap yönetimi desenlerine odaklanır; kapsam kapsamlı değildir.
* Dağıtıma özgü log biçimleri ve yoğun özelleştirilmiş syslog şablonları ayrıştırıcı güncellemeleri gerektirebilir. ISO syslog ayrıştırması yaygın `zaman damgası host program[pid]: mesaj` biçimini kapsar, RFC 5424 yapılandırılmış verisini kapsamaz.
* Eksik, yanlış veya saat dilimi belirsiz zaman damgaları olay sıralamasına ve korelasyona olan güveni azaltır. Klasik syslog satırlarında saat dilimi yoktur; `--year` yalnızca yılı çözer.
* Bazı log alanları eksik veya sahte olabilir. Eşleşen bir kaynak IP veya kullanıcı adı tek başına atıf için yeterli değildir.
* `--summary` sayıları ayrıştırılmış olay akışını tanımlar; ayrıştırıcının tanımadığı mesajlar `other` olarak kalır ve bir pivotu ham logdan daha küçük gösterebilir.
* Tide Gauge neredeyse tetiklenenleri ve karşı-olgular yalnızca ayrıştırılmış olayları ve tek parametreli kural değişikliklerini yansıtır. Kaçırılmış saldırı, istatistiksel anlamlılık veya güvenli eşik kanıtı değil ayar ipuçlarıdır.
* Fog Bank görünürlük skoru verilen akış üzerinde yapısal bir sezgiseldir. Hiç loglanmayanları bilemez; bir hostun ele geçirildiğini veya logun doğruluğunu yargılamaz.
* Paket eşikler başlangıç değerleridir, evrensel politika değildir. Meşru etkinlik uyarı üretebilir ve desteklenmeyen saldırı desenleri tespit edilemeyebilir.
* Araç yalnızca verilen girdiyi analiz eder; logları sürekli toplamaz, bir hostu gerçek zamanlı izlemez veya iyileştirme eylemleri gerçekleştirmez.

## Sorumlu kullanım ve veri işleme

TIDEWATCH'i yalnızca sahip olduğunuz veya açıkça analiz etme yetkiniz bulunan loglarda kullanın. Proje; savunma amaçlı inceleme, güvenlik öğrenimi ve olay triyajı iş akışları için tasarlanmıştır.

TIDEWATCH ağları taramaz, uzak bağlantılar açmaz veya girdi loglarını yüklemez. Kaynak logları ve raporları, geldikleri sistemin erişim ve saklama gereksinimleriyle aynı şekilde koruyun. Hassasiyet çıktısı grup pivot değerleri (IP adresleri veya kullanıcı adları), Fog Bank çıktısı ise `--include-events` olmadan bile sınıflandırılamayan program adları, zaman damgaları ve eksik alan sayıları içerebilir; paylaşmadan önce gözden geçirin.

Bu projeyle ilgili güvenlik açığı bildirimleri için [`SECURITY.md`](https://github.com/raxwqx/TIDEWATCH/blob/main/SECURITY.md) dosyasına başvurun.

## Yol haritası fikirleri

Test ve tasarım incelemesine tabi olmak üzere olası gelecek çalışmalar:

* Ek Linux denetim, RFC 5424 ve kimlik doğrulama log varyantları için daha geniş, örnek destekli ayrıştırma.
* Tespit sınır durumları için daha fazla olumsuz test ve regresyon örneği.
* Kural davranışını belirleyici ve açıklanabilir tutarken ek korelasyon temelleri.
* Daha zengin Tide Gauge karşı-olguları (birleşik eşik/pencere taramaları ve grup bazlı kapsam) ile isteğe bağlı geçmiş hassasiyet karşılaştırması.
* İsteğe bağlı HTML veya zaman çizelgesi odaklı rapor çıktısı.

Bunlar mevcut sürümdeki yetenekler değil, fikirlerdir.

## Lisans

MIT Lisansı altında yayımlanmıştır. [`LICENSE`](LICENSE) dosyasına bakın.
