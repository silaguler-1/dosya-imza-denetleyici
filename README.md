# Dosya İmza/Uzantı Denetleyici

## Projenin amacı

Bu araç, seçilen bir dosyanın veya klasörün içindeki dosyaların ilk baytlarını ikili (`rb`) modda okuyarak dosya türünü Magic Number imzasından belirler. Bulduğu türü dosya uzantısıyla karşılaştırır ve sonuçları JSON raporuna kaydeder.

## Gereksinimler

- Python 3
- Ek paket kurulumu gerekmez. Yalnızca Python standart kütüphanesi kullanılır.
- Kali Linux üzerinde terminalden çalıştırılabilir.

## Çalıştırma

Tek dosya:

```bash
python3 dosya_imza_denetleyici.py 250401406 /home/kali/test_dosyalar/resim.png
```

Klasörün tamamı:

```bash
python3 dosya_imza_denetleyici.py 250401406 /home/kali/test_dosyalar
```

Rapor dosyasını belirleme:

```bash
python3 dosya_imza_denetleyici.py 250401406 /home/kali/test_dosyalar /home/kali/raporlar/sonuc.json
```

Rapor yolu verilmezse çalışma klasörüne `dosya_analiz_raporu.json` adıyla kaydedilir. Klasör taramasında alt klasörler de incelenir. Sembolik bağlantılar takip edilmez.

`OGRENCI_NO` yerine kendi numaranızı yazın. Boyut eşiği (son iki hane + 1) KB olarak hesaplanır; eşiği aşan dosya `Medium` bulgusu alır.

Metasploitable dosyalarını incelemek için dosyaları Kali'ye kopyalayıp orada tarayın.

## Raporun değerlendirilmesi

- `Low`: İmza ve uzantı uyumlu. Bu, dosyanın zararsız olduğunu kesin olarak göstermez.
- `Medium`: İmza bilinmiyor, dosya boş veya dosya okunamadı. Manuel inceleme gerekir.
- `High`: Tespit edilen gerçek dosya türü uzantıyla uyuşmuyor; şüpheli kabul edilir.
- `Critical`: Bu sürümde otomatik olarak üretilmez.

Her bulguda `severity` ve `öneri` alanları bulunur. JSON raporunda ayrıca dosya adı, uzantı, boyut, tespit edilen tür, ilk baytların onaltılık gösterimi ve SHA-256 özeti yer alır.

## Desteklenen imza örnekleri

PNG, JPEG, GIF, PDF, ZIP tabanlı dosyalar, RAR, 7Z, GZIP, BZIP2, XZ, ELF, Windows MZ yürütülebilir dosyaları, SQLite, OLE Compound, MP3, WAV, WEBP, AVI ve MP4 ailesinin temel kapsayıcı imzası.

ZIP tabanlı DOCX/XLSX/PPTX gibi biçimler imza seviyesinde ZIP kapsayıcısı olarak tanınır. Bu araç ZIP içeriğini açıp Office belgesinin alt türünü doğrulamaz. Düz metin dosyaları `TEXT` olarak tanınır. İmza veritabanında bulunmayan ikili biçimler `UNKNOWN` olarak raporlanır.

## Güvenlik ve sınırlar

- Araç dosyaları çalıştırmaz; yalnızca okur.
- Gerçek sistemlere ağ bağlantısı kurmaz ve ağ taraması yapmaz.
- Yalnızca imza ve uzantı tutarlılığını denetler. Antivirüs veya tam zararlı yazılım analiz aracı değildir.
- Dosya içeriği değiştirilmez.
- Testler yalnızca kişisel/izole laboratuvar klasöründe yapılmalıdır.

## Kontrollü test oluşturma

İmza eşleşmesi ve uzantı uyuşmazlığını güvenli şekilde göstermek için örnek test dosyaları oluşturabilirsiniz:

```bash
python3 test_olustur.py OGRENCI_NO
python3 dosya_imza_denetleyici.py 250401406 ornek_test_dosyalari dosya_analiz_raporu.jsons
```

Test dosyaları yalnızca imza denetimini göstermek için hazırlanmış küçük örneklerdir; geçerli bir resim veya çalıştırılabilir program değildir.
## Proje Geliştirme

Dosya İmza ve Uzantı Denetleyici Python 3 ile geliştirilmiştir.

Program, dosyaların gerçek türünü dosya imzalarını kontrol ederek belirler.

Analiz sonuçlarını JSON formatında raporlar.
