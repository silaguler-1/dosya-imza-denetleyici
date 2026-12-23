# 5 Dakikalık Sunum Notu

## 1. Projenin amacı

Projemin adı Dosya İmza/Uzantı Denetleyici. Amacı, bir dosyanın görünen uzantısıyla gerçek içeriğinin aynı olup olmadığını kontrol etmektir. Çünkü bir dosyanın adı değiştirilebilir; örneğin çalıştırılabilir bir dosyaya resim uzantısı verilerek kullanıcı yanıltılabilir.

## 2. Çalışma mantığı

1. Kullanıcı komut satırından bir dosya veya klasör yolu verir.
2. Program dosyayı `rb` modunda açar. Bu mod dosyayı metin olarak değil ham baytlar halinde okumamızı sağlar.
3. Dosyanın ilk baytları okunur. Bu başlangıç imzasına Magic Number denir.
4. İmza, programdaki bilinen dosya imzalarıyla karşılaştırılır.
5. Bulunan gerçek tür, dosyanın uzantısıyla karşılaştırılır.
6. Sonuç ve öneri alanları JSON raporuna yazılır.

## 3. Örnek

PNG dosyalarının başlangıç imzası `89 50 4E 47 0D 0A 1A 0A` biçimindedir. Dosyanın uzantısı `.png` ve imzası PNG ise eşleşme sonucu oluşur. Dosyanın uzantısı `.png` olduğu halde imzası `MZ` ise program bunu Windows yürütülebilir dosyası olarak tanır ve uzantı uyuşmazlığını High seviyesinde şüpheli bulgu olarak raporlar.

Boyut eşiği öğrenci numarasının son iki hanesinden hesaplanır: (son iki hane + 1) KB.

## 4. Severity seviyeleri

- Low: İmza ve uzantı uyumlu.
- Medium: İmza bilinmiyor, dosya boş, okunamadı veya boyut eşiğini aşıyor.
- High: İmza ile uzantı uyuşmuyor.
- Critical: Bu sürümde otomatik Critical bulgusu üretilmez.

Her bulguda yapılması gereken işlem `öneri` alanında yazılıdır.

## 5. SOC / pentest / mavi takım kullanım alanı

Bu araç mavi takım ve SOC tarafında e-posta eki, kullanıcıya gelen dosya veya paylaşımlı klasörlerde uzantısı değiştirilmiş dosyaları ilk kontrolden geçirmek için kullanılabilir. Tek başına zararlı yazılım tespiti yapmaz; şüpheli dosyanın karantinaya alınması ve ek analizden geçirilmesi kararını destekleyen temel bir ön inceleme aracıdır.

## 6. Canlı gösterim

İzole Kali laboratuvarında bir test klasörü oluşturulur. Bir PNG imzası taşıyan `.png` dosyası ve aynı imzayı taşımayan ama `.png` uzantısıyla adlandırılmış kontrollü bir test dosyası hazırlanır. Program klasör üzerinde çalıştırılır ve JSON raporundaki `detected_type`, `severity` ve `öneri` alanları gösterilir.

## Sunumda özellikle söylenecek sınır

İmza ve uzantının eşleşmesi dosyanın kesinlikle güvenli olduğunu kanıtlamaz. Bu araç dosya türü tutarlılığı kontrolü yapar; zararlı yazılım davranış analizi yapmaz.
