# PhishCatch tespit akışı

Bu uygulama bir mezuniyet projesi prototipidir. Bir URL hakkında kesin güvenlik garantisi vermez. Bu belgedeki test sayıları veya eski model raporları güncel uçtan uca doğruluk oranı değildir.

## Karar profili

Varsayılan profilin gerekli bileşenleri: güncel yerel uyarı listesi, aynı GET içeriğine dayanan yönlendirme/HTML incelemesi, URL modeli ve HTML modeli. Yerel liste sağlayıcısı açıkça seçilir: PhishTank tam URL eşleşmesi veya CERT Polska alan adı ve alt alan adı eşleşmesi. Buna ek olarak `SGB_FEED_PATH` ile T.C. Siber Güvenlik Başkanlığı (eski USOM) uyarı listesi ikinci bir yerel liste olarak okunur; iki listeden birindeki eşleşme zararlı sonucunu verir. RDAP kayıt bilgisi yardımcı bağlamdır; tarih bulunamaması temiz olduğuna dair kanıt oluşturmaz. Varsayılan `REPUTATION_FREE_ONLY=true` profili kimlik bilgili eski URLhaus/Google/VirusTotal kaynaklarını anahtar bulunsa bile açmaz. URLhaus phishing ana kaynağı değildir. `CLOUDFLARE_DNS_SECURITY_ENABLED=1` anahtarsız ve ücretsiz, yalnız hostname gönderen ek DNS güvenlik katmanını açar. DNS filtre uyarısı tek başına kesin phishing sayılmaz; inceleme gerektirir. İlk URL filtreye takılırsa hedef sayfa indirilmez, ancak yalnız adrese bakan katmanlar (URL modeli, marka, kayıt yaşı, diğer itibar sorguları) çalışmaya devam eder. Politika v7'de filtre bu katmanların uyarısını destekleyen kanıttır: URL modeli veya marka taklidiyle birleşince zararlı sonuç verebilir, tek başına belirsiz kalır. Yönlendirme hedeflerinin DNS itibar kontrolü zincir çözüldükten sonradır; her GET öncesi yapıldığı iddia edilmez.

İlk URL yerel listede doğrulanmış phishing olarak bulunursa hedef sayfa indirilmez. Diğer durumlarda tek GET akışı en fazla beş HTTP/meta-refresh yönlendirmesi izler. Her bağlantıda DNS yanıtı kontrol edilir ve soket bu genel IP'ye sabitlenir; Host/SNI/sertifika doğrulaması korunur. İlk, ara ve son URL'ler itibar ve URL modeli kontrollerine girer. HTML analizi aynı son GET gövdesini kullanır. İstekler çerez, uygulama anahtarı veya kullanıcı hesabı taşımaz; form gönderilmez.

Normal kart, adres, CVV, otomatik doldurma, CSRF, klavye olayı ve ödeme iframe'i tek başına phishing kanıtı değildir. Form/base/formaction ve `//host/path` hedefleri çözülür; alan adı karşılaştırması özel barındırma eklerini de içeren çevrim dışı Public Suffix List ile yapılır. Bir marka iddiası bir kez sayılır. Hassas formun ilgisiz hedefe gönderilmesi inceleme gerektirir; güçlü marka taklidiyle birleştiğinde yüksek risk oluşturabilir. Yalnız düzenli ifade eşleşmesi veri sızdırma ispatı sayılmaz.

Yerel model uyarısı diğer modelin düşük puanıyla temiz sonuca çevrilmez; çelişki çözülemiyorsa sonuç belirsizdir. Karar politikası v3'te yalnız adres metnine bakan URL modeli (ilk URL ve yönlendirme hedefleri dahil) tek başına zararlı kararı veremez: başka bir kanıt (sayfa içeriği, uyarı listesi, yeni alan adı, uzun yönlendirme) yoksa birleşik skor eşiğin altında tutulur ve sonuç belirsiz olur, temiz olmaz. Çevrim dışı denemede meşru bir bulut paylaşım bağlantısı URL modelinde 0,996 almıştı; bu kural böyle yanlış alarmları incelemeye çevirir. Politika v4 aynı kuralı HTML modeline uygular: DOM kural kanıtı olmayan bir HTML model skoru tek başına zararlı kararı veremez, çünkü sıradan bir giriş formu model için phishing kitine benzer (v2 HTML adayı sade bir giriş sayfasına 0,97 verdi). URL ve HTML modellerinin birlikte uyarması ise birbirini destekler; v2'de iki model ayrı kanıta bakar. Politika v5'te güçlü bir URL modeli uyarısı (olasılık ≥0,90), indirilen sayfadaki zayıf bir gözlemle desteklenebilir. Bu gözlem, sayfa başlığının barındırıcısı olmayan bir markayı iddia etmesidir (örneğin ücretsiz barındırma alt alan adında "Instagram" başlığı). Gözlemin kendi skoru yoktur ve tek başına karar vermez. Yalnız giriş formu bulunması destek sayılmaz, çünkü sıradan siteler de giriş formu taşır. JavaScript ile oluşturulan phishing kitleri statik HTML'de çoğunlukla form göstermez, ancak başlıkta marka iddia eder. Politika v7 üç kanıt ekler. (1) Barındırma sağlayıcısının sitenin yerine gösterdiği kendi phishing uyarı sayfası (Cloudflare "Suspected Phishing") sağlayıcının kararıdır ve zararlı sayılır. Hesabın veya alan adının askıya alındığını söyleyen sayfa (Bunny CDN, Linode, barındırma "account suspended") ise sebebi kötüye kullanım da fatura da olabileceği için yalnız güçlü bir URL modeli uyarısını (≥0,90) destekler. Silinmiş alan adı, DNS hatası veya ağ sağlayıcısının engelleme sayfası kanıt sayılmaz; açılmayan bir bağlantı kullanıcıya zarar veremez. (2) Aldatıcı bir alan adı (yazım taklidi, harf benzerliği, markanın başka bir uzantı altında kullanılması, örneğin `roblox.ly`, ya da şüpheli uzantı veya ücretsiz paylaşımlı barındırma üzerinde marka) ve sayfa başlığı aynı markayı iddia ederse bu güçlü taklit kanıtıdır. Markanın kendi alan adını kullanan hayran veya iş ortağı siteleri (`robloxguides.com`) bu kurala girmez. (3) Cloudflare güvenlik DNS filtresi destekleyici kanıttır. Politika v6 Cloudflare URL Scanner kararını itibar kanıtı sayar ve Cloudflare tarayıcısında oluşan sayfayı (`RenderedHtml`) statik HTML ile aynı kurallarla puanlar; iki görünümden güçlü olanı alınır. Yaşlı alan adı güven puanı düşürmez. Bir VirusTotal şüpheli uyarısı veya tek zararlı motor sonucu tek başına engellemez, inceleme gerektirir. İki zararlı motor için kullanılan eşik bir politika tercihidir; ölçülmüş doğruluk iddiası değildir. Kuralların birleşik skoru kalibre edilmiş phishing olasılığı değildir.

Gerekli bileşen çalışmazsa sonuç temiz olamaz. JS ile oluşturulan boş uygulama kabukları boyut dolgusu olsa da ek analiz gerektirir. Hassas formdaki yürütülebilir JavaScript/olay işleyicisi ve incelenmemiş iframe kapsam boşluğu oluşturur; tek başına zararlılık puanı değildir. Normal statik form ve sıradan makale analitiği otomatik zararlı sayılmaz. İsteğe bağlı ağsız renderer yalnız verilen orijinal HTML içindeki koddan ek DOM kanıtı çıkarır. Dış JS/CSS/iframe kaynakları, özgün HTTP güvenlik başlıkları, etkileşim, ekran görüntüsü/OCR kapsam dışıdır. `coverage_complete` daima false kalır. "Verify you are human", "Just a moment…", "İnsan olduğunuzu doğrulayın" gibi başlıklar veya yalnız Turnstile/reCAPTCHA/hCaptcha kutusu taşıyan neredeyse boş sayfalar insan doğrulama ekranı sayılır (`human_verification_challenge`). Phishing kitleri tarayıcıları durdurmak için bu ekranı kullanır; asıl sayfa görülmediğinden sonuç temiz olamaz, belirsiz olur. PhishCatch doğrulama ekranlarını çözmeye veya bot korumasını atlatmaya çalışmaz. İçeriği çok olan sıradan bir iletişim/giriş sayfasındaki CAPTCHA bu kurala girmez. Hassas veri istemeyen bir sayfada bilinen medya, harita ve doğrulama yerleştirmeleri (YouTube `/embed/`, Google Maps, Vimeo, reCAPTCHA, Cloudflare doğrulaması ve benzerleri; yalnız HTTPS ve belirli yollar) kapsam boşluğu sayılmaz. Bilinmeyen kaynaklı, aynı siteden gelen veya hassas form bulunan sayfadaki her çerçeve inceleme gerektirmeye devam eder. Google Docs, Forms ve Sites gibi form taşıyabilen servisler bu istisnaya dahil değildir. `HTML_BROWSER_RENDER_ENABLED=1` tek başına yeterli değildir; ayrı ağsız Unix-socket servisi ve kabul edilmiş Chromium sandbox gerekir. Ev sunucusundaki ilk sandbox açılış denemesi başarısız olduğu için renderer etkinleştirilmez. Dinamik içerik değerlendirilemezse statik kanıtlar korunur ve tarama eksik kalır.

## Kaynak ve süre sınırları

Üretim bağımlılık fabrikası, URL güvenlik ön kontrolünü (8 sn), GET işini (35 sn), yardımcı RDAP işini (10 sn) ve HTML ayrıştırma/model işini (20 sn) ayrı, sonlandırılabilir işlemlerde çalıştırır. Unix'te işlem grubu öldürülür ve beklenerek temizlenir; CPU/bellek/çıktı sınırları da uygulanır. Bu bir tarayıcı/ağ sandbox'ı değildir. İşlem ortamına yönetim anahtarları aktarılmaz; dosya sistemi ayrı bir güven sınırı sağlamaz. Model dosyaları yalnız yöneticinin doğruladığı yerel dosyalardır.

HTML/JSON gövdeleri ve gzip açılmış çıktı en fazla 1 MiB'dir; gzip artıkları ve eksik akış reddedilir. Brotli desteği yoktur. Ücretsiz Cloudflare DNS işi en fazla 5 sn sonlandırılabilir süreçte çalışır. Yeni sınırlı itibar istemcileri analiz başına toplam 10 sn ve 6 çağrı bütçesini iş parçacıkları arasında paylaşır. Aynı hostname aynı analizde tekrar sorgulanmaz; kalıcı önbellek DNS TTL değerini aşmaz. Başarısızlık yalnız mevcut analiz içinde hatırlanır, sonraki istek yeniden deneyebilir. Varsayılan profilde kapalı olan eski URLhaus/Safe Browsing/VirusTotal istemcileri bu ortak zorunlu sınırı sağlamaz. Bu sağlayıcılar açılırken ayrı süre sınırlı adaptör ve yük kabulü gereklidir. Genel istek sıklığı ve eşzamanlılık sınırları kapasite testi yerine geçmez.

GET ve HTML sonucu istekler arasında saklanmaz. Başarısız/eksik taramalar önbelleğe alınmaz; normal URL model/itibar girdileri en fazla 300 sn, itibar listesindeki eşleşmeme en fazla 60 sn saklanır. Yerel liste sorgusu önbelleğe alınmaz. Süresi dolan girdiler sonraki erişimde temizlenir; boşta çalışan RAM için arka plan silme garantisi yoktur. Modeller süreç boyunca sabittir; model değişiminden sonra servis yeniden başlatılarak önbellek sıfırlanır.

## Yerel listenin hazırlanması

Ev sunucusunda CERT Polska v2 etkinleştirilir. [Resmi kullanım koşulları](https://cert.pl/lista-ostrzezen/) her amaçla kullanıma izin verir; iş ortaklığı/onay ima edilmez. [Entegrasyon talimatı](https://cert.pl/en/warning-list/) gereği beş dakikada bir güncellenir; listedeki alan adı ve alt alan adları eşleşir, üst alan adı veya benzer son ekler eşleşmez. Silinen alan adları tam dosya değişimiyle kaldırılır. 15 dakikadan eski yerel kopya kullanılamaz. ETag/304 doğrulaması gereksiz dosya aktarımını azaltır. Kullanıcı URL'si kaynağa gönderilmez. Bu liste özellikle Polonya'yı hedefleyen kampanyalarla ilgilidir; küresel veya Türkiye'ye özel tam kapsama iddiası değildir.

```sh
python -m app.services.feed_update --download --provider certpl --output data/phishing-feed.json
```

PhishTank adaptörü de korunur. 21 Ekim 2026 kontrolünde resmi dosya/CDN isteği 404 döndüğünden bu sağlayıcının etkin olduğu iddia edilmez. Yalnız gözlenen sabit HTTPS CDN dosyasına yönlendirme kabul edilir; HTTP'ye düşülmez.

Kaynak: [PhishTank geliştirici belgesi](https://phishtank.org/developer_info.php). Doğrulanmış ve çevrim içi kayıtların saatlik dosyası kullanılır. Otomatik indirme için uygulama anahtarı önerilir; anahtarsız indirmeler sınırlıdır. OpenPhish Community koşulları halka açık bu hizmet için varsayılan izin kabul edilmediğinden otomatik etkinleştirilmez.

Backend çalışma ortamında:

```sh
python scripts/update_phishing_feed.py --download --app-key-file /private/phishtank-key --output data/phishing-feed.json
# Anahtar olmadan izin verilen tekil indirme için --app-key-file seçeneğini kaldırın.
# Yönetici tarafından resmi kaynaktan alınmış dosya için:
python scripts/update_phishing_feed.py --input /private/online-valid.json.bz2 --output data/phishing-feed.json
```

Güncelleme sıkıştırılmış/gövde boyutunu sınırlar, yalnız URL/alan adı SHA-256 özetlerini saklar, dosyayı özel izinle atomik değiştirir. Başarısız güncelleme önceki dosyayı bozmaz. Anonim analiz eğitim verisi kaydetmez. Dosya/anahtar/ham liste Git'e konmaz. Docker imajında güncelleme modülü `python -m app.services.feed_update` olarak kullanılabilir. PhishTank anahtarlı indirmeyi saatlik, anahtarsız indirmeyi en fazla günde iki kez; CERT Polska indirmesini beş dakikada bir ve her işi dışarıdan 90 sn süre sınırıyla zamanlayın. PhishTank için 26 saat, CERT Polska için 15 dakika aşımı veya bozuk liste `unavailable` olur; eksik kaynak sessizce çıkarılarak yeşil sonuç üretilmez.

## Model değerlendirme ve yayına alma

Tahmin, doğrulanmış etiket ve modelin yayına alınması ayrı işlemlerdir. Gerçek HTML özelliklerini üreten scanner, aynı kaynak URL ve `html-analyzed-utf8-sha256-v1` şemasıyla Unicode içeriğin UTF-8 özetini verir. Gözlem ve üç manuel etiketleme yolu bunu korur; resolver ham gövde özeti yerine geçmez. Kaynak/hedef uyuşmazlığında HTML eğitim özellikleri ve kimliği kaydedilmez, tarama uyarısı korunur. Dışa aktarma onay bilgisi, etiket kaynağı, gerçek gözlem zamanı ve URL/alan adı/HTML kimlik özetlerini korur. Etiket zamanı gözlem zamanı yerine kullanılmaz. Eski kimliksiz CSV'ler otomatik olarak güvenilir değerlendirme verisi sayılmaz.

Eski doğrudan eğitim komutları dosya yazmadan kapanır. Güvenli aday yolu aktif artifact veya bağlantı takma adlarına yazamaz; var olan adayın üzerine yazmaz. Registry ve yayın geçici dosyaları benzersiz ve atomiktir; yapılandırılmış aktif yollar kullanılır. Yeniden eğitimde yeni zamandaki kayıtlar testte ayrılır; testteki alan adı, yakalanmış HTML özeti ve aynı özellik vektörleri eğitimden çıkarılır. Aynı URL'nin tekrarları test sayısını artırmaz; çelişkili etiket reddedilir. Ham HTML özeti kampanya/şablon ailesi tanıma değildir; kampanya benzerliği ayrıca incelenmelidir. Kaydedilen aday tam olarak değerlendirilen modeldir, test kümesi üzerinde tekrar eğitilmez. Veri ve model özeti ile test kimlik özeti rapora bağlanır.

Yayına alma tabanı: en az 500 test örneği, 300 temiz/100 phishing, 100 farklı alan adı grubu; precision ≥0.98, recall ≥0.90, F1 ≥0.94, yanlış alarm ≤%1 ve %95 Wilson üst sınırı ≤%2. Aday özeti eşleşmeli, karar eşiği 0.5 olmalı; `--force` bunları aşamaz. Bunlar başlangıç kabul hedefleridir, sağlandıkları iddia edilmemektedir. Deneme amaçlı küçük veriler aktif modeli değiştiremez. Bağımsız yakın tarihli bir kohort ile tüm karar akışı için ayrıca kapsama, belirsiz sonuç oranı, yanlış alarm, kaçırma ve gecikme ölçülmelidir; model metriği tek başına uygulama doğruluğu değildir.

## v2 öznitelikleri ve marka katmanı

`url_lexical_v2` (44 öznitelik) şemaya ve baştaki `www.` ön ekine bakmaz. Kayıtlı alan adını, alt alan adını ve yolu ayrı ölçer. Katalogdaki markaları, Türk bankaları, e-Devlet, kargo ve e-ticaret markaları dahil, kelime parçası olarak arar. Resmî marka alan adını, barındırma platformunu ve şüpheli üst düzey alan adını ayrıca işaretler. `html_content_v2` (50 öznitelik) yalnız sayfa içeriğinden üretilir. Böylece URL ve HTML modelleri aynı kanıtı iki kez saymaz. Model dosyası `feature_schema` etiketini taşır. Tarayıcılar çıkarıcıyı bu etikete göre seçer; etiketli model eski ölçekleyiciyi kullanmaz.

Kamu verisi `scripts/prepare_public_datasets.py` ile temizlenir. Site bozma ve kötü amaçlı yazılım adresleri phishing etiketinden, şema ve `www.` farkı atıldığında aynı kalan tekrarlar ve çelişkili etiketler veriden çıkarılır. Veri kayıtlı alan adına göre bölünür. `scripts/train_public_url_candidates.py` ve `scripts/train_public_html_candidates.py` model ailelerini doğrulama kümesinde karşılaştırır, seçilen modeli izotonik regresyonla kalibre eder ve testi bir kez okur. Çıktı yalnız adaydır.

`BrandImpersonation` katmanı alan adında üç durumu arar: ilgisiz bir alan adındaki marka adı, bir veya iki harflik yazım hatası ve punycode ile benzer görünen karakter. Bulgu tek başına zararlı karar vermez, inceleme ister. URL modeli uyarısını ise bağımsız kanıt olarak destekleyebilir. Sayfa başlığındaki marka kelime sınırıyla ve Türkçe harfler ASCII karşılıklarına çevrilerek aranır. "Garanti", "Ziraat" gibi sıradan kelimeler yalnız tam marka adıyla sayılır.

ALLSAFE'e gönderilen `feature_version`, dağıtılmış URL modelinin şemasına göre `phishcatch-v1` veya `phishcatch-v2` olur. Yeniden eğitim `--feature-schema v1|v2` ile aynı şemada yapılır; iki şema aynı eğitim kümesine karışmaz.

## Türkiye uyarı listesi (Siber Güvenlik Başkanlığı / USOM)

USOM hizmetleri 7545 sayılı Kanun kapsamında [siberguvenlik.gov.tr](https://siberguvenlik.gov.tr/api/) çatısına taşındı; eski `url-list.txt` paylaşımı 1 Haziran 2026'da sona erdi. Yeni [açık API](https://siberguvenlik.gov.tr/api/openapi.yaml) anahtarsızdır (`/api/address/index`, `per-page` en fazla 9999, sayfa numarası 1'den başlar). 27 Kasım 2026 kontrolünde toplam 506.087 kayıt vardı; son 365 günde 61.165 kayıt (57.179 alan adı, 3.986 IP) listelenmişti.

Kullanıcı URL'leri API'ye tek tek sorulmaz; liste düzenli indirilir ve yalnız SHA-256 özetleri yerel dosyada tutulur. Oltalama (PH), bankacılık oltalaması (BP), zararlı yazılım barındıran/yayan alan adı, IP ve URL (MD, MI, MU) ile komuta kontrol (MC) kategorileri alınır. Port tarama/kaba kuvvet (CA) IP'leri web sayfası tehdidi olmadığından alınmaz. Alan adı kayıtları alan adı ve alt alan adlarıyla, IP kayıtları yalnız tam IP ile eşleşir. URL kayıtları kendi host'una indirgenir. `is.gd` gibi kısaltıcıların ve `pages.dev` gibi paylaşımlı barındırma platformlarının kök alan adı listede olsa bile atlanır, çünkü tüm kullanıcılarını zararlı gösterirdi; platformdaki tek bir alt alan adı kullanılmaya devam eder. Süresi dolan phishing alan adları başkaları tarafından yeniden alınabildiğinden varsayılan olarak yalnız son 365 günün kayıtları tutulur (`--max-age-days`, 1–730).

```sh
python -m app.services.feed_update --download --provider sgb --output data/sgb-feed.json
# Backend ortamında: SGB_FEED_PATH=data/sgb-feed.json
```

Saatlik güncelleme ve dış 90 sn süre sınırı önerilir; 26 saatten eski kopya `unavailable` olur. 27 Kasım 2026'da 440 temiz deneme sitesinin hiçbiri bu listede eşleşmedi. Polonya ve küresel ağırlıklı phishing deneme setlerinde eşleşme azdı (CERT Polska 180 alan adında 1, OpenPhish 117 URL'de 3); liste özellikle Türkiye'yi hedefleyen kampanyalar içindir.

## Cloudflare URL Scanner (isteğe bağlı)

Statik indirme ve diğer katmanlar karar veremediğinde (sonuç belirsizken) URL, [Cloudflare URL Scanner](https://developers.cloudflare.com/radar/investigate/url-scanner/) hizmetine gönderilir ve sayfa Cloudflare'in gerçek tarayıcısında açılır. Cloudflare'in zararlı kararı itibar kanıtıdır. Zararlı karar yoksa Cloudflare'in oluşturduğu DOM aynı HTML kuralları ve HTML modeliyle `RenderedHtml` aşaması olarak incelenir. Aynı sayfanın statik ve tarayıcı görünümü bağımsız iki oy sayılmaz, güçlü olan alınır (politika v6). Cloudflare'in "zararlı değil" demesi temiz kanıtı değildir; Cloudflare'in tarayıcısı da gizlenmiş kitlere takılabilir. Bu katman yalnız belirsiz sonucu zararlıya çevirebilir. Karar verilmiş URL'ler Cloudflare'e gönderilmez.

Gizlilik: URL kurum dışına çıkar. Varsayılan görünürlük `Unlisted`'dır ve [ücretli planlarda](https://developers.cloudflare.com/security-center/investigate/scan-limits/) bulunur (Self serve: ayda 500). Ücretsiz planda yalnız `Public` tarama vardır; bu tarama Cloudflare Radar'ın herkese açık listesinde görünür. Bu nedenle `Public` görünürlük yalnız `CLOUDFLARE_URL_SCANNER_ALLOW_PUBLIC=1` ile açılır. Sorgu dizesi taşıyan URL'ler (jeton/kişisel veri taşıyabilir) `CLOUDFLARE_URL_SCANNER_ALLOW_QUERY_URLS=1` olmadan gönderilmez. Varsayılan kota günde 15, ayda 450 taramadır; tarama başına en fazla 60 sn beklenir.

```sh
CLOUDFLARE_URL_SCANNER_ACCOUNT_ID=<32 haneli hesap kimliği>
CLOUDFLARE_URL_SCANNER_API_TOKEN=<Account > URL Scanner > Edit yetkili token>
CLOUDFLARE_URL_SCANNER_VISIBILITY=Unlisted
```

## Doğrulama

```sh
python -m pytest tests -q
python scripts/smoke_test_fastapi.py
```

Davranış testleri kontrollü örnekleri ve model çıktısı taklitlerini kullanır; gerçek phishing yakalama oranını ölçmez. Canlı zararsız site denemeleri de yalnız işlev kontrolüdür. Mevcut büyük URL ve HTML modellerinin ağırlıkları bu değişiklikte değiştirilmez. Geniş ve bağımsız bir veri kümesi olmadan güncel başarı yüzdesi verilemez.

## Ücretsiz Cloudflare seçimi

[1.1.1.2/Security DoH](https://developers.cloudflare.com/1.1.1.1/setup/) alan adının güvenlik filtresini sorgular; URL yolu/sorgu parametresi veya sayfa gövdesi gönderilmez. Sıfır adresi tek başına phishing kanıtı değildir. Filtresiz kontrol karşılığıyla ayrılır; EDE 15/16/17 yalnız politika/filtre bağlamıdır. DNSSEC hatası, NXDOMAIN ve süre aşımı temiz kanıtı değildir. Normal DNS cevabının katman sonucu da `unknown` olur, URL'nin güvenli olduğu söylenmez.

[Cloudflare Radar Free](https://developers.cloudflare.com/security-center/investigate/scan-limits/) ayda 5.000 public tarama ve 10 saniyede bir istek sağlar; ücretsiz unlisted yoktur. Bu uygulama kullanıcı bağlantılarını Radar'a varsayılan olarak göndermez; isteğe bağlı URL Scanner katmanı yukarıda açıklanan açık onay ayarlarıyla çalışır. [Threat Intelligence API](https://developers.cloudflare.com/security-center/intel-apis/limits/) ücretsiz planın 100 aylık sorgusuyla ayrı bir üründür ve ana akışa eklenmez. Hiçbir faturalandırma hesabı veya ücretli servis gerekmez.

Bağımsız özel arşiv değerlendirmesi, CLI ve başarı iddiası sınırları: [BENCHMARK.md](BENCHMARK.md). Aktif/aday veya kaynak profili karşılaştırması otomatik model yayını yetkisi vermez.
