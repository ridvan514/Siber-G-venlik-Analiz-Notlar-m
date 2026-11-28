# Hafta 01 Vaka Analizi: Tanımlanamayan ClickFix Kampanyasının NetSupport RAT Dağıtması

- **Yakalama Dosyası:** `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap`
- **Analiz Tarihi:** 28.11.2026
- **Analist Odağı:** Ağ Triyajı (Network Triage) ve Olay Müdahale (Incident Response)

## 1. Yönetici Özeti
`10.11.16.128` IP adresli sistemde, ClickFix tarzı bir oltalama/yönlendirme zinciriyle (`crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro`) uyumlu ağ trafiği ve ardından `93[.]152[.]209[.]36` adresine yönelik NetSupport RAT komuta-kontrol (C2) iletişimi tespit edilmiştir. Kaydın `121.64`. saniyesinde bir `CMD=POLL` isteği, `122`. saniyesinde ise şifreli `CMD=ENCD` veri trafiği ve her 60 saniyede bir tekrarlanan sinyal (beacon) aktivitesi gözlemlenmiştir.

## 2. Metodoloji ve Gözlemler
- **Hedef Sistem Triyajı:** Wireshark üzerinde `Statistics -> Conversations -> IPv4` menüsü incelenerek, en yoğun giden ağ trafiğini oluşturan iç ağ makinesinin `10.11.16.128` olduğu belirlenmiştir.
- **DNS ve Medya Dosyası Kontrolü:** İlk alan adı çözümlemelerini ve yönlendirme domainlerini izlemek için DNS sorguları (`dns`) filtrelenmiştir. `94[.]26[.]0[.]162` adresinden indirilen `/0909.mp4` dosyası `Follow -> HTTP Stream` ile incelenmiş ve dosya başlığının (`ftypisom`) geçerli bir MP4 yapısına sahip olduğu doğrulanmıştır.
- **C2 Trafik Analizi:** HTTP trafiği `http.request.uri contains "fakeurl.htm"` filtresiyle daraltılmış; HTTP başlıkları ve veri yükleri incelenerek `User-Agent: NetSupport Manager/1.3` ve `Server: NetSupport Gateway/1.92` değerleri tespit edilmiştir.

## 3. Uzlaşma Göstergeleri (IOC)
| Tür | Gösterge | Bağlam |
| :--- | :--- | :--- |
| Kurban IP | `10.11.16.128` | C2 sinyalleri üreten iç ağ makinesi (Ağ Geçidi / DNS: `10.11.16.2`) |
| Alan Adı | `crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro` | Trafik kaydında gözlemlenen başlangıç / yönlendirme / reklam alan adları |
| IP / URI | `93[.]152[.]209[.]36` (`/fakeurl.htm`) | NetSupport C2 sunucusu (`CMD=POLL`, `CMD=ENCD`) |
| IP / URI | `94[.]26[.]0[.]162` (`/0909.mp4`) | MP4 dosyasını sunan harici sunucu |
| User-Agent | `NetSupport Manager/1.3` | C2 HTTP istek başlığı |

## 4. Neden Şüpheli?
- Normal etkileşimli tarayıcı trafiği yerine, `/fakeurl.htm` adresine `CMD=ENCD` parametreleriyle yaklaşık 60 saniyede bir periyodik HTTP POST sinyalleri (beacon) gönderilmesi.
- Harici bir ham IP adresine yapılan HTTP trafiğinde `NetSupport Manager/1.3` ve `NetSupport Gateway/1.92` başlıklarının kullanılması.

## 5. Önerilen Olay Müdahale (IR) Aksiyonları
- `10.11.16.128` makinesini ağdan izole edin ve uç nokta (endpoint) kanıtlarını toplayın (çalışan süreçler, ebeveyn-alt süreç ağacı, zamanlanmış görevler/başlangıç kayıtları, varsa tarayıcı ve pano geçmişi).
- `93[.]152[.]209[.]36` IP adresini ve ilişkili yönlendirme alan adlarını güvenlik duvarı (firewall), DNS ve proxy kontrollerinde engelleyin; aynı göstergelerle iletişim kuran başka sistemler olup olmadığını loglar üzerinden tarayın.

---

# English Version

# Week 01 Case Analysis: Unidentified ClickFix Pushes NetSupport RAT

- **Capture File:** `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap`
- **Analysis Date:** 2026-11-28
- **Analyst Focus:** Network Triage & Incident Response

## 1. Executive Summary
Host `10.11.16.128` exhibited traffic consistent with a ClickFix-style lure chain (`crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro`) followed by NetSupport RAT command-and-control (C2) beaconing to `93[.]152[.]209[.]36`. A `CMD=POLL` request is observed at `121.64s`, followed by encrypted `CMD=ENCD` traffic at `122s` and recurring 60-second beacons.

## 2. Methodology & Observations
- **Host Triage:** Reviewed `Statistics -> Conversations -> IPv4` in Wireshark and identified `10.11.16.128` as the primary internal initiator.
- **DNS & Media Check:** Filtered DNS queries (`dns`) to trace initial resolution and redirect domains. Inspected `/0909.mp4` from `94[.]26[.]0[.]162` via `Follow -> HTTP Stream` and confirmed an MP4 header (`ftypisom`).
- **C2 Stream Analysis:** Filtered HTTP traffic with `http.request.uri contains "fakeurl.htm"` and inspected headers/payloads, identifying `User-Agent: NetSupport Manager/1.3` and `Server: NetSupport Gateway/1.92`.

## 3. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
| :--- | :--- | :--- |
| Victim IP | `10.11.16.128` | Internal host generating C2 beacons (GW/DNS: `10.11.16.2`) |
| Domain | `crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro` | Initial / redirect / ad domains observed in capture |
| IP / URI | `93[.]152[.]209[.]36` (`/fakeurl.htm`) | NetSupport C2 endpoint (`CMD=POLL`, `CMD=ENCD`) |
| IP / URI | `94[.]26[.]0[.]162` (`/0909.mp4`) | External host serving MP4 file |
| User-Agent | `NetSupport Manager/1.3` | C2 HTTP request header |

## 4. Why It Is Suspicious
- Periodic ~60-second HTTP POST beaconing to `/fakeurl.htm` with `CMD=ENCD` parameters rather than normal interactive browsing.
- Use of `NetSupport Manager/1.3` and `NetSupport Gateway/1.92` headers over raw IP HTTP traffic to an external address.

## 5. Recommended IR Actions
- Isolate `10.11.16.128` from the network and collect endpoint artifacts (running processes, parent-child process tree, scheduled tasks/run keys, browser/clipboard history if available).
- Block `93[.]152[.]209[.]36` and associated redirect domains at perimeter firewall/DNS/proxy controls, and hunt across logs for additional hosts contacting the same indicators.
