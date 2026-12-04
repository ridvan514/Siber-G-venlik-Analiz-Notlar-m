# Hafta 02 Vaka Analizi: Şüpheli Dosya ve Alan Adı Tespiti (HTTP / DNS / TLS)

- **Yakalama Dosyası:** `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap`
- **Analiz Tarihi:** 04.12.2026
- **Analist Odağı:** HTTP Nesne Çıkarımı & Alan Adı (DNS/TLS SNI) Korelasyonu

## 1. Yönetici Özeti
`10.11.16.128` IP adresli kurban makinenin ağ trafiği incelenerek HTTP üzerinden aktarılan nesneler ile DNS ve TLS (SNI) katmanlarında gidilen şüpheli alan adları ortaya çıkarılmıştır. İlk yönlendirme alan adlarının ardından `anycheckgocap[.]com` üzerinden yanıt alındığı, `94[.]26[.]0[.]162` adresinden `0909.mp4` dosyasının indirildiği ve `93[.]152[.]209[.]36` ile NetSupport RAT C2 iletişiminin başladığı tespit edilmiştir.

## 2. Kanıt ve Yöntem
- **HTTP Nesne Listesi (`File -> Export Objects -> HTTP`):** HTTP üzerinden sunuculardan alınan nesneler listelendi. `anycheckgocap[.]com` üzerinden 16 KB boyutunda yanıt (`Packet 6498`) ve `94[.]26[.]0[.]162` adresinden 6,045 KB boyutunda `0909.mp4` (`Packet 20415`) dosyası kayda geçti.
- **DNS ve TLS Alan Adı Analizi:** `dns.flags.response == 0 || tls.handshake.type == 1` filtresi uygulanarak hem DNS sorguları hem de TLS Client Hello (SNI) bağlantıları süzüldü; Microsoft, Google ve sertifika otoritesi (`lencr.org`) trafikleri elenerek saldırı zinciri çıkarıldı.

## 3. Uzlaşma Göstergeleri (IOC)

| Tür | Gösterge | Kanıt / Bağlam |
| :--- | :--- | :--- |
| Alan Adı (TLS SNI / DNS) | `crownherliving[.]com` | Trafiğin 6. saniyesinde erişilen ilk başlangıç alanı adı |
| Alan Adı (TLS SNI / DNS) | `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro` | Sahte doğrulama (ClickFix) ve yönlendirme alan adları |
| Alan Adı (DNS / HTTP) | `anycheckgocap[.]com` | `110. saniye` DNS sorgusu ve `Packet 6498` üzerinden 16 KB HTTP yanıtı |
| Dosya / URL | `hxxp://94[.]26[.]0[.]162/0909.mp4` | `Packet 20415` üzerinden indirilen 6,045 KB boyutundaki MP4 dosyası |
| C2 IP / URI | `93[.]152[.]209[.]36` (`/fakeurl.htm`) | `Packet 20424` itibarıyla NetSupport RAT C2 iletişimi |

## 4. Neden Şüpheli?
- Bilinen meşru servislerin aksine, yeni veya yönlendirme amaçlı alan adlarına (`wuntred[.]com`, `anycheckgocap[.]com`, `.click` / `.pro` uzantıları) yapılan ardışık DNS/TLS isteklerinin hemen ardından ham bir IP adresinden (`94[.]26[.]0[.]162`) büyük boyutlu bir medya dosyası (`0909.mp4`) indirilmesi ve C2 adresine (`93[.]152[.]209[.]36`) bağlanılması çok aşamalı zararlı yazılım dağıtım zincirine işaret eder.


# English Version

# Week 02 Case Analysis: Suspicious File & Domain Extraction (HTTP / DNS / TLS)

- **Capture File:** `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap`
- **Analysis Date:** 2026-12-04
- **Analyst Focus:** HTTP Object Extraction & Domain (DNS/TLS SNI) Correlation

## 1. Executive Summary
Network traffic from host `10.11.16.128` was inspected to extract transferred HTTP objects and correlate suspicious domains observed across DNS and TLS (SNI). Following initial redirect domains, the host queried `anycheckgocap[.]com`, downloaded `0909.mp4` from `94[.]26[.]0[.]162`, and established NetSupport RAT C2 communication with `93[.]152[.]209[.]36`.

## 2. Evidence & Methodology
- **HTTP Object Extraction (`File -> Export Objects -> HTTP`):** Listed transferred HTTP objects, identifying a 16 KB response from `anycheckgocap[.]com` (`Packet 6498`) and a 6,045 KB file named `0909.mp4` (`Packet 20415`) from `94[.]26[.]0[.]162`.
- **DNS & TLS Domain Analysis:** Applied `dns.flags.response == 0 || tls.handshake.type == 1` to capture both DNS queries and TLS Client Hello (SNI) connections, filtering out benign Microsoft, Google, and certificate (`lencr.org`) traffic.

## 3. Indicators of Compromise (IOCs)

| Type | Indicator | Evidence / Context |
| :--- | :--- | :--- |
| Domain (TLS SNI / DNS) | `crownherliving[.]com` | Initial lure/landing domain accessed at ~6s |
| Domain (TLS SNI / DNS) | `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro` | ClickFix lure and redirect domains |
| Domain (DNS / HTTP) | `anycheckgocap[.]com` | Queried at `110s` via DNS; served 16 KB HTTP response (`Packet 6498`) |
| File / URL | `hxxp://94[.]26[.]0[.]162/0909.mp4` | 6,045 KB MP4 file downloaded in `Packet 20415` |
| C2 IP / URI | `93[.]152[.]209[.]36` (`/fakeurl.htm`) | NetSupport RAT C2 endpoint starting at `Packet 20424` |

## 4. Why It Is Suspicious
- Sequential DNS and TLS SNI requests to low-reputation or redirect domains (`wuntred[.]com`, `anycheckgocap[.]com`, `.click`/`.pro` TLDs) immediately followed by downloading a file (`0909.mp4`) from a raw IP (`94[.]26[.]0[.]162`) and C2 communication (`93[.]152[.]209[.]36`) indicate a multi-stage malware delivery chain.
