# Malicious Traffic Analysis with Brim: Emotet, RedLine Stealer, dan Phorpiex

> Investigasi tiga infeksi malware pada PCAP menggunakan **Brim**, **Zeek logs**, **Suricata alerts**, serta OSINT (VirusTotal dan URLhaus).

> ⚠️ **Catatan editor:** Blok bertanda ⚠️ adalah poin yang perlu kamu verifikasi sebelum dipublikasikan. Hapus blok tersebut setelah selesai. Semua query yang tidak tertulis di draft asli ditranskripsi dari screenshot, jadi cek ulang penulisannya.

## Overview

Tiga mesin di departemen Finance milik **Pfeffer PLC** terindikasi compromise. Dugaan awal: initial access terjadi lewat **phishing** dan **USB drive** yang terinfeksi. Tim Incident Response telah mengambil network traffic dari endpoint yang terdampak (`infection1.pcap`, `infection2.pcap`, `infection3.pcapng`).

Tugasnya adalah menganalisis traffic tersebut di Brim untuk menemukan indikator serangan dan mengidentifikasi malware yang digunakan pada tiap infeksi.

## Objectives

- Mengidentifikasi IP korban pada setiap infeksi.
- Menemukan domain, IP, dan file executable berbahaya yang terlibat.
- Mengidentifikasi malware family dengan bantuan threat intelligence (VirusTotal, URLhaus) dan OSINT.

## Tools Used

| Tool | Fungsi |
|---|---|
| **Brim** | Membuka PCAP, menampilkan Zeek logs dan Suricata alerts dalam satu antarmuka query |
| **Zeek logs** (`_path=="http"`, `"dns"`, `"files"`, `"conn"`) | Metadata per protokol: HTTP request, DNS query, file transfer, dan koneksi |
| **Suricata alerts** (`event_type=="alert"`) | Deteksi berbasis signature (Emerging Threats) |
| **VirusTotal** | Reputasi domain/IP dan community comments |
| **URLhaus** | Database URL malware untuk memetakan domain ke malware family |

## Ringkasan Temuan

| Infeksi | Victim IP | Infrastruktur berbahaya | Payload | Malware |
|---|---|---|---|---|
| 1 | `192.168.75.249` | `hdmilg.xyz` / `185.239.243.112` | `catzx.exe` | **Emotet** |
| 2 | `192.168.75.146` | `hypercustom.top` / `45.95.203.28` | `/jollion/apines.exe` | **RedLine Stealer** |
| 3 | `192.168.75.232` | `efhoahegue.ru`, `afhoahegue.ru`, `xfhoahegue.ru` | `/s/1.exe` s.d. `/s/5.exe` | **Phorpiex** (worm) |

## Investigation / Walkthrough

### Pendekatan Umum

Alur yang sama dipakai pada ketiga PCAP:

1. **Mulai dari alert Suricata** untuk mendapatkan victim IP dan konteks awal.
2. **Pivot ke Zeek logs** (`http`, `dns`, `files`) untuk melihat domain, URI, dan file yang diunduh.
3. **Validasi indikator** di VirusTotal / URLhaus untuk menentukan malware family.

Query alert yang dipakai di awal setiap PCAP:

```
event_type=="alert" | count() by alert.severity,alert.category | sort count
```

Query ini mengelompokkan alert berdasarkan severity dan kategorinya, sehingga kita langsung tahu ada atau tidaknya alert yang signifikan sebelum menggali log lain.

---

## Infection 1

**PCAP:** `infection1.pcap`

### 1. Victim IP address

**Answer:** `192.168.75.249`

Query alert di atas menunjukkan satu alert dengan kategori **A Network Trojan was detected** (severity 1). Setelah itu saya klik kanan nilai kategori tersebut dan memilih **New search with this value** untuk melihat detail alert, termasuk source dan destination IP.

```
"A Network Trojan was detected"
```

Hasilnya: `192.168.75.249:3821` → `185.239.243.112:80` (TCP/HTTP). Source IP inilah yang menjadi korban.

![Ringkasan alert Suricata](images/infection-1/01-suricata-alert-summary.png)
![Pivot dengan New search with this value](images/infection-1/02-pivot-new-search-with-value.png)
![Detail alert Trojan](images/infection-1/03-trojan-alert-detail.png)

> ⚠️ **Verifikasi:** Signature alert terpotong di screenshot (`ET HUNTING SUSPICIOUS Firesa...`). Jika ingin ditampilkan lengkap, buka kolom `alert.signature` secara penuh.

### 2. Domain dengan HTTP status `404 Not Found`

**Answer:** `cambiasuhistoria.growlab.es`, `www.letscompareonline.com`

Pertanyaan meminta domain yang diakses lewat HTTP dan menghasilkan `404`. Untuk itu saya menggunakan **Zeek http log**, yang mencatat host, URI, dan status code setiap request.

```
_path=="http"
```

Kolom yang relevan adalah `host`, `uri`, `status_code`, dan `status_msg`. Ringkasan request yang tampil di screenshot:

| Host | Destination IP | URI | Status |
|---|---|---|---|
| `cambiasuhistoria.growlab.es` | `82.223.9.183` | `/wp-content/hGhY2/` | 404 Not Found |
| `www.letscompareonline.com` | `160.153.253.42` | `/de.letscompareonline.com/wYd/` | 404 Not Found |
| `ww25.gocphongthe.com` | `199.59.242.153` | `/wp-content/1MMC/?subid1=...` (terpotong) | 200 OK |
| `gocphongthe.com` | `103.224.212.222` | `/wp-content/1MMC/` | 302 Found |
| `vanddnabhargave.com` | `151.106.5.57` | `/about-us/` | 200 OK |
| `vanddnabhargave.com` | `151.106.5.57` | `/asset/W9o/` | 302 Found |
| `bhaktivrind.com` | `166.62.28.130` | `/cgi-bin/JBbb8/` | 500 Internal Server Error |
| `hdmilg.xyz` | `185.239.243.112` | `/catzx.exe` | tidak terlihat di screenshot |

> ⚠️ **Verifikasi:** Tabel ini disusun dari kesejajaran baris di beberapa screenshot (host/IP, URI, dan status code berada di kolom yang terpisah). Pastikan setiap baris cocok dengan data aslinya, terutama status code `hdmilg.xyz`.

Kedua domain `404` tersebut kemudian dicek di **VirusTotal**:

- `cambiasuhistoria.growlab.es`: 8/92 vendor menandainya malicious.
- `www.letscompareonline.com`: 3/92 vendor menandainya malicious.

![HTTP log: detail request 404](images/infection-1/04-http-log-404-detail.png)
![HTTP log: kolom host dan URI](images/infection-1/05-http-log-host-uri.png)
![HTTP log: kolom status code](images/infection-1/06-http-log-status-code.png)
![VirusTotal: cambiasuhistoria.growlab.es](images/infection-1/07-virustotal-cambiasuhistoria-growlab-es.png)
![VirusTotal: letscompareonline.com](images/infection-1/08-virustotal-letscompareonline-com.png)

**Catatan: mengapa domain `404` tetap bisa dianggap malicious?**

- **Infrastruktur malware sering sudah mati.** Domain atau URL yang menghosting payload biasanya cepat di-takedown. Host yang terinfeksi masih mencoba mengunduh, tetapi file sudah dihapus sehingga server mengembalikan `404`.
- **Kemungkinan C2 tersembunyi di halaman `404` palsu.** Pada teknik yang lebih canggih, penyerang dapat membuat server mengembalikan halaman `404` palsu kepada scanner biasa, sementara instruksi Command & Control (C2) disembunyikan di dalam HTML dan hanya dibaca oleh malware di mesin korban.

> ⚠️ **Verifikasi:** Poin kedua adalah penjelasan teoretis dan **tidak dibuktikan** oleh data PCAP ini (response body `404` tidak diperiksa). Pertimbangkan menandainya sebagai "kemungkinan" saja, atau tambahkan bukti jika kamu memeriksanya.

### 3. Domain dan IP dengan response_body_len `1,309`

**Answer:** `ww25.gocphongthe.com`, `199.59.242.153`

Masih memakai http log yang sama. Pada kolom `response_body_len` (ukuran konten tanpa kompresi yang dikirim server), hanya satu request sukses (`200 OK`) dengan nilai **1,309**, yaitu request ke `ww25.gocphongthe.com`.

![HTTP log: response_body_len 1,309](images/infection-1/09-http-200-response-body-len-1309.png)

### 4. Jumlah unique DNS request ke `cab[.]myfkn[.]com` (termasuk versi kapital)

**Answer:** `7`

Brim menyediakan query bawaan **Unique DNS Queries**. Pada screenshot, hasilnya setara dengan:

```
_path=="dns" | count() by query | sort -r
```

Query `count() by query` membedakan huruf besar dan kecil, sehingga `CAB.MYKFN.COM` (6) dan `cab.mykfn.com` (1) muncul sebagai dua baris terpisah. Total keduanya: **7**.

![DNS unique queries](images/infection-1/10-dns-unique-queries.png)

> ⚠️ **Verifikasi:** Soal menulis `cab[.]myfkn[.]com`, sedangkan screenshot menampilkan `cab.mykfn.com`. Cek apakah itu perbedaan penulisan di soal atau salah baca.

### 5. URI dari domain `bhaktivrind[.]com`

**Answer:** `/cgi-bin/JBbb8/`

Saya pivot ke domain tersebut dengan klik kanan pada nilai `bhaktivrind.com` di hasil DNS, lalu memilih **New search with this value**.

```
"bhaktivrind.com"
```

Hasil pencarian menampilkan http log (GET `/cgi-bin/JBbb8/`, status `500 Internal Server Error`) dan DNS log untuk domain tersebut.

![Pivot ke bhaktivrind.com](images/infection-1/11-pivot-bhaktivrind-com.png)
![HTTP log bhaktivrind.com](images/infection-1/12-http-bhaktivrind-com-uri.png)

### 6. IP server malicious dan executable yang diunduh

**Answer:** `185.239.243.112`, `catzx.exe`

Gunakan http log seperti pada nomor 3, atau query bawaan **HTTP Requests**. Pada screenshot, hasil di-filter dengan `cut` agar hanya menampilkan kolom penting:

```
_path=="http" | cut id.orig_h, id.resp_h, id.resp_p, method,host, uri | u...
```

> ⚠️ **Verifikasi:** Query pada screenshot terpotong di bagian akhir (`| u...`, kemungkinan `uniq`). Lengkapi sesuai query aslinya.

Request terakhir adalah `GET /catzx.exe` ke host `hdmilg.xyz` (`185.239.243.112`). IP ini sama dengan destination pada alert Trojan di nomor 1, dan source port `3821` pada alert cocok dengan request `catzx.exe` di http log. Jadi alert Suricata tersebut berkaitan langsung dengan download executable ini.

![HTTP requests: download catzx.exe](images/infection-1/13-http-requests-executable-download.png)

### 7. Nama malware (berdasarkan domain dari pertanyaan 2)

**Answer:** `Emotet`

Saya memeriksa **Community** tab di VirusTotal untuk `cambiasuhistoria.growlab.es`. Komentar di sana diberi tag `#emotet` dan merujuk ke paste yang memuat IoC Emotet.

![VirusTotal community: Emotet](images/infection-1/14-virustotal-community-emotet.png)

> ⚠️ **Verifikasi:** Atribusi ini berasal dari **komentar komunitas**, bukan dari analisis file. Untuk penguat, cek juga detection label vendor atau hash `catzx.exe` jika tersedia.

---

## Infection 2

**PCAP:** `infection2.pcap`

### 1. Victim IP address

**Answer:** `192.168.75.146`

Langkah awal sama: cek alert yang muncul.

```
event_type=="alert" | count() by alert.severity,alert.category | sort count
```

Ada dua kategori: **Potentially Bad Traffic** (2 alert, severity 2) dan **A Network Trojan was detected** (2 alert, severity 1). Detail alert Trojan menunjukkan source `192.168.75.146` sebagai korban.

![Ringkasan alert berdasarkan kategori](images/infection-2/01-alert-category-summary.png)
![Detail alert Trojan](images/infection-2/02-trojan-alert-detail.png)

### 2. IP tujuan koneksi POST

**Answer:** `5.181.156.252`

### 3. Jumlah koneksi POST ke IP tersebut

**Answer:** `3`

Saya mencari semua request POST dari korban:

```
192.168.75.146 | post
```

Hasilnya tiga request `POST /` dari `192.168.75.146` ke `5.181.156.252:80`.

![HTTP POST connections](images/infection-2/03-http-post-connections.png)

> ⚠️ **Verifikasi:** Draft asli tidak menjelaskan langkah untuk nomor 2 dan 3. Penjelasan di atas disusun dari screenshot. Selain itu, interpretasi POST ini (misalnya sebagai C2 atau exfiltration) **belum dibuktikan** karena isi request tidak dianalisis.

### 4. Domain tempat binary diunduh

**Answer:** `hypercustom.top`

Alert Trojan memiliki signature yang mengandung **EXE DL**, artinya terdeteksi permintaan HTTP untuk mengunduh file executable Windows. Saya lalu memeriksa http log untuk mencari host yang menjadi sumber unduhan tersebut.

```
_path=="http"
```

![Signature alert](images/infection-2/04-alert-signatures.png)
![HTTP log: unduhan binary](images/infection-2/05-http-log-binary-download.png)

### 5. Nama binary lengkap dengan URI

**Answer:** `/jollion/apines.exe`

### 6. IP address yang menghosting binary

**Answer:** `45.95.203.28`

Dari http log di atas: `GET hypercustom.top /jollion/apines.exe` menuju `45.95.203.28:80`.

### 7. Alert "A Network Trojan was detected": source dan destination IP

**Answer:** *(tidak tertulis di draft asli)*

Dari screenshot, kedua alert memiliki source `192.168.75.146` dan destination `45.95.203.28` (port `80`), dengan signature berikut:

- `ET USER_AGENTS Suspicious User-Agent (AutoHotkey)`
- `ET HUNTING SUSPICIOUS Firesale gTLD EXE DL with no Referer June ...` (terpotong)

> ⚠️ **Verifikasi:** Draft kamu tidak menuliskan jawaban untuk nomor ini. Jawaban `192.168.75.146` → `45.95.203.28` diambil dari screenshot, jadi cek lagi sebelum dipublikasikan. Signature kedua terpotong di layar.

### 8. Nama stealer (berdasarkan domain `.top` dan URLhaus)

**Answer:** `Redline Stealer`

Saya mencari `hypercustom.top` di **URLhaus**. Beberapa URL di domain tersebut, termasuk `http://hypercustom.top/jollion/apines.exe`, diberi tag **RedLineStealer**.

![URLhaus: hypercustom.top](images/infection-2/06-urlhaus-hypercustom-top.png)

---

## Infection 3

**PCAP:** `infection3.pcapng`

### 1. Victim IP address

**Answer:** `192.168.75.232`

Query alert dikelompokkan berdasarkan source, destination, dan port:

```
event_type=="alert" | count() by src_ip,dest_ip,dest_port | sort -r count
```

`192.168.75.232` mendominasi sebagai source alert, termasuk ke tiga IP eksternal (`63.251.106.25`, `199.21.76.77`, `162.217.98.146`) pada port `80`.

![Ringkasan alert berdasarkan src, dest, dan port](images/infection-3/01-alert-src-dst-summary.png)

> ⚠️ **Verifikasi:** Draft asli tidak menjelaskan alasan pemilihan IP ini. Selain itu, ada alert dari `192.168.75.133` yang tidak dibahas. Pastikan host tersebut memang di luar scope pertanyaan.

### 2. Tiga C2 domain tempat binary diunduh (urut dari timestamp terawal)

**Answer:** `efhoahegue.ru`, `afhoahegue.ru`, `xfhoahegue.ru`

Saya memakai http log untuk melihat domain tujuan, user agent, dan URI:

```
_path=="http" | count() by id.orig_h, id.resp_h, id.resp_p, method, host, user_agent, uri
```

Query ini merangkum request unik per kombinasi host, user agent, dan URI. Dari sana terlihat tiga domain dengan pola serupa (`*fhoahegue.ru`) yang mengunduh `/s/N.exe` dengan user agent yang sama. Ketiga domain dicek di VirusTotal:

| Domain | VirusTotal | Tag |
|---|---|---|
| `afhoahegue.ru` | 12/92 | `dga` |
| `efhoahegue.ru` | 14/92 | malicious web sites, spyware and malware, phishing |
| `xfhoahegue.ru` | 15/92 | `nxdomain`, `potential-c2`, `dga` |

![HTTP log: C2 domains](images/infection-3/02-http-log-c2-domains.png)
![HTTP log: daftar URI](images/infection-3/03-http-log-uri-list.png)
![VirusTotal: afhoahegue.ru](images/infection-3/04-virustotal-afhoahegue-ru.png)
![VirusTotal: efhoahegue.ru](images/infection-3/05-virustotal-efhoahegue-ru.png)
![VirusTotal: xfhoahegue.ru](images/infection-3/06-virustotal-xfhoahegue-ru.png)

> ⚠️ **Verifikasi:** Soal meminta urutan **berdasarkan timestamp**, tetapi query `count() by ...` tidak menampilkan waktu. Jelaskan bagaimana urutan `efhoahegue.ru` → `afhoahegue.ru` → `xfhoahegue.ru` ditentukan, atau tambahkan query yang mengurutkan berdasarkan `ts`.

### 3. IP address dari ketiga domain

**Answer:** `162.217.98.146`, `199.21.76.77`, `63.251.106.25`

> ⚠️ **Verifikasi:** Pemetaan setiap domain ke IP **tidak terlihat jelas** di screenshot (panel Log Details tidak sinkron dengan baris yang dipilih). Buktikan pasangan domain–IP, misalnya dengan:
> ```
> _path=="http" | count() by host, id.resp_h
> ```

### 4. Jumlah unique DNS query ke domain dari IP pertama

**Answer:** `2`

Saya mencari log DNS yang berkaitan dengan salah satu IP:

```
_path=="dns" | 199.21.76.77
```

Hasilnya dua entri DNS dari `192.168.75.232` ke DNS server `192.168.75.2:53`.

![DNS log untuk 199.21.76.77](images/infection-3/07-dns-queries-199-21-76-77.png)

> ⚠️ **Verifikasi:**
> - Screenshot memfilter `199.21.76.77`, yang merupakan IP **kedua** pada jawaban nomor 3, padahal soal menyebut IP **pertama**. Pastikan IP dan domain yang dimaksud sudah benar.
> - Dua entri tersebut memiliki `uid` yang sama. Untuk menghitung *unique query*, sebaiknya pakai `_path=="dns" | count() by query`.

### 5. Jumlah binary yang diunduh dari domain tersebut

**Answer:** `5`

```
_path=="http" | count() by uri
```

Terlihat lima URI executable berbeda, yaitu `/s/1.exe` sampai `/s/5.exe`, masing-masing muncul 3 kali.

![HTTP URI count](images/infection-3/08-http-uri-count-binaries.png)

> ⚠️ **Verifikasi:** Query ini menghitung URI untuk **semua host**, bukan satu domain. Jika soal menanyakan satu domain, tambahkan filter `host==...`. Angka 3 per URI kemungkinan karena tiga domain, tetapi itu belum terbukti dari screenshot.

### 6. User agent yang dipakai untuk mengunduh binary

**Answer:**

```
Mozilla/5.0 (Macintosh; Intel Mac OS X 10.9; rv:25.0) Gecko/20100101 Firefox/25.0
```

Nilai ini terlihat pada kolom `user_agent` di http log pada nomor 2. Versi Firefox 25 sudah sangat lama sehingga user agent ini layak dicurigai sebagai hard-coded atau palsu, dan bisa dijadikan indikator untuk deteksi.

### 7. Total koneksi DNS pada PCAP

**Answer:** `986`

Gunakan query bawaan **Activity Overview**, yang setara dengan:

```
count() by _path | sort -r
```

Query ini menghitung jumlah log per tipe Zeek. Log `dns` berjumlah **986**, lalu `conn` (914), `files` (574), dan `ssl` (331).

![Activity Overview](images/infection-3/09-activity-overview-dns-count.png)

### 8. Nama worm (OSINT dari domain pertama pada nomor 2)

**Answer:** `Phorpiex`

Sesuai petunjuk soal, saya mencari informasi domain tanpa mengakses domainnya langsung. Komentar komunitas VirusTotal untuk `afhoahegue.ru` menyebut domain ini sebagai **Phorpiex C2**.

![VirusTotal community: Phorpiex](images/infection-3/10-virustotal-community-phorpiex.png)

> ⚠️ **Verifikasi:**
> - Soal menyebut **domain pertama** dari nomor 2 (`efhoahegue.ru`), tetapi bukti yang kamu tampilkan berasal dari `afhoahegue.ru`. Tambahkan bukti untuk domain pertama atau sesuaikan penjelasannya.
> - Draft asli menulis "Phorphiex" dan kalimat penutupnya terpotong (`it's not problem s...`). Screenshot menunjukkan ejaan **Phorpiex**, jadi saya memakai ejaan ini. Pastikan ejaan yang diterima platform.

---

## Analysis

| Infeksi | Alur yang terlihat di traffic |
|---|---|
| **1: Emotet** | Korban mengakses beberapa domain dengan URI berpola `/wp-content/...`. Sebagian berstatus `404` atau `302`, lalu mengunduh `catzx.exe` dari `185.239.243.112`, yang memicu alert *A Network Trojan was detected*. |
| **2: RedLine Stealer** | Korban mengunduh `/jollion/apines.exe` dari `hypercustom.top` (`45.95.203.28`), lalu melakukan tiga POST ke `5.181.156.252`. URLhaus memetakan domain ini ke RedLineStealer. |
| **3: Phorpiex** | Korban mengunduh `/s/1.exe` sampai `/s/5.exe` dari tiga domain bernama mirip (`*fhoahegue.ru`) dengan user agent Firefox 25 yang sama. Pola nama domain dan tag `dga` pada VirusTotal konsisten dengan C2 yang dihasilkan secara algoritmik. |

Beberapa pola yang berguna untuk detection:

- **Download executable via HTTP tanpa Referer** memicu signature Suricata (`EXE DL`) pada Infeksi 2.
- **User agent tidak biasa**, seperti AutoHotkey (Infeksi 2) dan Firefox 25 (Infeksi 3), bisa dijadikan indikator tambahan.
- **Domain dengan pola mirip** (`*fhoahegue.ru`) mengindikasikan infrastruktur C2 dengan DGA.

> ⚠️ **Verifikasi:** Kalimat soal "determine who stands behind the attacks" tidak dijawab secara eksplisit di draft. Pada writeup ini kesimpulan dibatasi pada malware family (Emotet, RedLine Stealer, Phorpiex). Atribusi ke threat actor tidak didukung data PCAP.

## IOC Summary

Semua IOC di-defang agar tidak terklik secara tidak sengaja.

| Infeksi | Tipe | Value | Konteks |
|---|---|---|---|
| 1 | IP | `192[.]168[.]75[.]249` | Victim |
| 1 | Domain | `cambiasuhistoria[.]growlab[.]es` | HTTP 404, VirusTotal 8/92 |
| 1 | Domain | `www[.]letscompareonline[.]com` | HTTP 404, VirusTotal 3/92 |
| 1 | Domain / IP | `ww25[.]gocphongthe[.]com` / `199[.]59[.]242[.]153` | HTTP 200, response_body_len 1,309 |
| 1 | Domain | `cab[.]mykfn[.]com` | 7 DNS queries |
| 1 | URI | `bhaktivrind[.]com/cgi-bin/JBbb8/` | HTTP request |
| 1 | IP / File | `185[.]239[.]243[.]112` / `catzx.exe` | Malware download |
| 2 | IP | `192[.]168[.]75[.]146` | Victim |
| 2 | IP | `5[.]181[.]156[.]252` | 3 HTTP POST |
| 2 | Domain / IP | `hypercustom[.]top` / `45[.]95[.]203[.]28` | Hosting binary |
| 2 | URI | `hypercustom[.]top/jollion/apines.exe` | RedLine Stealer |
| 3 | IP | `192[.]168[.]75[.]232` | Victim |
| 3 | Domain | `efhoahegue[.]ru`, `afhoahegue[.]ru`, `xfhoahegue[.]ru` | C2, download binary |
| 3 | IP | `162[.]217[.]98[.]146`, `199[.]21[.]76[.]77`, `63[.]251[.]106[.]25` | IP C2 (pemetaan domain perlu diverifikasi) |
| 3 | User agent | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.9; rv:25.0) Gecko/20100101 Firefox/25.0` | HTTP download |

## Conclusion

Dari tiga PCAP ditemukan tiga infeksi dengan malware family berbeda: **Emotet**, **RedLine Stealer**, dan **Phorpiex**. Pada ketiganya, alert Suricata dan Zeek http log cukup untuk menemukan victim IP dan sumber download payload. Validasi lewat VirusTotal dan URLhaus kemudian menghubungkan infrastruktur tersebut ke malware family yang sesuai.

Hal yang dipelajari dari latihan ini:

- Brim memudahkan pivot cepat dari alert ke Zeek logs tanpa harus berpindah tool.
- Satu PCAP kecil sudah cukup untuk membangun IOC (domain, IP, URI, user agent) yang dapat dipakai untuk detection.
- Atribusi malware family sebaiknya didukung lebih dari satu sumber, tidak hanya komentar komunitas.

## Quick Reference: Query Brim yang Digunakan

| Tujuan | Query |
|---|---|
| Ringkasan alert per kategori | `event_type=="alert" \| count() by alert.severity,alert.category \| sort count` |
| Alert per source, destination, port | `event_type=="alert" \| count() by src_ip,dest_ip,dest_port \| sort -r count` |
| Semua HTTP request | `_path=="http"` |
| DNS query unik | `_path=="dns" \| count() by query \| sort -r` |
| HTTP request per kombinasi host/UA/URI | `_path=="http" \| count() by id.orig_h, id.resp_h, id.resp_p, method, host, user_agent, uri` |
| Jumlah log per tipe Zeek | `count() by _path \| sort -r` |
