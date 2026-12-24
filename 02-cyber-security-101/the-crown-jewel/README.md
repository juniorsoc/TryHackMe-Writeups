# The Crown Jewel: reverse shell, ARP spoofing i eksfiltracja przez DNS

> Pokój TryHackMe: [The Crown Jewel](https://tryhackme.com/room/thecrownjewel). Dane labowe, analiza w Splunku i Wiresharku.

## Dane

| Pole | Wartość |
|---|---|
| Data zdarzeń | 30.11.2025 (UTC) |
| Alert | Reverse Shell Outbound Connection Detected (High) |
| Klient | Imperium Labs (monitorowany przez MSSP) |
| Serwer Jira | `10.10.10.100` |
| Zewnętrzny adres (C2) | `1.1.1.1:8080` |
| MAC atakującego | `00:0c:29:11:22:33` |
| Domena eksfiltracji | `exfil-domain.xyz` |
| User-Agent | `CVE-202X-EXPLOIT` |

## Podsumowanie

IDS wykrył reverse shell wychodzący z serwera Jira. Dalsza analiza pokazała wieloetapowy atak: exploit RCE na Jirze, skanowanie sieci, ARP spoofing (MITM), przechwycenie danych logowania i eksfiltrację danych przez DNS.

## Oś czasu

| Czas (UTC) | Źródło | Opis |
|---|---|---|
| 09:30:10 | HTTP | `1.1.1.1` wysyła exploit na Jirę |
| 09:30:12 | IDS | alert reverse shell, Jira → `1.1.1.1:8080` |
| 09:30:13 | NetFlow | potwierdzenie połączenia (4200 bajtów) |
| 09:31:00 | NetFlow | początek skanowania sieci z Jiry |
| 09:31:18 | NetFlow | Jira → `10.10.10.200:8443` |
| 09:33:00 – 09:33:44 | PCAP | ARP spoofing, 90 odpowiedzi |
| 09:33:05 | PCAP | przechwycone logowanie przez HTTP |
| 09:35:00 – 09:37:04 | DNS | 500 zapytań z `10.10.10.200` |

## Analiza

### 1. Reverse shell

2 sekundy po exploicie Jira sama połączyła się z tym samym adresem na porcie 8080, więc atakujący mógł zdalnie wykonywać polecenia.

<img src="screenshots/01-ids-alert.png" alt="Alert IDS" width="700">

### 2. Exploit na Jirze

User-Agent `CVE-202X-EXPLOIT` wystąpił 1 raz (0.055%), pozostałe po ponad 300 razy. Żądanie `POST /vulnerable_endpoint?cmd=RCE` to próba zdalnego wykonania kodu. Kod 404 nie dowodzi, że atak się nie udał.

<img src="screenshots/02-user-agent.png" alt="Lista User-Agentów" width="700">

### 3. Skanowanie sieci

59 połączeń z Jiry na porty 22, 80, 443 i 445, do wielu adresów. To rozpoznanie sieci, jeszcze nie lateral movement.

Jira połączyła się z nim na porcie 8443, a niecałe 4 minuty później zaczął wysyłać zapytania DNS. Może to wskazywać na lateral movement, ale nie mam na to dowodu.

<img src="screenshots/03-netflow.png" alt="Porty docelowe" width="700">

### 4. ARP spoofing

jeden MAC podawał się za bramę `10.10.10.1` i za `10.10.10.150`, czyli stanął pośrodku.

<img src="screenshots/05-arp.png" alt="Fałszywe odpowiedzi ARP" width="700">

### 5. Przechwycone dane logowania

`10.10.10.150` wysłał login i hasło do bramy, ale ramka trafiła na MAC atakującego. HTTP (port 80) ich nie szyfruje.

<img src="screenshots/06-post.png" alt="Przechwycone logowanie, hasło zamazane" width="700">

### 6. Eksfiltracja przez DNS

500 zapytań w około 2 minuty z długimi, losowo wyglądającymi subdomenami. Wskazuje to na eksfiltrację. Nie odkodowałem ich, więc nie wiem, jakie dane wyciekły.

<img src="screenshots/07b-dns-zapytania.png" alt="Zapytania do exfil-domain.xyz" width="700">

## Werdykt

Prawdziwy atak (True Positive), pewność: wysoka.

**Dlaczego:** exploit, alert IDS i NetFlow zgadzają się co do adresu, portu i czasu, a w PCAP widać ARP spoofing i przechwycone logowanie.

**Czego brakuje:** dowodu przejęcia `10.10.10.200` i informacji, jakie dane wyciekły.

## Zalecenia

**Natychmiast**
- odizolować Jirę i host `10.10.10.200` od sieci (bez wyłączania, żeby nie stracić dowodów),
- zmienić przechwycone hasło,
- zablokować `exfil-domain.xyz` i `1.1.1.1:8080`.

**Zapobieganie**
- załatać Jirę i ograniczyć jej połączenia wychodzące,
- DHCP Snooping i Dynamic ARP Inspection na switchu, alert gdy jeden MAC podaje się za kilka IP,
- HTTPS, SSH i SFTP zamiast HTTP, Telnetu i FTP, do tego MFA,
- DNS tylko przez firmowy serwer (reszta blokowana na firewallu), logi DNS w SIEM.

## Czego się nauczyłem

Nauczyłem się w praktyce, jak działa reverse shell i na co zwracać uwagę, żeby go wykryć.

- Najważniejsza jest korelacja czasowa. Pomaga schemat: kto → do kogo → na jaki port → kiedy.
- Drobne szczegóły, które na pierwszy rzut oka wydają się bez znaczenia, mogą zmienić cały obraz dochodzenia.
- Nietypowy User-Agent może wskazać, z czym mamy do czynienia.
- Przed ARP spoofingiem chronią DHCP Snooping i Dynamic ARP Inspection, warto też mieć alert, gdy jeden MAC podaje się za kilka IP.
- Haseł nie wolno przesyłać przez HTTP, Telnet ani FTP.
- Komputery powinny pytać tylko firmowy DNS, a resztę trzeba blokować na firewallu.
- Dużo zapytań DNS w krótkim czasie może oznaczać eksfiltrację danych.
- Krótkie połączenia na port 445 do wielu hostów wskazują na skanowanie sieci.

## Zapytania i filtry

```
index=network_logs log_type=ids
index=network_logs log_type=http
index=network_logs log_type=netflow event.src_ip=10.10.10.100
index=network_logs log_type=dns "exfil-domain.xyz"
arp.opcode == 2
http.request.method == "POST" && eth.dst == 00:0c:29:11:22:33
```
