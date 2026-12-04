# Granskningsrapport: Pathlatch

| | |
|---|---|
| Granskat projekt | Pathlatch |
| Källa / version | https://github.com/Mikael-Gustavsson/pathlatch (modulsökväg i `go.mod:1`). Version `0.1.0-poc` (`internal/cli/cli.go:30`). Den granskade kopian saknar git-metadata, så commit/tagg kunde inte fastställas. |
| Granskningsdatum | 2026-12-04 |
| Granskningsmetod | Statisk kodanalys (AI-assisterad), ingen exekvering |
| Tänkt användning | Fjärråtkomst via SFTP till utvalda filer på en server med blandad informationsklassning (skyddad miljö, Linux-server; både öppen information och känsliga personuppgifter/medicinska forskningsdata) |

## 1. Sammanfattning och rekommendation

- **Rekommendation:** Godkänd med villkor

Pathlatch är en liten, välavgränsad och mycket noggrant skriven Go-tjänst. Den gör det som beskrivs (en SSH-server som bara erbjuder SFTP med en regelstyrd behörighetskontroll per fil) och inget mer. Vi hittade ingen skadlig kod, inga nätverksanrop utöver den egna lyssnande porten, ingen telemetri, inga hemligheter och inga osäkra konstruktioner som injektion eller deserialisering. Säkerhetsdesignen är genomtänkt: default deny, symlänkar löses innan regelkontrollen och filen öppnas sedan med `openat2(RESOLVE_NO_SYMLINKS)`, hårda länkar och skiftlägesokänsliga filsystem vägras, och ingen åtkomst sker utan att en auditpost skrivs. De viktigaste begränsningarna är att projektet själv kallar sig proof of concept, inte har granskats externt och förvaltas av en enda person (F-01), och att auditloggen inte är manipulationsskyddad lokalt (F-02). För vår miljö med känsliga personuppgifter ska Pathlatch därför vara ett *extra* skydd ovanpå Unix-behörigheter, aldrig det enda skyddet. Projektets egen `SECURITY.md:3-5` säger samma sak.

| Område | Betyg (1–5) | Kommentar |
|---|---|---|
| Korrekthet & avgränsning | 5 | Gör det som utlovas och inget annat. Inga dolda funktioner. Kända begränsningar är dokumenterade. |
| Säkerhet | 4 | Stark design med fail closed. Kvarstående risker är dokumenterade egenskaper (kapplöpning vid katalogbyte, metadata utan auditpost, synliga katalognamn). |
| Leveranskedja & beroenden | 4 | Tre direkta beroenden, alla från välkända källor. Låsfil (`go.sum`), SHA-pinnade Actions, govulncheck, SBOM och attestering av byggets ursprung. Ursprunget för den granskade kopian kunde inte verifieras. |
| Loggning & spårbarhet | 4 | Strukturerad JSON-auditlogg för inloggning, öppning, stängning och nekande. Ingen åtkomst utan loggpost. Loggen är inte manipulationsskyddad lokalt och reload-händelser saknar uppgift om vad som ändrades. |
| Arkitektur | 5 | Tydliga lager. Filsystemsåtkomst är centraliserad till `fsguard` och arkitekturen kontrolleras av ett test. |
| Kvalitet & förvaltningsbarhet | 3 | Mycket hög testtäckning av säkerhetsegenskaper och god dokumentation, men PoC-status, en enda förvaltare och ingen extern granskning. |

**Antal fynd:** Kritisk 0 · Hög 0 · Medel 2 · Låg 9 · Info 4

**Villkor som måste vara uppfyllda före användning:**

1. **Unix-separation först.** Kontot `pathlatch` får inte ha någon filsystemsåtkomst till data som inte ska serveras. Dölj känsliga kataloger med `InaccessiblePaths=` och begränsa `ReadWritePaths=` till kataloger med skrivregler (`deploy/pathlatch.service:20-24`).
2. Kör med den medföljande systemd-unit:en eller likvärdig härdning, som icke-root utan capabilities, på Linux 5.6 eller senare.
3. Inga andra lokala användare får ha skrivrätt i kataloger ovanför de serverade katalogerna (F-04). Servera inte ZFS-dataset som är skiftlägesokänsliga, FUSE-filsystem ovanpå sådana filsystem eller bind mounts som gör känsliga kataloger synliga (F-14).
4. Auditloggen ska gå till journald och vidarebefordras till central loggserver (F-02). Läsbehörighet och gallringstid för loggen ska bestämmas eftersom den innehåller personuppgifter, och diskutrymmet ska övervakas (F-03).
5. `require security-key` (FIDO2) ska anges för varje identitet som når känsliga data. För dessa identiteter ska dessutom `max_session` vara högst 2 timmar och `idle_activity = sftp` (F-11).
6. Tjänsten ska bara lyssna på ett internt interface och källadresserna ska begränsas i brandväggen.
7. `keys` och `rules` ska versionshanteras eller ändras via ändringshantering (F-10). Kör `pathlatch validate`/`check` efter varje ändring. Undvik jokertecken i katalogdelar där katalognamn är känsliga (F-05).
8. Bygg från en fastställd commit som vi själva har granskat, eller verifiera releasens attestering och `SHA256SUMS`. Utse en intern förvaltningsansvarig som bevakar säkerhetsuppdateringar (F-01).

## 2. Projektöversikt

| Egenskap | Värde |
|---|---|
| Språk | Go (`go 1.26.0`, toolchain `go1.26.11`, `go.mod:3-5`) |
| Ramverk/bibliotek | `golang.org/x/crypto/ssh` (SSH-server), `github.com/pkg/sftp` (SFTP request server), `golang.org/x/sys/unix` (systemanrop) |
| Storlek | 30 Go-filer, cirka 8 700 rader: 16 produktionsfiler (cirka 4 200 rader) och 14 testfiler (cirka 4 500 rader, 129 test-/fuzzfunktioner) |
| Plattform | Endast Linux (kräver `openat2`, kernel 5.6 eller senare) |
| Ingångspunkt | `cmd/pathlatch/main.go:11-13` → `internal/cli.Run` med underkommandona `serve`, `validate`, `check`, `explain`, `fingerprint` och `version` (`internal/cli/cli.go:83-122`) |
| Nätverk | En TCP-lyssnare, som standard `127.0.0.1:2222` (`internal/config/settings.go:31`, `internal/cli/cli.go:351`). Inga utgående anslutningar. |
| Bygg/paket | `go.mod`, `go.sum`. Inga Makefile, Dockerfile eller installationsskript. |
| CI | `.github/workflows/ci.yml` (gofmt, vet, test med race-detektor, fuzzning, govulncheck, statiskt bygge), `.github/workflows/release.yml` (bygge, SBOM, SHA256SUMS, attestering av byggets ursprung), `.github/dependabot.yml` |
| Drift | `deploy/pathlatch.service` (systemd med omfattande härdning) |
| Exempel | `examples/pathlatch.conf`, `examples/keys` (endast utkommenterade och avkortade exempelnycklar), `examples/rules` |
| Licens | MIT (`LICENSE`) |

**Avvikande filer:** Inga binärer, ingen minifierad eller obfuskerad kod, inga stora base64-block, inga arkiv, inga `.env`-filer och inga privata nycklar eller certifikat. En sökning efter `BEGIN .*PRIVATE KEY`, långa base64-strängar och kända exfiltreringsmål (webhook, Discord, Telegram, pastebin, IP-URL:er) gav inga träffar. Det enda skalskriptet, `.github/test-summary.sh`, körs bara i CI och formaterar testresultat.

**Git-historik:** Saknas i den granskade kopian (ingen `.git`-katalog). Antal bidragsgivare och senaste aktivitet gick inte att avgöra från historiken. `LICENSE:3` anger en enskild upphovsperson.

**Dokumentation som saknas i kopian:** `docs/GETTING_STARTED.md` refereras från `README.md:71` och `release.yml:41,65` men finns inte i kopian (F-12).

## 3. Korrekthet och avgränsning

### Påstått syfte (README)

En enda körbar fil med en egen SSH-server som bara erbjuder SFTP. Varje filoperation kontrolleras mot en regelfil i klartext (`read`/`append`/`write`/`deny` per identitet). Tjänsten ger inget skal, ingen kommandokörning och ingen portvidarebefordran, och den använder inte systemets sshd eller Unix-konton (`README.md:5-20`).

### Faktiskt beteende

| Påstående | Verifierat i kod |
|---|---|
| Bara inloggning med publik nyckel | Endast `PublicKeyCallback` är satt. Lösenord och keyboard-interactive saknas (`internal/sshd/sshd.go:199-212`). |
| Bara SFTP-subsystemet | Kanaler som inte är `session` avvisas (`sshd.go:569-572`). Bara `subsystem sftp` accepteras, övriga förfrågningar avvisas (`sshd.go:610-635`). Globala förfrågningar avvisas utom keepalive (`sshd.go:599-608`). |
| Default deny, deny vinner, starkaste rättigheten gäller | `internal/policy/policy.go:131-157` |
| Regler matchas mot den verkliga sökvägen efter symlänkar | `internal/fsguard/fsguard.go:94-100` (`EvalSymlinks`) följt av `openNoFollow` med `RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS` (`fsguard.go:143-166`) |
| Hårda länkar vägras | `requireServable` vägrar om `Nlink > 1` (`fsguard.go:425-437`). Trunkering sker först efter kontrollen (`fsguard.go:334-336, 358-363`). |
| Skiftlägesokänsliga filsystem vägras | `internal/fsguard/casefold.go:24-36, 64-80, 87-119` |
| Append-only upprätthålls | `O_APPEND` och kontroll av offset (`fsguard.go:337-343, 401-412`) |
| Rename, delete, mkdir, chmod, chown och länkar vägras | `internal/sftpfront/sftpfront.go:341-373` |
| Egna filer serveras aldrig | `policy.go:112-122, 135-137` och `internal/config/load.go:203-247` |
| Ingen åtkomst utan auditpost | `sftpfront.go:95-113, 223-226, 391-393, 401-403` |
| Vägrar köra som root eller med capabilities | `cli.go:295-304`, `fsguard.go:728-741` |
| Vägrar konfiguration som tjänsten själv kan skriva | `load.go:263-319`, `cli.go:313-317, 362` |
| Nyckelåterkallelse avslutar sessioner | `sshd.go:276-290, 515-529`, `cli.go:384-393` |

### Avvikelser

- **Saknas:** Inga stubbar eller `TODO`/`FIXME` (sökning utan träff). Det som saknas är dokumenterat i README under "Limitations" (`README.md:371-391`): `verify-required` (FIDO2-PIN) vägras aktivt (`internal/config/keys.go:157-163`, fail closed), och Landlock/seccomp, rename, `from=`/utgångsdatum för nycklar och en hashkedjad logg saknas. Därutöver saknas `docs/GETTING_STARTED.md` i kopian (F-12).
- **Mer/annat:** Inget hittat. Inga utgående nätverksanrop, ingen telemetri, ingen självuppdatering, ingen `os/exec` i produktionskod (enda träffen är testet `internal/sshd/deps_test.go:53`, som bygger binären för att kontrollera beroendeversioner), inga miljövariabler läses, inga dolda endpoints och inga hårdkodade användare. SSH-serverns versionssträng är `SSH-2.0-pathlatch` (`sshd.go:206`).
- **Logiska fel:** Inga i kärnflödena. Mindre avvikelser i kantfall: back-off utdelas även när `MaxStartups` är fullt (F-09), och sökvägar med ogiltig UTF-8 loggas tvetydigt (F-08).

**Avgränsning för vårt syfte:** Mycket väl avgränsad. Tjänsten har en enda uppgift och en liten attackyta.

## 4. Säkerhet

### 2a. Leveranskedja och skadlig kod
Inga installationsskript, hooks, `build.rs`-motsvarigheter eller `go:generate`-direktiv. Ingen `eval`, ingen dynamisk kodladdning, ingen cgo (`CGO_ENABLED=0` vid bygge) och ingen obfuskering. CI använder `pull_request`, inte `pull_request_target`. Behörigheterna är minimala (`contents: read`, `ci.yml:13-14`) och alla Actions är pinnade med commit-SHA (`ci.yml:20-21, 42`, `release.yml:24-25, 52`). Releaser attesteras och får SBOM (`release.yml:44-56`). Inga tecken på skadlig kod eller prompt injection. Ursprunget för den granskade kopian kunde inte verifieras (se avsnitt 9). → F-01, F-12

### 2b. Beroenden
Tre direkta beroenden och ett indirekt, versioner pinnade via `go.sum`. Se avsnitt 8. CI kör `govulncheck` vid varje push och varje vecka (`ci.yml:9-11, 60-61`). Tjänsten vägrar starta om `x/crypto` är äldre än v0.52.0 (`internal/sshd/deps.go:13-45`).

### 2c. Hemligheter och konfiguration
Inga hårdkodade hemligheter. Värdnyckeln (ed25519) genereras vid första start med läge 0600 och vägras om grupp eller övriga kan läsa den (`load.go:138-196`). Standardvärdena är säkra: lyssning på loopback (`settings.go:31`), ingen debugfunktion och endast publika nycklar. Nyckeltyperna är begränsade till ed25519, ECDSA P-256, FIDO2 och RSA på minst 3072 bitar (`keys.go:12-22, 189-205`), och `authorized_keys`-optioner vägras (`keys.go:149-152`). Svaga SSH-algoritmer (SHA-1, MD5, CBC, RC4, 3DES) filtreras bort (`sshd.go:129-186`). Containerfiler saknas. Session- och tidsgränserna är generösa som standard (F-11).

### 2d. Indata, injektion och utdata
Ingen SQL, inga mallar, ingen deserialisering av opålitlig data och inga skalanrop. Klientens sökvägar normaliseras (`fsguard.go:69-91`, max 4096 byte). Mönstermatchningen är linjär utan backtracking (`internal/glob/glob.go:174-207, 237-272`) och fuzzas i CI. Konfigurationsfilerna läses utan att symlänkar följs (`load.go:105-122`) och tolkas rad för rad med radnummer i felmeddelandena. Ett fel stoppar start eller reload (fail closed). Felmeddelanden till klienten är generiska SFTP-statuskoder (`sftpfront.go:201-213`). Tjänsten skyddar mot path traversal, symlänkbyte (TOCTOU), hårda länkar, FIFO-filer och skiftlägesbyte. Kvarstående risker: → F-04, F-13, F-14

### 2e. Autentisering, behörighet och sessioner
Inloggning sker med publik nyckel och nyckeln slås upp på fingeravtryck, varefter hela nyckeln jämförs (`keys.go:42-56`). Högst 6 försök per anslutning (`sshd.go:209`). `require security-key` begränsar en identitet till FIDO2 (`sshd.go:224-227, 258-262`). Behörigheten kontrolleras på serversidan för varje operation via `fsguard`/`policy`, och kontrollen görs om vid varje läsning eller skrivning på öppna handtag (`sftpfront.go:278-305`, `fsguard.go:712-719`). Skydd mot brute force och resursuttömning finns i flera lager (`sshd.go:29-58, 378-430`). Sessioner har idle-timeout och maximal livslängd (`sshd.go:546-552, 648-685`). → F-05, F-06, F-09, F-11

### 2f. Kryptografi och dataskydd
Ingen egenutvecklad kryptografi. Transportkrypteringen sköts helt av `x/crypto/ssh` med svaga algoritmer bortfiltrerade. `crypto/rand` används för värdnyckeln och sessions-ID (`load.go:141`, `sshd.go:488-492`). Nya filer skapas med läge 0640 (`fsguard.go:386`) och unit-filen sätter `UMask=0027`. Ingen tredjelandsöverföring förekommer (inga utgående anrop). Tjänsten krypterar inte data i vila, vilket är utanför dess syfte. Auditloggen innehåller personuppgifter (klientadress, identitet, sökvägar och användarnamn vid misslyckad inloggning, `README.md:272-276`). Det kräver beslut om gallring och åtkomst enligt GDPR (villkor 4).

### 2g. Loggning, spårbarhet och felhantering
Loggningen är god. Strukturerad JSON per rad (`internal/audit/audit.go:14-32`) och klientstyrda fält kapas vid 1024 byte (`audit.go:42-52`). Följande loggas:

| Händelsetyp | Plats |
|---|---|
| Start och stopp | `cli.go:358, 417` |
| Inloggning och misslyckad inloggning (med fingeravtryck och användarnamn) | `sshd.go:236-245, 543` |
| Utloggning med sessionstid | `sshd.go:562` |
| Återkallad session | `sshd.go:283-287` |
| Öppning, listning och stängning med byteantal | `sftpfront.go:220-227, 332-335` |
| Varje nekande med regelrad | `sftpfront.go:161-191` |
| Reload ok eller misslyckad | `cli.go:381, 399` |
| Nekad uppkoppling | `sshd.go:456-468` |

Ändringar loggas innan de genomförs, och om loggen inte går att skriva nekas åtkomst (`sftpfront.go:92-113`). Filinnehåll loggas aldrig. Nekanden är hastighetsbegränsade till 20 per sekund och session, och resten summeras (`sftpfront.go:45-83`). Fel sväljs inte tyst i kärnflödena. → F-02, F-03, F-06, F-07, F-08, F-10

### 2h. Övrigt
Säkerhetsheaders är inte tillämpliga eftersom det inte finns något webbgränssnitt. `SECURITY.md` beskriver privat rapportering via GitHub, scope och kända egenskaper. Releaser har attestering av byggets ursprung och SBOM. CI kör `go vet`, race-detektor, fuzzning och govulncheck, men ingen fristående SAST (t.ex. gosec/CodeQL). Tjänsten begränsar sig inte själv med Landlock eller seccomp. → F-15

## 5. Arkitektur

```mermaid
flowchart LR
    subgraph Ej_betrodd["Ej betrodd zon"]
        C[SFTP-klient]
    end
    subgraph Tjanst["pathlatch-process (icke-root, inga capabilities, systemd-härdad)"]
        S[internal/sshd<br/>nyckelinloggning, bara SFTP,<br/>gränser och timeouts]
        F[internal/sftpfront<br/>SFTP → fsguard,<br/>auditposter]
        G[internal/fsguard<br/>rensa → lös symlänkar →<br/>policy → openat2]
        P[internal/policy<br/>regelmotor, ingen FS-åtkomst]
        GL[internal/glob<br/>mönster]
        A[internal/audit<br/>JSON-rader]
        CFG[internal/config<br/>settings, keys, rules,<br/>värdnyckel, behörighetskontroll]
        CLI[internal/cli<br/>serve, validate, check,<br/>explain, reload]
    end
    subgraph Vard["Värdsystem"]
        FS[(Serverade filer)]
        ETC[(/etc/pathlatch<br/>root-ägd, read-only)]
        J[(journald / loggfil)]
    end
    C -- "SSH (port 2222)" --> S
    S --> F --> G --> P --> GL
    G --> FS
    F --> A --> J
    S --> A
    CLI --> CFG --> ETC
    CLI --> S
    CLI --> G
    P --> CFG
```

**Styrkor**
- Tydlig lagerindelning: transport (`sshd`), protokollöversättning (`sftpfront`), åtkomstkontroll (`fsguard`), beslut (`policy`) och mönstermatchning (`glob`). README:s beskrivning (`README.md:41-59`) stämmer med koden.
- All åtkomst till serverade filer är centraliserad i `fsguard`. Ett arkitekturtest kontrollerar att inga andra paket gör filsystemsanrop (`internal/archtest/archtest_test.go:17-32, 87-123`).
- `policy` är ren och oföränderlig. Vid reload byts policyn atomiskt (`fsguard.go:50-65`, `policy.go:60-62`).
- Konfigurationen är separerad från koden och har säkra standardvärden.
- Konsekvent felhantering (`DeniedError` matchar `fs.ErrPermission`) och konsekvent kodstil (gofmt i CI).

**Svagheter**
- `fsguard.go` (751 rader), `sshd.go` (685) och `cli.go:294-435` (funktionen `serve`) är relativt stora, men de är läsbara och väl kommenterade.
- Testkrokar i form av paketvariabler (`cli.go:37-51`, `fsguard.go:117, 722`, `casefold.go:43-56`) är globalt föränderligt tillstånd. Det kan inte påverkas utifrån, men det är ett mönster att känna till vid förvaltning.

## 6. Kvalitet och förvaltningsbarhet

- **Tester:** Omfattande. 129 test- och fuzzfunktioner. Testkoden är större än produktionskoden. Varje säkerhetsgaranti i README är kopplad till namngivna tester (`README.md:331-366`), bland annat symlänkbyte, hårda länkar, existensorakel, append-kapplöpning, svaga algoritmer, nyckelåterkallelse under inloggning och ingen åtkomst utan loggpost. Testerna kördes inte i denna granskning (se avsnitt 9).
- **Dokumentation:** Mycket god. README täcker installation, konfiguration, drift, hotmodell, garantier och begränsningar. Exempelfilerna är kommenterade. Startguiden saknas i kopian (F-12).
- **Projektets hälsa:** Version `0.1.0-poc`. En enskild upphovsperson. Ej externt granskat (`SECURITY.md:3-5`). Dependabot är aktiverat. Antal öppna ärenden och releaser kunde inte kontrolleras (F-01).
- **Död kod och debugkod:** Inga TODO/FIXME, inga utkommenterade kodblock och ingen debugkod. `Key.VerifyRequired` sätts aldrig till `true` i en godkänd nyckel (`keys.go:157-171`), vilket är en förberedelse för framtida stöd, inte en risk.
- **Övertagande och patchning:** Bedöms som lätt. Cirka 4 200 rader idiomatisk Go med få beroenden, tydliga paketgränser, utförliga kommentarer och tester. Säkerhetskritisk kärna är cirka 1 500 rader (`README.md:368-369`).

## 7. Detaljerade fynd

### F-01: Proof of concept med en enda förvaltare, ej externt granskat
- **Allvarlighet:** Medel
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Förvaltning / leveranskedja
- **Plats:** `SECURITY.md:3-5`, `README.md:22-23`, `internal/cli/cli.go:30`, `LICENSE:3`
- **Beskrivning:** Projektet anger själv att det är ett proof of concept som inte är externt granskat och avråder från att använda det som enda barriär framför känsliga data. Det finns en enda upphovsperson.
- **Evidens:**
  ```
  Pathlatch is a proof of concept and has **not been externally audited**.
  Do not rely on it as the only barrier in front of sensitive data until it
  has been.
  ```
- **Konsekvens:** Det finns risk att fel som inte har upptäckts finns kvar, och att förvaltningen upphör om upphovspersonen slutar. Vid ett säkerhetsproblem kan vi bli beroende av att patcha själva.
- **Åtgärdsförslag:** Använd tjänsten bara som ett extra lager ovanpå Unix-separation (villkor 1). Fastställ en granskad commit och bygg själva. Utse en intern förvaltningsansvarig. Överväg extern penetrationstest eller kodgranskning innan den används för bredare åtkomst till känsliga data.

### F-02: Auditloggen är inte manipulationsskyddad lokalt
- **Allvarlighet:** Medel
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Loggning (CWE-117/CWE-778-närliggande; integritet för loggar)
- **Plats:** `internal/config/load.go:321-325`, `internal/audit/audit.go:71-95`, `README.md:384-386`
- **Beskrivning:** Den valfria loggfilen skrivs av tjänstekontot med vanliga append-skrivningar, utan hashkedja och utan `fsync`. En komprometterad tjänst eller någon med skrivrätt till filen kan ändra den. Skrivningar till stdout/journald är bättre skyddade, men inte heller de är kedjade.
- **Evidens:**
  ```go
  func OpenLogFile(path string) (io.WriteCloser, error) {
      return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
  }
  ```
- **Konsekvens:** För känsliga personuppgifter krävs spårbarhet av vem som har haft åtkomst. En lokal logg kan manipuleras i efterhand.
- **Åtgärdsförslag:** Använd journald som primär logg och vidarebefordra den i realtid till en central loggserver (villkor 4). Lita inte på den lokala loggfilen som enda källa.

### F-03: Tillåtna förfrågningar är inte hastighetsbegränsade, så en full disk ger total nekning
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Tillgänglighet (CWE-400)
- **Plats:** `internal/sftpfront/sftpfront.go:54-71`, `SECURITY.md:51-53`
- **Beskrivning:** Bara nekade händelser hastighetsbegränsas. En autentiserad identitet kan generera många tillåtna öppningar eller listningar och fylla loggdisken. Då nekas alla användare åtkomst (fail closed).
- **Evidens:**
  ```go
  if e.Result == audit.Denied {
      if s.inWindow >= MaxDeniedPerSecond {
  ```
- **Konsekvens:** Tjänsten blir otillgänglig genom överbelastning, men ingen obehörig åtkomst uppstår.
- **Åtgärdsförslag:** Övervaka diskutrymmet för journald och loggkatalogen. Sätt `SystemMaxUse=` och rate limit i journald. Ge LLM-agenter och automatiserade klienter separata identiteter.

### F-04: Kapplöpning mellan kontroll och öppning vid byte av riktig katalog
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad (dokumenterad egenskap)
- **Kategori:** TOCTOU (CWE-367)
- **Plats:** `internal/fsguard/fsguard.go:94-100, 244-256`, `SECURITY.md:35-43`
- **Beskrivning:** Sökvägen löses upp och kontrolleras, och öppnas sedan via sökvägen med `RESOLVE_NO_SYMLINKS`. Symlänkar kan alltså inte bytas in, men en lokal användare med skrivrätt ovanför de serverade katalogerna kan byta en riktig katalog mot en annan (rename) i det korta fönstret mellan kontroll och öppning.
- **Evidens:**
  ```go
  real, err := resolve(clean)
  ...
  d := g.Policy().Check(id, real, policy.OpRead)
  ...
  f, err := openNoFollow(real, unix.O_RDONLY, 0)
  ```
- **Konsekvens:** I en miljö med blandad klassning kan detta i teorin ge åtkomst till filer utanför reglerna, men bara filer som `pathlatch`-kontot har Unix-åtkomst till.
- **Åtgärdsförslag:** Villkor 1 och 3: ingen skrivrätt för andra lokala användare ovanför serverade kataloger, och ingen Unix-åtkomst för `pathlatch` till känsliga data. Uppströms kan detta lösas genom att öppna katalog för katalog från en fast fildeskriptor med `RESOLVE_BENEATH`/`RESOLVE_IN_ROOT`.

### F-05: Jokertecken i katalogdel gör katalognamn synliga
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad (dokumenterad egenskap)
- **Kategori:** Informationsläckage (CWE-200)
- **Plats:** `internal/policy/policy.go:182-200`, `internal/glob/glob.go:59-70, 144-157`, `README.md:144-149`
- **Beskrivning:** En katalog visas om någon regel *skulle kunna* matcha något under den. Med `read /data/*/public/**` visas alla kataloger under `/data`.
- **Evidens:**
  ```go
  if r.Perm != config.PermDeny && r.Pattern.CouldMatchBelow(dir) {
      return true
  ```
- **Konsekvens:** Om katalognamn innehåller personuppgifter (t.ex. personnummer eller deltagar-ID) kan de exponeras för fler än avsett.
- **Åtgärdsförslag:** Undvik jokertecken i katalogdelar i regler som rör känsliga data och direkt identifierande katalognamn. `pathlatch validate` varnar för sådana regler (`cli.go:174-177`).

### F-06: Metadata (storlek och tider) lämnas ut utan auditpost
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad (dokumenterad egenskap)
- **Kategori:** Loggning (CWE-778)
- **Plats:** `internal/sftpfront/sftpfront.go:400-410`, `SECURITY.md:44-46`
- **Beskrivning:** Lyckade `stat`-anrop loggas inte. Det gäller bara filer som identiteten får läsa.
- **Evidens:**
  ```go
  // Successful stats are frequent and harmless; log refusals.
  ```
- **Konsekvens:** Det går inte att se i efterhand vem som har sett en fils storlek och ändringstid. Liten påverkan eftersom identiteten ändå får läsa filen.
- **Åtgärdsförslag:** Acceptera, eller be uppströms om ett valfritt läge där även `stat` loggas.

### F-07: Roterade eller kopierade loggfiler skyddas inte
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Felkonfigurationsrisk / informationsläckage (CWE-552)
- **Plats:** `internal/config/load.go:220-225`, `load.go:205`
- **Beskrivning:** Bara själva loggfilen är skyddad, inte dess katalog. Roterade kopior (t.ex. `audit.log.1` och `audit.log.2.gz` från logrotate) i samma katalog kan serveras om en regel når katalogen.
- **Evidens:**
  ```go
  // ... The log file's directory is not included: the log file
  // alone is protected (see ProtectedPaths).
  ```
- **Konsekvens:** Auditloggen innehåller personuppgifter och kan exponeras vid för breda regler.
- **Åtgärdsförslag:** Använd journald i stället för loggfil, eller lägg loggfilen i en katalog som ingen regel når (standard är `/var/log/pathlatch`). Lägg till en `deny`-regel för loggkatalogen hos breda identiteter.

### F-08: Tvetydiga sökvägar i auditloggen (ogiltig UTF-8 och kapning)
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad (dokumenterat beteende i `encoding/json`)
- **Kategori:** Loggning / spårbarhet (CWE-117-närliggande)
- **Plats:** `internal/audit/audit.go:47-52, 78-80`
- **Beskrivning:** Linux-sökvägar är godtyckliga byte. `json.Marshal` ersätter ogiltig UTF-8 med U+FFFD, och fält längre än 1024 byte kapas. Två olika filer kan därför loggas med samma sökväg. En identitet med `write` kan själv skapa sådana filnamn.
- **Evidens:**
  ```go
  e.Path, e.RealPath, e.User = truncate(e.Path), truncate(e.RealPath), truncate(e.User)
  b, err := json.Marshal(e)
  ```
- **Konsekvens:** Det blir svårare att i efterhand fastställa exakt vilken fil som har lästs eller skrivits.
- **Åtgärdsförslag:** Uppströms: logga även en escape-kodad eller hexkodad rå sökväg, eller vägra filnamn som inte är giltig UTF-8. Tills dess: be dataförvaltare att hålla filnamn i ASCII.

### F-09: Back-off straffar även adresser som nekas på grund av full kö eller delad NAT
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Tillgänglighet (CWE-400)
- **Plats:** `internal/sshd/sshd.go:354-359`, `sshd.go:406-430`
- **Beskrivning:** När alla 64 platser för ej autentiserade anslutningar är upptagna anropas `handshakeDone(host, false, false)`. Det räknas som ett misslyckat handskak och ökar adressens back-off, trots att klienten aldrig fick försöka. Back-off räknas per IP-adress, så användare bakom samma NAT delar straff.
- **Evidens:**
  ```go
  default:
      s.handshakeDone(host, false, false)
      s.refuse(nc, fmt.Sprintf("too many unauthenticated connections (limit %d)", cap(s.startups)))
  ```
- **Konsekvens:** En angripare med många källadresser kan få legitima användare utelåsta i upp till 5 minuter.
- **Åtgärdsförslag:** Begränsa källadresser i brandväggen (villkor 6). Uppströms: frigör platsen utan att räkna ett misslyckande.

### F-10: Reload-händelser anger inte vad som ändrades
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Loggning av administrativa ändringar (CWE-778)
- **Plats:** `internal/cli/cli.go:396-399`
- **Beskrivning:** En lyckad omladdning loggas bara med orsak ("SIGHUP" eller "configuration file changed"), utan uppgift om vilken fil som ändrades eller dess hash. Att `FileStamp` redan beräknar SHA-256 (`load.go:338-356`) är ett internt hjälpmedel som inte loggas.
- **Evidens:**
  ```go
  log.Log(audit.Event{Event: "reload", Result: audit.OK, Reason: why})
  ```
- **Konsekvens:** Det går inte att utifrån auditloggen avgöra vilken behörighetsuppsättning som gällde vid en viss tidpunkt.
- **Åtgärdsförslag:** Versionshantera `keys` och `rules` med commit-historik (villkor 7). Uppströms: logga filernas hash vid start och reload.

### F-11: Generösa standardvärden för sessioner
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Sessionshantering (CWE-613)
- **Plats:** `internal/config/settings.go:29-38`, `internal/sshd/sshd.go:673-685`
- **Beskrivning:** Standardvärdena är `max_session = 8h` och `idle_activity = traffic`. Med det senare räknas keepalive som aktivitet, så en obevakad klient förblir ansluten i upp till 8 timmar.
- **Evidens:**
  ```go
  IdleTimeout: 15 * time.Minute,
  MaxSession:  8 * time.Hour,
  ```
- **Konsekvens:** En obevakad arbetsstation med en monterad katalog ger åtkomst till känsliga data under lång tid.
- **Åtgärdsförslag:** Sätt `max_session` till högst 2 timmar och `idle_activity = sftp` för identiteter med känsliga data (villkor 5). Inställningarna gäller hela tjänsten, så kör eventuellt en separat instans för känsliga identiteter.

### F-12: Startguide saknas i den granskade kopian
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Dokumentation / bygg
- **Plats:** `README.md:71`, `.github/workflows/release.yml:41, 65`
- **Beskrivning:** `docs/GETTING_STARTED.md` refereras men finns inte i kopian. Release-workflowet (`set -euo pipefail`) skulle avbrytas vid `sed` på den saknade filen.
- **Evidens:** `sed "s|^VERSION=vX.Y.Z .*|VERSION=${TAG}|" docs/GETTING_STARTED.md > ...`
- **Konsekvens:** Kopian är ofullständig jämfört med uppströms, eller så är releaseprocessen trasig. Det ger viss osäkerhet om exakt vilken version som har granskats.
- **Åtgärdsförslag:** Jämför med uppströms vid en fastställd commit.

### F-13: Filer öppnas innan filtypen kontrolleras
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad (dokumenterad egenskap)
- **Kategori:** Härdning (CWE-73-närliggande)
- **Plats:** `internal/fsguard/fsguard.go:256-263`, `SECURITY.md:47-50`
- **Beskrivning:** En fil som regeln når öppnas med `O_NONBLOCK` och kontrolleras sedan med `requireServable`. Att öppna en enhetsfil kan ha sidoeffekter.
- **Evidens:**
  ```go
  f, err := openNoFollow(real, unix.O_RDONLY, 0)
  ...
  if err := requireServable(f, "read"); err != nil {
  ```
- **Konsekvens:** Försumbar med `PrivateDevices=yes` (`deploy/pathlatch.service:27`) och regler som inte når `/dev`.
- **Åtgärdsförslag:** Behåll `PrivateDevices=yes`.

### F-14: Vissa skiftlägesokänsliga filsystem och bind mounts upptäcks inte
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad (dokumenterad begränsning)
- **Kategori:** Åtkomstkontroll / miljöberoende (CWE-178)
- **Plats:** `internal/fsguard/casefold.go:24-36`, `README.md:324-329`
- **Beskrivning:** ZFS med `casesensitivity=insensitive|mixed`, skiftlägesokänslig JFS och FUSE ovanpå sådana filsystem känns inte igen. Där kan en `deny`-regel kringgås genom att ändra skiftläge. Regler gäller sökvägar, så bind mounts kan få en känslig katalog att synas under en tillåten.
- **Evidens:** Typerna saknas i `caseInsensitive` (`casefold.go:24-36`).
- **Konsekvens:** Vid felaktig lagringsmiljö kan deny-regler kringgås.
- **Åtgärdsförslag:** Villkor 3. Kontrollera filsystemstyp och monteringar för serverade sökvägar.

### F-15: Ingen självbegränsning i processen (Landlock/seccomp)
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad (dokumenterad begränsning)
- **Kategori:** Härdning
- **Plats:** `README.md:376-377`, `deploy/pathlatch.service:16-54`
- **Beskrivning:** Processen begränsar inte själv sin filsystemsåtkomst. Försvaret på djupet bygger på systemd-unit:en och Unix-behörigheter.
- **Evidens:** "No Landlock or seccomp self-restriction yet; use the systemd hardening".
- **Konsekvens:** Om tjänsten körs utan unit:en (t.ex. i en container eller manuellt) går en stor del av härdningen förlorad.
- **Åtgärdsförslag:** Kör alltid med den medföljande unit:en (villkor 2). Kontrollera med `systemd-analyze security pathlatch`.

## 8. Beroenden

Låsfilen `go.sum` finns och verifieras mot Go:s checksum-databas. Versionerna är exakta i `go.mod`. Uppgifterna om licenser bygger på granskarens kunskap om respektive projekt och bör bekräftas mot SBOM.

| Paket | Version | Pinnad | Kända sårbarheter | Licens | Kommentar |
|---|---|---|---|---|---|
| `golang.org/x/crypto` | v0.59.0 | Ja (`go.mod:9`, `go.sum:11-12`) | Inga kända för denna version enligt granskarens kunskap. Tidigare SSH-relaterade CVE:er (t.ex. CVE-2024-45337, CVE-2025-22869) gäller äldre versioner. Projektet hänvisar till CVE-2026-39831 (FIDO2-touch), som enligt projektet är åtgärdad från v0.52.0. | BSD-3-Clause | Go-projektets officiella modul. Minimiversion kontrolleras vid start (`deps.go:13-45`). |
| `golang.org/x/sys` | v0.50.0 | Ja (`go.mod:10`) | Inga kända | BSD-3-Clause | Go-projektets officiella modul. |
| `github.com/pkg/sftp` | v1.13.13 | Ja (`go.mod:8`) | Inga kända | BSD-2-Clause | Etablerat och välanvänt SFTP-bibliotek. Används som request server. |
| `github.com/kr/fs` | v0.1.0 | Ja (indirekt, `go.mod:13`) | Inga kända | BSD-3-Clause | Transitivt via pkg/sftp. Litet och stabilt. |
| `github.com/stretchr/testify`, `davecgh/go-spew`, `pmezard/go-difflib`, `gopkg.in/yaml.v3`, `golang.org/x/term` | se `go.sum` | Ja | Inte bedömt | MIT / ISC / BSD-3 / MIT+Apache-2.0 / BSD-3 | Finns bara i `go.sum` för modulgrafen och kompileras inte in i binären. |
| Go toolchain | go1.26.11 | Ja (`go.mod:5`) | Standardbibliotekets sårbarheter beror på toolchain | BSD-3-Clause | Bygg med senaste patchversion. |
| CI-verktyg: `govulncheck` v1.10.0, `cyclonedx-gomod` v1.12.0, GitHub Actions | se workflows | Ja (version eller SHA) | – | – | Körs bara i CI och ingår inte i binären. |

**Licenser:** Projektets MIT-licens och beroendenas BSD-licenser är tillåtande och förenliga med intern användning och eventuell modifiering. Ingen konflikt med vår användning.

**CVE-uppslag:** Granskaren hade ingen nätverksåtkomst till sårbarhetsdatabaser. Versionerna och CVE-2026-39831 kunde därför inte verifieras mot aktuella databaser (se avsnitt 9).

## 9. Begränsningar i granskningen

- **Ingen exekvering:** Inget bygge, inga tester, ingen fuzzning och ingen dynamisk test har körts. Testernas existens och innehåll har bekräftats, men inte att de passerar.
- **Källans äkthet:** Kopian saknar git-metadata, så commit, tagg, signaturer, bidragsgivare och historik kunde inte bedömas. `docs/` saknades (F-12).
- **Sårbarhetsdatabaser:** Inga uppslag i OSV, GHSA eller NVD gjordes. Bedömningen bygger på granskarens kunskapsläge.
- **Tredjepartskod:** `x/crypto/ssh` och `pkg/sftp` har inte granskats. Säkerheten i transportlagret och SFTP-paketeringen förutsätts från dessa projekt.
- **Kernel- och filsystemsbeteende:** `openat2`, casefold-flaggor och filsystemstyper har bedömts utifrån koden, inte provats på målmiljön.
- **Testfiler:** Testfilerna har genomsökts efter nätverksanrop, kommandokörning och misstänkt innehåll, men har inte lästs rad för rad.
- **Prompt injection:** Inget innehåll som riktade instruktioner till granskaren hittades.

**Rekommenderade kompletterande åtgärder**
1. Hämta och fastställ en specifik commit från uppströms och jämför den mot den granskade kopian.
2. Kör `govulncheck ./...` och gärna `gosec`/CodeQL på den fastställda commiten i en isolerad byggmiljö.
3. Kör testsviten (`go test -race ./...`) i en isolerad Linux-VM.
4. Gör en dynamisk test i en isolerad miljö som speglar målmiljön: symlänk- och hårdlänksförsök, `..`-traversering, åtkomst utanför regler, nyckelåterkallelse under pågående session, och `ssh-audit` mot tjänsten.
5. Kontrollera unit-filens härdning med `systemd-analyze security pathlatch`.

## 10. Svar på särskilda frågor

Inga särskilda frågor angavs.
