# Granskningsrapport: Pathlatch

| | |
|---|---|
| Granskat projekt | Pathlatch |
| Källa / version | https://github.com/Mikael-Gustavsson/pathlatch, gren `main` @ `35f7433` (senaste tagg i klonen: `v0.2.0`), lokal klon granskad 2026-12-04 |
| Granskningsdatum | 2026-12-04 |
| Granskningsmetod | Statisk kodanalys (AI-assisterad), ingen exekvering |
| Tänkt användning | Fjärråtkomst via SFTP till utvalda filer på en server med blandad informationsklassning (skyddad miljö, Linux-server; känsliga personuppgifter och medicinska forskningsdata på samma server) |

> Den befintliga säkerhetsgranskningen i `docs/` har inte använts som underlag. Bedömningarna nedan bygger bara på källkod, konfiguration, CI-filer och projektets README/dokumentation.

## 1. Sammanfattning och rekommendation

- **Rekommendation:** Godkänd med villkor

Pathlatch är en liten, välavgränsad Go-tjänst (cirka 3 800 rader produktionskod) som erbjuder SFTP och inget annat, och som kontrollerar varje filoperation mot en regelfil. Koden gör det README beskriver. Vi har inte hittat skadlig kod, nätverksanrop utöver själva SSH-lyssnaren, telemetri eller dolda funktioner. Säkerhetsdesignen är genomtänkt för sitt syfte: förvald nekning, kontroll mot den verkliga sökvägen efter symlänkar, `openat2(RESOLVE_NO_SYMLINKS)` mot TOCTOU, nekade hårdlänkar och skiftlägesokänsliga filsystem, inget root-läge och ingen åtkomst utan granskningslogg. Vi hittade en bekräftad brist av medelgrad: när en klient öppnar en fil med trunkering töms filen *innan* hårdlänkskontrollen görs. Därför kan en fil utanför reglerna tömmas om den har en hårdlänk inuti ett skrivbart regelområde (F-01). Projektet är också uttryckligen ett "proof of concept". Det har en enda utvecklare, mycket kort historik och ingen extern granskning (F-03). För känsliga personuppgifter ska det därför vara ett *kompletterande* skydd, inte det enda.

| Område | Betyg (1–5) | Kommentar |
|---|---|---|
| Korrekthet & avgränsning | 4 | Gör det som utlovas och inget mer. Några små avvikelser mellan dokumentationens löften och koden (F-01, F-05). |
| Säkerhet | 4 | Stark design och genomtänkta kontroller. En bekräftad medelbrist (F-01) och en trolig kapplöpning vid nyckelåterkallelse (F-04). |
| Leveranskedja & beroenden | 4 | Tre direkta beroenden, alla från välkända källor. Låsfil, SHA-pinnade Actions, SBOM och byggattestering finns. Ingen installationskod. |
| Loggning & spårbarhet | 4 | Strukturerad JSON-revisionslogg och fail-closed när loggen inte kan skrivas. Mindre luckor (F-05, F-06) och loggarna innehåller personuppgifter (F-07). |
| Arkitektur | 5 | Tydliga lager. All filåtkomst är centraliserad i en modul, vilket arkitekturtester upprätthåller. |
| Kvalitet & förvaltningsbarhet | 3 | Bra tester och dokumentation, men PoC-status, en utvecklare och mycket kort historik (F-03). |

**Antal fynd per allvarlighetsgrad**

| Kritisk | Hög | Medel | Låg | Info |
|---|---|---|---|---|
| 0 | 0 | 3 | 9 | 5 |

**Villkor som måste vara uppfyllda före användning**

1. **Unix-separation som primärt skydd.** Tjänstekontot `pathlatch` får inte ha någon filsystemsbehörighet till känsliga data. Lägg gärna känsliga kataloger i `InaccessiblePaths=` i systemd-enheten. Pathlatch-reglerna är ett andra lager.
2. **F-01 åtgärdas innan `write`-regler används** för kataloger med data som kan ha hårdlänkar, till exempel deduplicerade eller hårdlänkande backuper. Det kan antingen göras med en patch, där hårdlänkskontrollen görs före trunkering, eller genom att verifiera att ingen fil i skrivbara regelområden har länkantal > 1 och att ingen kan skapa sådana. Läsregler (`read`) påverkas inte.
3. **Bara FIDO2-nycklar (`sk-…`)** för identiteter med åtkomst till känsliga personuppgifter, eftersom verktyget inte kräver någon andra faktor (F-02).
4. **Nätverksbegränsning.** Lyssna bara på ett internt gränssnitt och begränsa källadresser med brandvägg.
5. **Central loggning.** Vidarebefordra journald-loggen till en central, manipuleringsskyddad loggserver och hantera den som personuppgifter med fastställd gallringstid (F-06, F-07).
6. **Förvaltningsansvar.** Vi tar ett internt ansvar för att följa upp, eventuellt forka och patcha projektet (F-03), och granskar om inför varje versionsbyte.

## 2. Projektöversikt

| Egenskap | Värde |
|---|---|
| Språk | Go (`go 1.26.0`, toolchain `go1.26.11`, `go.mod:3-5`) |
| Ramverk/bibliotek | `golang.org/x/crypto/ssh` (SSH-server), `github.com/pkg/sftp` (SFTP-server), `golang.org/x/sys/unix` (systemanrop) |
| Storlek | 16 Go-filer med produktionskod, cirka 3 770 rader. 14 testfiler, cirka 3 660 rader. |
| Ingångspunkt | `cmd/pathlatch/main.go:11-13` → `internal/cli/cli.go:68` (`Run`). Kommandon: `serve`, `validate`, `check`, `explain`, `fingerprint`, `version`. |
| Nätverk | En TCP-lyssnare (`cli.go:334`), som standard `127.0.0.1:2222` (`internal/config/settings.go:27`) |
| Drift | systemd-enhet `deploy/pathlatch.service` med omfattande härdning |
| Bygg/CI | `.github/workflows/ci.yml` (gofmt, vet, test -race, fuzz, govulncheck, statiskt bygge) och `.github/workflows/release.yml` (paketering, SBOM, attestering). `.github/dependabot.yml`. |
| Paket-/låsfiler | `go.mod`, `go.sum` |
| Ej källkodsfiler | `.tools/govulncheck.exe` finns i arbetskatalogen men är git-ignorerad (`.gitignore:5`) och ingår inte i repot (F-17). Inga andra binärer, minifierad kod, base64-block, `.env`-filer, nycklar eller certifikat hittades. `examples/keys` innehåller bara utkommenterade, avkortade exempelnycklar. |
| Git-historik | 1 bidragsgivare i den lokala historiken. 30 commits mellan 2026-12-03 och 2026-12-04, alltså mycket kort historik. De senaste committarna är säkerhetsrättningar (märkta PL-01 till PL-15) och testrättningar. Taggar: `v0.1.0`, `v0.2.0`. Releaser publiceras som "prerelease" (`release.yml:75`). |
| Licens | MIT (`LICENSE`) |
| Sårbarhetsrapportering | `SECURITY.md` (privat rapportering via GitHub). Projektet anger självt att det inte är externt granskat (`SECURITY.md:3-5`). |

## 3. Korrekthet och avgränsning

### Påstått syfte (README)

Pathlatch är en fristående körbar fil med egen SSH-server som *bara* erbjuder SFTP. Varje filoperation kontrolleras mot en regelfil (`read`/`append`/`write`/`deny`) med förvald nekning. Det finns inget skal, ingen kommandokörning och ingen portvidarebefordran, och systemets sshd och Unix-konton används inte (`README.md:3-18`).

### Faktiskt beteende

- **SSH:** bara publik nyckel (`internal/sshd/sshd.go:120-127`, ingen `PasswordCallback` eller `KeyboardInteractiveCallback`). Bara kanaltypen `session` och subsystemet `sftp` accepteras (`sshd.go:424-427`, `469-489`). Globala förfrågningar avvisas (`sshd.go:454-463`).
- **SFTP:** läsning, skrivning, listning, stat, trunkering och tidsstämplar. Rename, remove, mkdir, symlink, link, chmod, chown och readlink nekas (`internal/sftpfront/sftpfront.go:303-336`, `373-376`).
- **Filåtkomst:** sker bara via `internal/fsguard`. Den rensar sökvägen, löser upp symlänkar, frågar `internal/policy` och öppnar med `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` (`internal/fsguard/fsguard.go:143-166`).
- **Data som läses/skrivs av tjänsten själv:** konfigurationsfiler, värdnyckel (skapas vid behov med läge 0600, `internal/config/load.go:98-131`) och revisionslogg (stdout och eventuell fil).
- **Externa system:** inga. Det finns inga utgående nätverksanrop, ingen `net/http`, ingen `os/exec` i produktionskod och inga hårdkodade adresser. Sökningen efter `os/exec|net/http|unsafe|plugin|base64|http(s)://` gav bara träffar i testkod (`internal/sshd/deps_test.go:53`, som bygger binären under test) och i en kommentar.

### Avvikelser

**Saknas**
- FIDO2 med PIN (`verify-required`) avvisas uttryckligen eftersom biblioteket inte exponerar UV-flaggan (`internal/config/keys.go:157-163`). Det är dokumenterat.
- Ingen rename, ingen Landlock/seccomp-självbegränsning och ingen hashkedjad logg. Allt är dokumenterat (`README.md:293-308`).

**Mer/annat**
- Inget utöver beskrivningen hittades: ingen telemetri, självuppdatering, nedladdning av kod, bakdörr, dolda endpoints eller hårdkodade användare.

**Logiska fel och avvikelser från dokumentationen**
- README utlovar att filer med mer än en hårdlänk "aldrig serveras" (`README.md:142-143`). Vid öppning med trunkering töms filen innan kontrollen görs → **F-01**.
- README utlovar att "Nothing is opened, listed or shown without an audit entry" (`README.md:242`). Lyckade `stat` loggas dock inte, och trunkering eller skapande sker före loggposten → **F-05**.
- En kapplöpning mellan avslutad SSH-handskakning och nyckelåterkallelse kan låta en just återkallad nyckel behålla sin session → **F-04**.

**Avgränsning för vårt syfte:** Applikationen är snävt avgränsad och lämpar sig väl som ett *extra* lager framför en server med blandad klassning, förutsatt att villkoren i avsnitt 1 är uppfyllda.

## 4. Säkerhet

### 2a. Leveranskedja och skadlig kod
Inga installationsskript eller hooks (Go har inga postinstall-mekanismer), ingen `go:generate`, ingen cgo och ingen `eval`-motsvarighet. CI använder `push`/`pull_request`, inte `pull_request_target`, och har `permissions: contents: read` (`ci.yml:3-14`). Actions är pinnade med SHA (`ci.yml:20-21`, `release.yml:24-25,52`). Releasejobbet har skrivrättigheter och hämtar ett verktyg vid byggtid (**F-12**). Ingen obfuskering eller exfiltrering hittades. Inga misstänkta prompt injection-försök hittades i kod, kommentarer eller dokumentation.

### 2b. Beroenden
Tre direkta beroenden och ett indirekt, alla med låsta versioner och kontrollsummor i `go.sum`. Se avsnitt 8. CI kör `govulncheck` varje vecka (`ci.yml:9-11,34-35`). Binären vägrar starta om den byggts med `x/crypto` < v0.52.0 (`internal/sshd/deps.go:13-45`).

### 2c. Hemligheter och konfiguration
Inga hårdkodade hemligheter. Värdnyckeln genereras lokalt och kontrolleras mot läge 0600, symlänk och vanlig fil (`load.go:136-156`). Säkra standardvärden: lyssnar på loopback, 15 minuters inaktivitetsgräns och 8 timmars maxsession (`settings.go:25-34`). Tjänsten vägrar köra som root eller med capabilities (`cli.go:281-290`, `fsguard.go:687-700`) och vägrar konfigurationsfiler som tjänsten själv kan skriva (`load.go:215-245`, se **F-10**). Installationsinstruktionen gör regel- och nyckelfilerna läsbara för alla lokala användare (**F-11**). Inga containrar används.

### 2d. Indata, injektion och utdata
Klientens sökvägar rensas med `path.Clean("/"+p)` (`fsguard.go:69-71`) och längdbegränsas till 4096 byte (`fsguard.go:76-91`). Regler matchas mot den *verkliga* sökvägen (`fsguard.go:235-239`). Mönstermatchningen är linjär utan backtracking (`internal/glob/glob.go:122-155`, `187-220`), vilket skyddar mot ReDoS-liknande CPU-utmattning. Symlänkbyte mellan kontroll och öppning stoppas av `RESOLVE_NO_SYMLINKS`. Det finns ingen SQL, inga kommandon, ingen deserialisering av opålitlig data och ingen webbutdata. Felmeddelanden till klienten är generiska SFTP-koder (`sftpfront.go:162-174`). Trunkering före hårdlänkskontroll ger **F-01**. Att filen öppnas innan filtypen kontrolleras ger **F-15**.

### 2e. Autentisering, behörighet och sessioner
Bara publik nyckel. Nyckeltyperna är begränsade till ed25519, ecdsa-p256, sk-varianter och RSA ≥ 3072 bitar (`keys.go:12-22,184-200`). Uppslag sker på fingeravtryck, med kontroll av hela nyckeln (`keys.go:42-56`). Behörigheten kontrolleras på serversidan vid varje öppning och igen vid varje läsning och skrivning på öppna handtag (`sftpfront.go:244-285`, `fsguard.go:671-678`). Tjänstens egna filer och kataloger är alltid nekade (`internal/policy/policy.go:104-116,128-130`). Brute force motverkas med `MaxAuthTries: 6`, högst 2 samtidiga handskakningar per adress, exponentiell väntetid upp till 5 minuter, högst 64 samtidiga handskakningar och högst 256 anslutningar totalt (`sshd.go:27-53,261-313`). Brister: ingen tvingande andra faktor (**F-02**), kapplöpning vid återkallelse (**F-04**), inga resursgränser per identitet (**F-09**). Inaktivitetsgränsen återställs av keepalive-trafik (**F-14**).

### 2f. Kryptografi och dataskydd
Ingen egenutvecklad krypto. SSH-transporten sköts av `x/crypto/ssh` med bibliotekets standardalgoritmer (**F-13**). Värdnyckeln är ed25519 från `crypto/rand` (`load.go:101`), och sessions-id använder `crypto/rand` (`sshd.go:371-375`). Ingen TLS och ingen avstängd certifikatvalidering i produktionskod (`InsecureIgnoreHostKey` förekommer bara i tester, `internal/cli/cli_test.go:345,526`). Nya filer skapas med läge 0640 (`fsguard.go:359`) och `UMask=0027` (`pathlatch.service:51`). Tjänsten lagrar inga persondata utöver revisionsloggen (**F-07**). Ingen tredjelandsöverföring sker. Katalognamn kan exponeras via jokertecken (**F-08**).

### 2g. Loggning, spårbarhet och felhantering
Revisionsloggen skrivs som JSON-rader (`internal/audit/audit.go:15-32`). Den täcker inloggning, misslyckad autentisering med fingeravtryck och användarnamn (`sshd.go:145-154`), öppning och stängning med antal byte, nekanden med regelrad, omladdning av konfiguration och återkallade sessioner. Filinnehåll loggas aldrig. JSON-kodningen skyddar mot logginjektion, och fält är begränsade till 1024 byte (`audit.go:42-52`). Fail-closed: åtkomst nekas om loggen inte kan skrivas (`sftpfront.go:89-115`). Nekanden begränsas till 20 per sekund och session, och resten summeras (`sftpfront.go:46-80`). Brister: **F-05** (luckor), **F-06** (loggfilens integritet), **F-07** (personuppgifter i loggen). Inga stackspår läcker till klienten.

### 2h. Övrigt
Ingen webbapp, så säkerhetsheaders är inte tillämpliga. `SECURITY.md` finns med en privat rapporteringskanal. Releaser har SHA256SUMS, CycloneDX-SBOM och signerad byggattestering via Sigstore (`release.yml:44-56`). CI kör `go vet`, fuzzning och `govulncheck`, men inte SAST som gosec eller CodeQL (Info, ingår i rekommendationerna i avsnitt 9).

## 5. Arkitektur

```mermaid
flowchart LR
    subgraph Opålitligt["Opålitlig zon"]
        C[SFTP-klient]
    end
    subgraph Process["pathlatch-process (icke-root, inga capabilities, systemd-härdad)"]
        SSHD["internal/sshd<br/>nyckelinloggning, bara SFTP,<br/>anslutningsgränser, timeouts"]
        FRONT["internal/sftpfront<br/>SFTP-förfrågan → ett fsguard-anrop<br/>+ revisionspost"]
        GUARD["internal/fsguard<br/>rensning, symlänkupplösning,<br/>openat2, hårdlänk/skiftlägeskontroll"]
        POL["internal/policy<br/>regelmotor (ingen FS-åtkomst)"]
        GLOB["internal/glob<br/>mönstermatchning"]
        CFG["internal/config<br/>nycklar, regler, inställningar, värdnyckel"]
        AUD["internal/audit<br/>JSON-loggning"]
        CLI["internal/cli<br/>kommandon, omladdning"]
    end
    FS[(Filsystem med blandad klassning)]
    CONF[(/etc/pathlatch<br/>root-ägt, skrivskyddat)]
    LOG[(journald / loggfil)]

    C -- "SSH (förtroendegräns)" --> SSHD
    SSHD --> FRONT --> GUARD --> POL --> GLOB
    GUARD -- "openat2(RESOLVE_NO_SYMLINKS)" --> FS
    FRONT --> AUD --> LOG
    SSHD --> AUD
    CLI --> CFG --> CONF
    CLI --> SSHD
    CLI -- "SetPolicy / SetKeys vid omladdning" --> GUARD
```

**Styrkor**
- Säkerhetskontrollerna är centraliserade. All åtkomst till serverade filer går genom `fsguard`, och regelbeslut fattas bara i `policy`. Ett arkitekturtest (`internal/archtest/archtest_test.go:17-32,87-123`) säkerställer att bara `fsguard` och `config` anropar filsystemsfunktioner.
- `policy` är oföränderlig och byts atomiskt vid omladdning (`fsguard.go:50-65`), vilket ger konsekventa beslut per operation.
- Det finns inget globalt muterbart tillstånd utöver tydligt märkta testkrokar (`cli.go:36-51`, `fsguard.go:116-117`).
- Konfigurationen är separerad från koden i tre enkla textfiler. Felaktiga filer avvisas helt, med radnummer (`internal/config/errors.go:1-8`).
- Namngivning, felhantering och kodstil är konsekventa.

**Svagheter**
- `fsguard.go` (710 rader) är den största filen och innehåller många ansvarsområden (öppning, listning, walk, explain, capabilities). Den är ändå läsbar.
- Ordningen mellan sidoeffekt och kontroll i `OpenWrite` är inte helt konsekvent (F-01, F-15).

## 6. Kvalitet och förvaltningsbarhet

- **Tester:** Testkoden är ungefär lika omfattande som produktionskoden. Det finns särskilda säkerhetstester per paket (`*/security_test.go`), fuzztester för mönstermatchning och end-to-end-tester mot riktig SSH/SFTP (`internal/sshd/sshd_test.go`). README har en tabell som kopplar varje utlovad garanti till sina tester (`README.md:257-288`). Ett gap: hårdlänkstestet provar inte öppning med trunkering (`internal/fsguard/security_test.go:209`), vilket är F-01.
- **Dokumentation:** README är mycket utförlig om design, hotmodell, begränsningar och drift. Det finns också `docs/GETTING_STARTED.md`, kommenterade exempelfiler och en härdad systemd-enhet.
- **Projektets hälsa:** PoC, en utvecklare och cirka ett dygns historik. Releaser är markerade som prerelease. Öppna ärenden och stjärnor har inte kontrollerats (ingen åtkomst till GitHub i granskningen). Se **F-03**.
- **Död kod/debugkod:** Inga TODO/FIXME, utkommenterade block eller kvarlämnad debugkod hittades.
- **Att ta över förvaltningen:** Det bör vara relativt enkelt. Kodbasen är liten (den säkerhetskritiska kärnan är cirka 1 400 rader), har få beroenden och följer idiomatisk Go med tydlig modulindelning. Patchen för F-01 är liten (se åtgärdsförslaget).

## 7. Detaljerade fynd

### F-01: Fil trunkeras innan hårdlänks- och filtypskontrollen
- **Allvarlighet:** Medel
- **Säkerhet i bedömning:** Bekräftad (statisk analys av kodflödet; inte verifierad genom körning)
- **Kategori:** Behörighet / felaktig ordningsföljd (CWE-696, CWE-367)
- **Plats:** `internal/fsguard/fsguard.go:319-336`, `internal/fsguard/fsguard.go:398-410`
- **Beskrivning:** `OpenWrite` lägger till `O_TRUNC` i flaggorna och öppnar filen. Först *därefter* kontrollerar `requireServable` att filen är en vanlig fil med exakt en hårdlänk. Kärnan tömmer alltså filen vid `openat2` innan Pathlatch upptäcker att filen har flera länkar och nekar. Projektets test av hårdlänksskyddet provar bara öppning utan trunkering (`security_test.go:209`), medan `Truncate` (via `openForMeta`) gör kontrollen före trunkeringen och därför är korrekt.
- **Evidens:**
  ```go
  // fsguard.go:319-335
  if wf.Trunc {
      flags |= unix.O_TRUNC
  }
  ...
  f, err := openNoFollow(real, flags, NewFileMode)   // filen töms här
  ...
  if err := requireServable(f, need.String()); err != nil {  // nlink>1 nekas först här
  ```
- **Konsekvens:** Anta att en fil inom ett `write`-område är en hårdlänk till en fil utanför reglerna eller under en `deny`-regel. Det kan till exempel vara en deduplicerad eller hårdlänkande backup, eller en länk som en lokal användare skapat. En klient med `write`-rätt kan då tömma den skyddade filens innehåll, eftersom båda namnen pekar på samma inod. Unix-separationen hjälper inte: skrivrättigheten gäller inoden. Konfidentialiteten påverkas inte, men forskningsdata kan förstöras (integritet och tillgänglighet).
- **Åtgärdsförslag:** Öppna existerande filer utan `O_TRUNC`, kör `requireServable` och trunkera först därefter med `f.Truncate(0)`. Utöka `TestHardLinksRefused` med `WriteFlags{Trunc: true}` och kontrollera att originalfilens innehåll är oförändrat. Fram till dess: använd inte `write`-regler för kataloger där hårdlänkar kan förekomma.

### F-02: Ingen tvingande andra faktor och ingen begränsning per nyckel
- **Allvarlighet:** Medel (för vår datakänslighet)
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Autentisering (CWE-308)
- **Plats:** `internal/config/keys.go:16-22`, `internal/config/keys.go:149-163`
- **Beskrivning:** Vanliga mjukvarunycklar (ed25519, ecdsa, RSA) accepteras på samma villkor som FIDO2-nycklar, och det finns inget sätt att kräva FIDO2 per identitet. PIN-verifiering (`verify-required`) avvisas eftersom den inte kan upprätthållas. Alla `authorized_keys`-optioner avvisas, så det går inte heller att begränsa en nyckel till vissa källadresser (`from=`) eller ge den en giltighetstid.
- **Evidens:**
  ```go
  // keys.go:16-22
  var allowedKeyTypes = map[string]bool{
      ssh.KeyAlgoED25519: true, ssh.KeyAlgoECDSA256: true,
      ssh.KeyAlgoSKED25519: true, ssh.KeyAlgoSKECDSA256: true,
      ssh.KeyAlgoRSA: true, ...
  // keys.go:149-152
  if len(opts) > 0 { el.add(lineNo, "authorized_keys options are not supported") ...
  ```
- **Konsekvens:** En stulen privat nyckelfil räcker för att komma åt allt identiteten får läsa, inklusive känsliga personuppgifter. Det uppfyller sannolikt inte organisationens krav på stark autentisering för hälsodata.
- **Åtgärdsförslag:** Administrativ regel: lägg bara in `sk-`-nycklar för identiteter med åtkomst till känsliga data, och begränsa källadresser i brandväggen. Önskvärd vidareutveckling: en per-identitet-flagga "kräv sk-nyckel", stöd för `from=` och utgångsdatum.

### F-03: Projektmognad – PoC, en utvecklare, mycket kort historik, ej externt granskat
- **Allvarlighet:** Medel
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Förvaltning / leveranskedja
- **Plats:** `README.md:20-21`, `SECURITY.md:3-5`, `.git/logs/HEAD` (30 commits, 2026-12-03 – 2026-12-04, en författare), `release.yml:75` (`--prerelease`)
- **Beskrivning:** Projektet beskriver sig självt som proof of concept och avråder från att använda det som enda barriär framför känsliga data. Hela den lokala historiken kommer från en person och sträcker sig över ungefär ett dygn.
- **Evidens:** `SECURITY.md:3-5`: "Pathlatch is a proof of concept and has **not been externally audited**. Do not rely on it as the only barrier in front of sensitive data until it has been."
- **Konsekvens:** Det finns ingen garanti för fortsatt underhåll eller snabb åtgärd av sårbarheter (bus factor = 1), och okända brister kan finnas.
- **Åtgärdsförslag:** Använd Pathlatch som komplement till Unix-separation (villkor 1). Fastställ ett internt förvaltningsansvar, pinna en granskad commit, bevaka repot och granska om vid varje uppgradering. Överväg en extern penetrationstest innan tjänsten exponeras brett.

### F-04: Kapplöpning mellan handskakning och nyckelåterkallelse
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Trolig
- **Kategori:** Sessionshantering (CWE-367)
- **Plats:** `internal/sshd/sshd.go:133`, `internal/sshd/sshd.go:382-397`, `internal/sshd/sshd.go:174-195`
- **Beskrivning:** Nyckeln kontrolleras i `publicKey` under handskakningen. Anslutningen registreras i `s.conns` först efter att `NewServerConn` returnerat. Om `SetKeys` (återkallelse) körs mellan dessa två steg finns anslutningen inte i `s.conns` och stängs inte. Den överlever då med en återkallad nyckel fram till `max_session` (standard 8 timmar).
- **Evidens:**
  ```go
  sconn, chans, reqs, err := ssh.NewServerConn(ic, s.cfg)   // nyckel kontrollerad mot gamla listan
  ...
  s.mu.Lock(); s.conns[sconn] = fp; s.mu.Unlock()          // registreras senare – ingen omkontroll
  ```
- **Konsekvens:** Tidsfönstret är litet (millisekunder), men en återkallelse "med omedelbar verkan" kan i sällsynta fall utebli.
- **Åtgärdsförslag:** Gör om `s.keys.Load().Lookup(...)` med identitetsjämförelse under `s.mu` direkt efter registreringen, och stäng anslutningen om nyckeln inte längre finns.

### F-05: Luckor i "ingen åtkomst utan loggpost"
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Loggning (CWE-778)
- **Plats:** `internal/sftpfront/sftpfront.go:362-372`, `sftpfront.go:201-219`, `sftpfront.go:311-316`
- **Beskrivning:** (a) Lyckade `stat` loggas inte, så filstorlek och ändringstid visas utan revisionspost. (b) För skrivöppning och trunkering kontrolleras loggen bara *innan* åtgärden (`refuseIfLogFailing`). Själva loggposten skrivs efteråt. Om loggen slutar fungera mellan stegen har filen redan skapats eller trunkerats utan post. README lovar "Nothing is opened, listed or shown without an audit entry" (`README.md:242`).
- **Evidens:**
  ```go
  // sftpfront.go:366-372
  fi, res, err := s.Guard.Stat(s.Identity, r.Filepath)
  if err != nil {
      // Successful stats are frequent and harmless; log refusals.
  ```
- **Konsekvens:** Metadata om filer användaren redan har läsrätt till kan hämtas utan spår, och det finns ett litet fönster där en ändring sker utan loggpost.
- **Åtgärdsförslag:** Gör ett medvetet val om stat-loggning, eventuellt valbart eller samplat, och justera README. Skriv loggposten för skapande och trunkering före åtgärden, med status "attempt", och följ upp med resultatet.

### F-06: Revisionsloggfilens integritet
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Loggning (CWE-779)
- **Plats:** `deploy/pathlatch.service:57`, `internal/config/load.go:249-251`, `README.md:301-303`
- **Beskrivning:** Den valfria loggfilen skrivs av tjänstekontot i `LogsDirectory=pathlatch` (ägd av `pathlatch`). Den är inte hashkedjad, så en komprometterad process kan ändra den. Projektet dokumenterar detta. Kopian på stdout till journald kan tjänsten inte ändra i efterhand.
- **Evidens:** `README.md:301-303`: "No hash-chained audit log yet: someone with write access to the log file could edit it."
- **Konsekvens:** Spårbarheten kan undergrävas om bara loggfilen används.
- **Åtgärdsförslag:** Använd journald som primär källa och vidarebefordra till en central loggserver (villkor 5).

### F-07: Revisionsloggen innehåller personuppgifter
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Dataskydd (CWE-532, i GDPR-mening)
- **Plats:** `internal/audit/audit.go:15-32`, `internal/sshd/sshd.go:149-153`
- **Beskrivning:** Varje post innehåller IP-adress, identitet, nyckelns fingeravtryck, begärd och verklig sökväg och, vid misslyckad inloggning, det angivna användarnamnet. I forskningsmiljöer kan fil- och katalognamn innehålla pseudonymer, projektnamn eller i värsta fall personnummer. Verktyget har ingen gallring.
- **Evidens:** `Path string \`json:"path,omitempty"\``, `RealPath ...`, `User ... // SSH user name, logged for failed logins only`.
- **Konsekvens:** Loggen blir själv en personuppgiftsbehandling, och ibland en behandling av känsliga uppgifter, som kräver åtkomstskydd och gallringsregler.
- **Åtgärdsförslag:** Klassa loggen som personuppgifter, begränsa läsrätten till journald/loggserver och fastställ gallringstid. Undvik direkt identifierande uppgifter i fil- och katalognamn.

### F-08: Katalognamn exponeras via jokertecken i katalogdelar
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad (dokumenterat beteende)
- **Kategori:** Informationsläckage (CWE-200)
- **Plats:** `internal/policy/policy.go:172-190`, `README.md:133-138`
- **Beskrivning:** En katalog visas om *någon* regel skulle kunna matcha något under den. Med till exempel `read /data/*/public/**` visas alla underkataloger till `/data`, även de som saknar `public`.
- **Evidens:** `if r.Perm != config.PermDeny && r.Pattern.CouldMatchBelow(dir) { return true }`
- **Konsekvens:** Om katalognamn motsvarar studiedeltagare, pseudonymer eller projekt kan de räknas upp av alla med en sådan regel.
- **Åtgärdsförslag:** Undvik jokertecken i katalogdelar av regler i områden med känsliga katalognamn. Granska med `pathlatch check`.

### F-09: Resursutmattning från autentiserade användare
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Trolig
- **Kategori:** Tillgänglighet (CWE-770)
- **Plats:** `internal/sftpfront/sftpfront.go:58-66`, `internal/sshd/sshd.go:266-268`, `sshd.go:429-433`
- **Beskrivning:** Bara *nekade* händelser hastighetsbegränsas i loggen. Tillåtna händelser, som listningar och öppningar, kan genereras i obegränsad takt och fylla disken. Eftersom tjänsten då är fail-closed nekas sedan *alla* användare. Det finns heller ingen gräns per identitet för antal anslutningar, så en identitet kan ta alla 256 platser.
- **Evidens:** `if e.Result == audit.Denied { if s.inWindow >= MaxDeniedPerSecond { ...` (bara nekanden räknas)
- **Konsekvens:** En behörig användare, eller en stulen nyckel, kan göra tjänsten otillgänglig.
- **Åtgärdsförslag:** Lägg till gränser per identitet för anslutningar och förfrågningstakt. Övervaka diskutrymmet för journald och loggfilen.

### F-10: Behörighetskontrollen av konfigurationen omfattar bara närmaste katalog
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Konfiguration (CWE-732)
- **Plats:** `internal/config/load.go:215-245`
- **Beskrivning:** `CheckPermissions` kontrollerar filerna (via `os.Stat`, som följer symlänkar) och deras *närmaste* katalog. Överliggande kataloger och katalogen för en symlänks mål kontrolleras inte. Kan tjänstekontot skriva i en överliggande katalog eller i målkatalogen, kan konfigurationen bytas ut.
- **Evidens:** `check(f.path, f.what)` och `check(filepath.Dir(f.path), ...)`, men ingen kontroll av hela kedjan.
- **Konsekvens:** Med standardplaceringen i `/etc/pathlatch` är risken försumbar. Den uppstår bara vid egna placeringar.
- **Åtgärdsförslag:** Behåll standardplaceringen och använd inga symlänkar för konfigurationsfilerna. Uppströms kan hela katalogkedjan kontrolleras, och den upplösta sökvägen.

### F-11: Regel- och nyckelfiler installeras läsbara för alla lokala användare
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Informationsläckage (CWE-276)
- **Plats:** `README.md:80-81`, `docs/GETTING_STARTED.md:51-52`
- **Beskrivning:** Installationsinstruktionen använder `install -m 0644` för `keys` och `rules`.
- **Evidens:** `sudo install -m 0644 examples/pathlatch.conf examples/keys examples/rules /etc/pathlatch/`
- **Konsekvens:** Alla lokala användare kan se identitetsnamn och katalogstruktur, inklusive vilka känsliga kataloger som nekas.
- **Åtgärdsförslag:** Installera med `0640 root:pathlatch` och katalogen med `0750 root:pathlatch`. Tjänsten behöver bara läsrätt.

### F-12: Releasejobbet hämtar verktyg vid byggtid med skrivrättigheter
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Leveranskedja (CWE-829)
- **Plats:** `.github/workflows/release.yml:17-20,32`, `ci.yml:35`
- **Beskrivning:** Releasejobbet har `contents: write` och `id-token: write` och kör `go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0` före attesteringen. Versionen är pinnad och kontrolleras mot Go:s checksum-databas, så risken är liten.
- **Evidens:** `go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0`
- **Konsekvens:** Ett komprometterat verktyg skulle kunna påverka artefakter innan de attesteras.
- **Åtgärdsförslag:** För vår del: bygg från en granskad commit i egen miljö (`CGO_ENABLED=0 go build -trimpath`) i stället för att lita på releasebinären, eller verifiera attesteringen. Uppströms: generera SBOM i ett separat jobb utan skrivrättigheter.

### F-13: SSH-algoritmer är inte uttryckligen begränsade
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Misstänkt / kräver manuell kontroll
- **Kategori:** Kryptografi (CWE-327)
- **Plats:** `internal/sshd/sshd.go:120-127`
- **Beskrivning:** `ssh.ServerConfig` sätter inte `Config.KeyExchanges`, `Ciphers` eller `MACs`, så bibliotekets standardval används. Vi har inte verifierat exakt vilka algoritmer `x/crypto v0.59.0` erbjuder som standard.
- **Evidens:** `s.cfg = &ssh.ServerConfig{ ServerVersion: ..., PublicKeyCallback: ..., MaxAuthTries: 6 }`
- **Konsekvens:** Det kan avvika från organisationens kryptopolicy.
- **Åtgärdsförslag:** Kontrollera vid driftsättning med till exempel `ssh-audit`. Lägg vid behov till en uttrycklig algoritmlista.

### F-14: Inaktivitetsgränsen återställs av keepalive
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Sessionshantering (CWE-613)
- **Plats:** `internal/sshd/sshd.go:518-532`, `sshd.go:456`
- **Beskrivning:** All trafik, även klientens `keepalive@openssh.com`, förlänger inaktivitetsgränsen. En obevakad klient kan därför hålla sessionen öppen fram till `max_session` (8 timmar).
- **Evidens:** `func (c *idleConn) Read(b []byte) (int, error) { c.touch(); ...`
- **Konsekvens:** Längre exponering om en arbetsstation lämnas obevakad.
- **Åtgärdsförslag:** Sänk `max_session` till exempelvis 1–2 timmar för identiteter med känsliga data, eller mät inaktivitet på SFTP-nivå.

### F-15: Filen öppnas innan filtypen kontrolleras
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Felaktig ordningsföljd (CWE-696)
- **Plats:** `internal/fsguard/fsguard.go:247-254`, `fsguard.go:398-405`
- **Beskrivning:** Kontrollen att filen är en vanlig fil sker efter `openat2`. För enhetsfiler kan själva öppningen ha sidoeffekter. `O_NONBLOCK` skyddar mot hängande FIFO:er, och `PrivateDevices=yes` (`pathlatch.service:27`) döljer `/dev`.
- **Konsekvens:** Liten, givet systemd-härdningen och att en regel måste tillåta sökvägen.
- **Åtgärdsförslag:** Kör enheten med den medföljande härdningen. Uppströms kan typen kontrolleras via ett `O_PATH`-handtag före den riktiga öppningen.

### F-16: `pathlatch check` visar vad reglerna tillåter, inte vad tjänstekontot faktiskt kan läsa
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Användbarhet / konfiguration
- **Plats:** `internal/fsguard/fsguard.go:583-620`, `internal/cli/cli.go:197-225`
- **Beskrivning:** `check` går igenom filsystemet som den användare som kör kommandot, ofta root. Listan kan därför innehålla filer som `pathlatch`-kontot inte kan läsa, eller sakna filer i kataloger som administratören inte kan läsa.
- **Konsekvens:** Risk för felaktiga slutsatser vid behörighetsgranskning.
- **Åtgärdsförslag:** Kör `check` och `explain` som tjänstekontot (`sudo -u pathlatch pathlatch check …`).

### F-17: Lokal binär i arbetskatalogen
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Leveranskedja
- **Plats:** `.tools/govulncheck.exe`, `.gitignore:5`
- **Beskrivning:** Arbetskatalogen innehåller en Windows-binär som är git-ignorerad och därför inte ingår i det publicerade repot. Den används inte av bygget och har inte analyserats.
- **Konsekvens:** Ingen för den byggda tjänsten.
- **Åtgärdsförslag:** Bygg från en ren klon av en granskad commit.

## 8. Beroenden

| Paket | Version | Pinnad | Kända sårbarheter | Licens | Kommentar |
|---|---|---|---|---|---|
| `github.com/pkg/sftp` | v1.13.13 | Ja (`go.mod:8`, `go.sum:5-6`) | Inga kända för granskaren; inte verifierat mot OSV i granskningen | BSD-2-Clause | Vanligt SFTP-bibliotek, används som request server |
| `golang.org/x/crypto` | v0.59.0 | Ja (`go.mod:9`, `go.sum:11-12`) | Inga kända för granskaren. Projektet hänvisar till CVE-2026-39831 (fixad i ≥ v0.52.0), vilket vi inte har kunnat verifiera. | BSD-3-Clause | Go-projektets officiella modul. Versionen kontrolleras vid start (`deps.go:13-45`). |
| `golang.org/x/sys` | v0.50.0 | Ja (`go.mod:10`, `go.sum:13-14`) | Inga kända för granskaren | BSD-3-Clause | `openat2`, `capget` med flera |
| `github.com/kr/fs` | v0.1.0 (indirekt) | Ja (`go.mod:13`, `go.sum:3-4`) | Inga kända för granskaren | BSD-3-Clause | Beroende till pkg/sftp. Gammal men liten och stabil. |
| Go-toolchain | go1.26.11 | Ja (`go.mod:5`) | Inte verifierat | BSD-3-Clause | |
| testify, go-spew, go-difflib, yaml.v3, x/term | – | Bara i `go.sum` | – | MIT/ISC/BSD/Apache-2.0 | Transitiva test- eller modulberoenden. Kompileras inte in i binären. |
| CI: `govulncheck` | v1.10.0 | Ja (`ci.yml:35`) | – | BSD-3-Clause | Bara CI |
| CI: `cyclonedx-gomod` | v1.12.0 | Ja (`release.yml:32`) | – | Apache-2.0 | Bara release (F-12) |
| GitHub Actions (checkout, setup-go, attest-build-provenance) | SHA-pinnade | Ja | – | MIT | Uppdateras via Dependabot |

Projektets egen licens är MIT. Ingen licenskonflikt med intern användning.

## 9. Begränsningar i granskningen

- **Ingen exekvering.** Inga tester, byggen eller dynamiska prov har körts. F-01 och F-04 är härledda ur kodflödet och bör bekräftas i en isolerad testmiljö.
- **Inga uppslag i sårbarhetsdatabaser.** CVE/GHSA-status bygger på granskarens kunskap och har inte stämts av mot OSV/NVD vid granskningstillfället. Projektets egna CVE-hänvisningar har inte verifierats.
- **Externa bibliotek har inte granskats på källkodsnivå**, särskilt inte `pkg/sftp` (protokolltolkning) och `x/crypto/ssh`. Deras korrekthet förutsätts.
- **Uppgifter från GitHub** (issues, säkerhetsärenden, faktiska releaser och attesteringar, antal bidragsgivare på servern) har inte kontrollerats. Historiken bygger på den lokala klonen.
- **Beteende i den faktiska miljön** (filsystemstyper, monteringar, bind mounts, ACL:er, SELinux/AppArmor, journald-konfiguration) kan inte bedömas statiskt.
- `.tools/govulncheck.exe` har inte analyserats (F-17).

**Rekommenderade kompletterande åtgärder**
1. Kör `govulncheck ./...` och en OSV-skanning mot den commit som driftsätts.
2. Kör SAST (`gosec`, CodeQL eller `staticcheck`) på koden.
3. Gör ett dynamiskt test i en isolerad VM: hårdlänk + `O_TRUNC` (F-01), återkallelse under pågående handskakning (F-04), `ssh-audit` mot lyssnaren (F-13), symlänk- och `..`-försök samt skiftlägesvarianter.
4. Granska manuellt, efter varje uppgradering, `internal/fsguard/fsguard.go` och `internal/sshd/sshd.go`, som är de säkerhetskritiska filerna.
5. Låt en extern part penetrationstesta tjänsten innan den görs åtkomlig från större användargrupper.

## 10. Svar på särskilda frågor

Inga särskilda frågor angavs.
