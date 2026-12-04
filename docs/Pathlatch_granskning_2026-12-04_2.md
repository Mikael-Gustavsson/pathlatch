# Granskningsrapport: Pathlatch

| | |
|---|---|
| Granskat projekt | Pathlatch |
| Källa / version | https://github.com/Mikael-Gustavsson/pathlatch, gren `main` @ `4a3830c` (taggar i klonen: `v0.1.0`, `v0.2.0`, `v0.3.0`), lokal klon granskad 2026-12-04 |
| Granskningsdatum | 2026-12-04 |
| Granskningsmetod | Statisk kodanalys (AI-assisterad), ingen exekvering |
| Tänkt användning | Fjärråtkomst via SFTP till utvalda filer på en server med blandad informationsklassning (skyddad driftmiljö; både okänslig och känslig information, inklusive känsliga personuppgifter och medicinsk forskningsdata) |

Tidigare säkerhetsgranskningar i `docs/` har inte använts som underlag. Alla bedömningar nedan bygger på källkoden och projektets egen dokumentation.

---

## 1. Sammanfattning och rekommendation

- **Rekommendation:** **Godkänd med villkor**

Pathlatch är en liten, välavgränsad SSH/SFTP-server i Go som bara serverar filer enligt en regelfil med "default deny". Vi hittade ingen skadlig kod, inga utgående nätverksanrop, ingen telemetri, inga bakdörrar och inga hemligheter i koden. Säkerhetsdesignen håller ovanligt hög nivå för ett projekt av den här storleken. Den omfattar `openat2(RESOLVE_NO_SYMLINKS)` mot symlänkbyten, skydd mot hårda länkar och skiftlägesokänsliga filsystem, gransknings­loggning före varje ändring (fail closed), filtrering av svaga algoritmer, gränser för antal anslutningar och en härdad systemd-enhet. De påståenden som granskats stämmer med koden. Vi fann inga kritiska eller höga brister. De två medelallvarliga fynden gäller dels att en `deny`-regel på en katalog inte skyddar katalogens innehåll (en lätt felkonfiguration med stor påverkan i vår miljö), dels projektets låga mognad: proof of concept, inte externt granskat, en enda bidragsgivare och all git-historik från ett enda dygn. Pathlatch får därför bara användas som en extra barriär. Känsliga data ska vara oåtkomliga för tjänstekontot redan på Unix-nivå.

| Område | Betyg (1–5) | Kommentar |
|---|---|---|
| Korrekthet & avgränsning | 4 | Gör det som beskrivs och inget annat. Regelsemantiken för `deny` på kataloger är en fallgrop (F-01). |
| Säkerhet | 4 | Stark design med djupförsvar. Några restrisker av låg allvarlighet (F-03–F-08). Inte externt granskat. |
| Leveranskedja & beroenden | 4 | Få och välkända beroenden. `go.sum` finns, actions är SHA-pinnade, attesterade releaser och SBOM. CVE-uppslag kunde inte göras i denna granskning (avsnitt 9). |
| Loggning & spårbarhet | 4 | Strukturerad JSON-logg, ingen åtkomst utan loggpost, inga filinnehåll i loggen. Lokal loggfil kan manipuleras och metadata (stat) loggas inte (F-10, F-11). |
| Arkitektur | 5 | Tydliga lager. Filsystemsåtkomst är centraliserad och kontrolleras av ett arkitekturtest. |
| Kvalitet & förvaltningsbarhet | 3 | God testtäckning och dokumentation, men en ensam förvaltare, PoC-status och mycket kort historik (F-02). |

**Antal fynd per allvarlighetsgrad**

| Kritisk | Hög | Medel | Låg | Info |
|---|---|---|---|---|
| 0 | 0 | 2 | 7 | 6 |

**Villkor som måste vara uppfyllda före användning**

1. **Unix-separation är den primära barriären.** Tjänstekontot `pathlatch` får inte ha någon filsystemsåtkomst till data som inte ska delas ut. Kataloger med känsliga personuppgifter eller forskningsdata som inte ska nås döljs dessutom med `InaccessiblePaths=` i systemd-enheten (`deploy/pathlatch.service:24`).
2. **Inga `deny`-regler på katalognamn utan `/**`** (F-01). Varje `deny` som ska täcka en katalog skrivs som `deny /sökväg/katalog/**`. Resultatet verifieras med `pathlatch check` och `pathlatch explain` som tjänstekontot innan en regeländring tas i drift, och granskas av en andra person (fyraögonsprincip).
3. **`require security-key`** för varje identitet som kan nå känsliga data. Om organisationens krav på stark autentisering omfattar PIN-kod (användarverifiering) räcker detta inte, se F-06.
4. **Nätverk:** lyssna bara på ett internt gränssnitt och begränsa källadresser i brandväggen.
5. **Central loggning:** granskningsloggen skickas från journald till en central, manipulationsskyddad loggserver med begränsad läsbehörighet och beslutad gallringstid. Loggen innehåller personuppgifter (F-11). Diskutrymmet bevakas (F-08).
6. **Sessionslängd:** sätt `max_session` till högst 1–2 timmar och `idle_activity = sftp` (F-07).
7. **Endast en granskad version används.** Bygg själv från en granskad commit (`CGO_ENABLED=0 go build -trimpath ./cmd/pathlatch`) eller verifiera releasens attestering (`gh attestation verify`). Kör `govulncheck` mot den version som driftsätts. Nya versioner granskas innan de tas i drift (F-02).
8. **Inga ändrings- eller skrivrättigheter (`write`/`append`) till kataloger med känsliga data** förrän verktyget har granskats externt eller testats dynamiskt i vår miljö (avsnitt 9).

---

## 2. Projektöversikt

| Egenskap | Värde |
|---|---|
| Språk | Go (`go 1.26.0`, toolchain `go1.26.11`, `go.mod:3-5`) |
| Ramverk/bibliotek | `golang.org/x/crypto/ssh`, `github.com/pkg/sftp`, `golang.org/x/sys/unix` |
| Storlek | 16 produktionsfiler i Go, cirka 4 100 rader. 14 testfiler, cirka 4 100 rader och 121 test-/fuzzfunktioner. |
| Plattform | Bara Linux (kräver `openat2`, kärna ≥ 5.6, `internal/fsguard/fsguard.go:122-135`) |
| Ingångspunkt | `cmd/pathlatch/main.go:11-13` → `internal/cli/cli.go:68` (`serve`, `validate`, `check`, `explain`, `fingerprint`, `version`) |
| Nätverkstjänst | TCP-lyssnare för SSH, standard `127.0.0.1:2222` (`internal/config/settings.go:31`) |
| Bakgrundsjobb | Bevakning av keys- och rules-filerna var 5:e sekund samt `SIGHUP` (`internal/cli/cli.go:399-431`) |
| Byggsystem | Go-moduler (`go.mod`, `go.sum`). Inga Makefile, Dockerfile, `build.rs` eller installationsskript. |
| CI | `.github/workflows/ci.yml` (gofmt, vet, tester med race-detektor, fuzzning, govulncheck, statiskt bygge), `.github/workflows/release.yml` (bygge, SBOM, attestering, release), `.github/dependabot.yml` |
| Driftsättning | `deploy/pathlatch.service` (härdad systemd-enhet) |
| Licens | MIT (`LICENSE`, `README.md:431-433`) |

**Filer som inte hör hemma i källkod:** `.tools/govulncheck.exe` ligger i arbetskatalogen men är git-ignorerad (`.gitignore:5`) och ingår inte i projektet (F-14). Vi hittade inga andra binärer, ingen minifierad eller obfuskerad kod, inga base64-block, `.env`-filer, privata nycklar eller certifikat. `examples/keys:14-16` innehåller bara utkommenterade och avkortade exempelnycklar.

**Git-historik** (läst ur `.git/logs/HEAD`): en bidragsgivare. Samtliga cirka 50 commits är gjorda 2026-12-04. Historiken består av en första PoC-commit följd av flera rundor säkerhetsrättningar (`security-fixes`, `security-fixes-2`, `review-2-fixes`). De senaste commits ändrar säkerhetskritiska delar (`fsguard`, `sshd`, autentisering, algoritmval). Det är väntat i en rättningsrunda, men det betyder också att den granskade koden är mycket ny.

**Misstänkt prompt injection:** inga instruktioner riktade till granskaren hittades i kod, kommentarer, dokumentation eller exempelfiler.

---

## 3. Korrekthet och avgränsning

### Påstått syfte

Enligt `README.md:3-18` ger Pathlatch fjärråtkomst till utvalda filer på en server som också har filer som aldrig får lämna den. Det är en enda körbar fil med en egen SSH-server som bara erbjuder SFTP. Varje filoperation prövas mot en regelfil i klartext med "default deny". Det finns inget skal, ingen kommandokörning och ingen portvidarebefordran.

### Faktiskt beteende

- **Autentisering:** bara publika nycklar. Password och keyboard-interactive erbjuds inte (`internal/sshd/sshd.go:177-190`). Nyckeln kopplas till en identitet via keys-filen (`internal/config/keys.go:42-56`).
- **Kanaler:** bara `session`-kanaler med subsystemet `sftp`. Övriga kanaler och förfrågningar avvisas och loggas (`sshd.go:544-553`, `586-611`, `575-584`).
- **Filoperationer:** läsa, lista, stat, skapa, skriva, lägga till i slutet, trunkera och sätta tider (`internal/sftpfront/sftpfront.go:216-415`). Rename, remove, mkdir, link, symlink, chmod, chown och readlink avvisas (`sftpfront.go:347-349`, `369-372`, `411-413`).
- **Data som läses och skrivs:** konfigurationsfiler (läses), värdnyckel (skapas en gång med läge 0600, `internal/config/load.go:115-148`), granskningslogg (stdout och valfri fil) samt serverade filer via `fsguard`.
- **Externa system:** inga. Det finns ingen `net/http` och ingen `os/exec` i produktionskod och inga hårdkodade adresser. `os/exec` förekommer bara i testet `internal/sshd/deps_test.go:53`, som bygger binären.
- **Miljövariabler och credentials:** läses inte.

### Avvikelser

**Saknas:**
- PIN-verifiering (FIDO2 `verify-required`) avvisas uttryckligen eftersom den inte kan upprätthållas (`internal/config/keys.go:157-163`). Detta är dokumenterat (`README.md:364-366`), se F-06.
- Rename stöds inte, så editorers "atomic save" fungerar inte (`README.md:209-212`). Det är en funktionsbegränsning, inte en säkerhetsbrist.
- Inga nyckelbegränsningar som `from=` eller utgångsdatum (`keys.go:149-152`).
- Ingen MCP-adapter. Den är planerad (`README.md:383`).

**Mer eller annat:** inget. Vi hittade ingen funktionalitet utöver det beskrivna: ingen telemetri, ingen självuppdatering och inga dolda kommandon eller endpoints.

**Logiska fel:**
- Regelsemantiken gör att `deny /katalog` bara matchar själva katalogsökvägen och inte filerna i den (F-01). Beteendet följer av den dokumenterade semantiken (mönster matchas mot hela sökvägen), men `validate` varnar inte och det är lätt att göra fel.
- Ett skrivfel loggas alltid med op `append`, oavsett behörighet (F-09).

**Avgränsning för vårt syfte:** god. Verktyget gör en sak och har minimal attackyta. Det skyddar inte data som tjänstekontot får nå och som regler felaktigt öppnar för, och det hanterar inte innehållet i tillåtna filer. Det är rimligt avgränsat för att dela okänsliga eller uttryckligen godkända filer från en server som också har känsliga data, under villkoren i avsnitt 1.

---

## 4. Säkerhet

### 2a. Leveranskedja och skadlig kod
Inga installationsskript, hooks, `eval`-motsvarigheter, nedladdningar vid körning eller obfuskering. CI använder `pull_request` och inte `pull_request_target`, och standardbehörigheten är `contents: read` (`.github/workflows/ci.yml:3-14`). Release-jobbet har skrivbehörighet bara i sitt eget jobb (`release.yml:17-20`) och actions är pinnade med commit-SHA (`ci.yml:20-21`, `release.yml:24-25`, `52`). Verktyg som installeras i CI är versionspinnade och verifieras mot Go:s checksumdatabas (`ci.yml:40`, `release.yml:32`). Beroendena har korrekta modulsökvägar och vi såg inga typosquats. **Bedömning: inga anmärkningar.** Se F-02 för projektets mognad och F-14 för binären i arbetskatalogen.

### 2b. Beroenden
Fyra beroenden (avsnitt 8), alla välkända och med `go.sum`. Programmet kontrollerar själv vid start att `golang.org/x/crypto` är minst `v0.52.0` (`internal/sshd/deps.go:13-45`). CVE-uppslag mot externa databaser kunde inte göras i denna granskning (avsnitt 9). **Bedömning: låg risk, men `govulncheck` ska köras före driftsättning.**

### 2c. Hemligheter och konfiguration
Inga hårdkodade hemligheter. Standardvärdena är säkra: lyssnar på loopback (`settings.go:31`), vägrar köra som root (`cli.go:295-298`) och vägrar köra med capabilities (`fsguard.go:728-741`). Programmet vägrar också konfigurationsfiler som tjänsten själv kan skriva (`load.go:232-262`). Värdnyckeln skapas med läge 0600 och avvisas om den är grupp- eller världsläsbar eller är en symlänk (`load.go:150-173`). Restrisker: konfigurationsfilerna läses via symlänkar och behörigheten kontrolleras bara en katalognivå upp (F-05). Standardvärdena för sessionslängd är generösa för känsliga data (F-07). Ingen container används.

### 2d. Indata, injektion och utdata
- **Path traversal:** klientens sökväg normaliseras mot `/` (`fsguard.go:69-71`), längden begränsas till 4096 byte (`fsguard.go:76-91`), alla symlänkar löses upp och policyn prövas mot den verkliga sökvägen (`fsguard.go:244-252`). Öppningen sker sedan med `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` (`fsguard.go:151-155`). Filer med fler än en hård länk och filer som inte är vanliga filer avvisas (`fsguard.go:425-437`). Trunkering sker först efter länkkontrollen (`fsguard.go:334-363`). Skiftlägesokänsliga filsystem avvisas för varje katalog på vägen (`internal/fsguard/casefold.go:87-119`). Restrisk: byte av riktiga kataloger (rename) mellan kontroll och öppning (F-03).
- **Existensorakel:** saknade filer utanför reglerna ger samma fel som förbjudna, även genom symlänkar (`fsguard.go:187-221`).
- **ReDoS och resursuttömning i mönstermatchningen:** matchningen är linjär och använder inte backtracking (`internal/glob/glob.go:135-168`, `200-233`).
- **Injektion och deserialisering:** ingen SQL, inget skal, inga mallar och ingen osäker deserialisering. Konfigurationen tolkas med egna, strikta radtolkare som avvisar hela filen vid minsta fel (`internal/config/errors.go:1-8`, `rules.go:97-175`).
- **Utdata:** klienten får bara SFTP-statuskoder utan sökvägar eller regeldetaljer (`sftpfront.go:201-213`).

**Bedömning: mycket god.** Se F-01, F-03 och F-13.

### 2e. Autentisering, behörighet och sessioner
Bara publika nycklar. Tillåtna nyckeltyper är ed25519, ecdsa-p256, FIDO2 `sk-` och RSA ≥ 3072 bitar (`keys.go:12-22`, `189-205`). Hela nyckeln jämförs, inte bara fingeravtrycket (`keys.go:51-54`). `require security-key` per identitet tillämpas vid inloggning och för öppna sessioner (`sshd.go:200-203`, `234-238`, `250-266`). Programmet kräver touch (user presence) men inte PIN (F-06). `MaxAuthTries` är 6. Det finns gränser per adress, totalt och per identitet, exponentiell back-off efter misslyckade handskakningar och en tidsgräns på 30 s för handskakningen (`sshd.go:29-58`, `354-406`, `474`). Behörighet prövas på serversidan för varje operation, och regeländringar slår igenom på redan öppna filer vid nästa läsning eller skrivning (`fsguard.go:712-719`, `sftpfront.go:280-304`). Borttagna nycklar avslutar sessioner direkt, även om den ändrade filen har fel (`cli.go:381-390`). Det finns tidsgränser för inaktivitet och maximal sessionslängd (`sshd.go:522-528`, `624-661`). **Bedömning: god.** Se F-06, F-07 och F-12.

### 2f. Kryptografi och dataskydd
Ingen egenutvecklad krypto. SSH-transporten bygger på `golang.org/x/crypto/ssh`. Algoritmer som biblioteket klassar som osäkra, och namn som innehåller sha1, md5, cbc, rc4, arcfour eller 3des, tas bort (`sshd.go:126-165`). Filtret för värdnyckelalgoritmer beräknas men används inte (F-04). Det påverkar inte standardinstallationen, som använder ed25519. Session-ID tas från `crypto/rand` (`sshd.go:464-468`). Värdnyckeln är ed25519 och genereras med `crypto/rand` (`load.go:118`). Verktyget krypterar inte data i vila. Filerna lagras som de är, och nya filer skapas med läge 0640 (`fsguard.go:386`). Ingen överföring till tredje land eller tredje part sker från verktyget. **Bedömning: god.** Kryptering i vila och minimering av personuppgifter måste hanteras utanför verktyget.

### 2g. Loggning, spårbarhet och felhantering
Strukturerad JSON per rad (`internal/audit/audit.go:14-32`, `71-95`). JSON-kodningen skyddar mot logginjektion och klientstyrda fält kortas till 1024 byte (`audit.go:42-52`). Loggen omfattar inloggningar, misslyckade inloggningar med nyckelfingeravtryck och användarnamn, öppning och stängning av filer med antal byte, listningar, avvisningar med regelrad, avvisade kanaler, omladdning av konfiguration, återkallade nycklar och stopp. Filinnehåll loggas aldrig. Ingen åtkomst sker utan loggpost, och ändringar loggas innan de genomförs (`sftpfront.go:95-122`, `fsguard.go:328-357`). Avvisningar begränsas till 20 per session och sekund med en sammanfattningsrad (`sftpfront.go:45-83`). Interna detaljer läcker inte till klienten (`sftpfront.go:201-213`). Restrisker finns i F-08, F-09, F-10 och F-11. **Bedömning: god för syftet.**

### 2h. Övrigt
Projektet är ingen webbapp, så säkerhetsheaders är inte tillämpliga. `SECURITY.md` beskriver privat sårbarhetsrapportering via GitHub, omfattning och kända egenskaper. Releaser har signerad build provenance och SBOM (`release.yml:44-56`). CI kör vet, tester med race-detektor, fuzzning och govulncheck, inklusive ett schemalagt veckojobb (`ci.yml:9-11`). Det finns ingen SAST utöver `go vet`. Det finns ingen självbegränsning i processen (Landlock eller seccomp), utan verktyget förlitar sig på systemd (F-15).

---

## 5. Arkitektur

Pathlatch är strikt skiktat. Varje lager har ett tydligt ansvar och säkerhetsbesluten är centraliserade:

- `internal/sshd`: transport, autentisering, kanalfiltrering, gränser och tidsgränser.
- `internal/sftpfront`: översätter SFTP-förfrågningar till anrop mot `fsguard` och skriver loggposter. Innehåller ingen egen åtkomstlogik.
- `internal/fsguard`: den enda kod som rör serverade filer. Normaliserar sökvägen, löser upp den, frågar policyn, kontrollerar skiftläge och öppnar säkert.
- `internal/policy`: regelmotor utan filsystemsåtkomst. Hanterar skyddade sökvägar för programmets egna filer.
- `internal/glob`: mönstermatchning.
- `internal/config`: tolkning och validering av konfigurationen, värdnyckel och behörighetskontroll.
- `internal/audit`: JSON-logg.
- `internal/cli`: kommandon och omladdning.

Avgränsningen "bara fsguard och config rör filsystemet" kontrolleras automatiskt av ett AST-baserat test (`internal/archtest/archtest_test.go:17-32`, `87-123`).

```mermaid
flowchart LR
    subgraph Extern["Opålitligt nät"]
        C[SFTP-klient]
    end
    subgraph Proc["Pathlatch-processen (användare pathlatch, ingen capability, systemd-härdning)"]
        S[sshd<br/>nycklar, bara SFTP,<br/>gränser, timeouts]
        F[sftpfront<br/>SFTP → anrop,<br/>loggpost först]
        G[fsguard<br/>clean → resolve →<br/>policy → openat2]
        P[policy + glob<br/>default deny,<br/>deny vinner]
        A[audit<br/>JSON-rader]
        K[config<br/>keys, rules, settings,<br/>värdnyckel]
    end
    FS[(Filsystem<br/>serverade filer)]
    CF[(/etc/pathlatch<br/>root:pathlatch 0640)]
    J[(journald / loggfil<br/>→ central loggserver)]

    C -- "SSH (förtroendegräns)" --> S
    S --> F --> G --> P
    G -- "openat2(RESOLVE_NO_SYMLINKS)" --> FS
    K -- läser --> CF
    K --> S
    K --> P
    S --> A
    F --> A
    A --> J
```

**Styrkor:** säkerhetskritisk kod är liten och samlad (enligt README cirka 1 500 rader i `policy`, `glob` och `fsguard`). Policyn är oföränderlig och byts atomiskt (`fsguard.go:50-65`). Felhanteringen följer samma mönster i hela koden och felar stängt. Konfigurationen är separerad från koden, och alla tolkare samlar fel med radnummer. Det finns inga cirkulära beroenden och nästan inget globalt tillstånd utöver testkrokar.

**Svagheter:** `fsguard.go` (752 rader) och `sshd.go` (662 rader) är de största filerna men är fortfarande sammanhängande. Testkrokar i paketnivåvariabler (`cli.go:36-51`, `casefold.go:43-56`, `sshd.go:60-69`) är en vanlig och acceptabel teknik, men de är globalt tillstånd.

---

## 6. Kvalitet och förvaltningsbarhet

- **Tester:** omfattande. Det finns 121 test- och fuzzfunktioner och varje säkerhetsgaranti i README är kopplad till namngivna tester (`README.md:323-357`). Testerna täcker symlänkbyten, hårda länkar, existensorakel, skiftlägesokänsliga filsystem, append-race, gränser, återkallelse, algoritmval och ett arkitekturtest. System som ett oprivilegierat test inte kan sätta upp ersätts med krokar. Det betyder att vissa garantier (till exempel vfat-detektering och fel på grund av full disk) bara är testade med simulerade systemanrop. **Testerna har inte körts i denna granskning.**
- **Dokumentation:** mycket god. README täcker installation, konfiguration, hotmodell, uttryckliga icke-skydd, drift med känsliga data och begränsningar. Det finns också en guide för dataförvaltare, `GETTING_STARTED.md`, `SECURITY.md`, PRD och användarspecifikation.
- **Projektets hälsa:** svag (F-02). Det finns en bidragsgivare, all historik är från en dag, projektet har PoC-status och är inte externt granskat (`SECURITY.md:3-5`, `README.md:20-21`). Vi kunde inte se öppna ärenden eller säkerhetsärenden på GitHub i denna granskning.
- **Död kod och debugkod:** inga TODO, FIXME eller utkommenterade block hittades i Go-koden. Fältet `Key.VerifyRequired` (`keys.go:29`) sätts men kan aldrig bli `true` för en accepterad nyckel. Det är rester av funktionalitet som avvisas.
- **Att ta över förvaltningen:** bedöms som **lätt till måttligt**. Kodbasen är liten, idiomatisk Go med få beroenden, välkommenterad och vältestad. Ett eget bygge kräver bara Go-verktygskedjan. Den största svårigheten är domänkunskap om Linux-specifika filsystemsdetaljer (`openat2`, casefold och statfs-magiska tal).

---

## 7. Detaljerade fynd

### F-01: `deny` på en katalog skyddar inte filerna i katalogen
- **Allvarlighet:** Medel
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Behörighet / felkonfiguration (CWE-863, CWE-1188)
- **Plats:** `internal/glob/glob.go:97-103`, `internal/policy/policy.go:139-147`, `internal/policy/policy.go:183-187`, `internal/cli/cli.go:161-181`
- **Beskrivning:** Ett mönster matchas mot hela den verkliga sökvägen, segment för segment. `deny /srv/data/hr` matchar därför bara sökvägen `/srv/data/hr` och inte `/srv/data/hr/patient.csv`. Om samma identitet har `read /srv/data/**` är alla filer under `hr` läsbara. Katalogen visas dessutom i listningar, eftersom `DirVisible` bara tar hänsyn till `deny`-regler som slutar på `/**`. `pathlatch validate` varnar inte för en `deny`-regel vars fasta del är en befintlig katalog.
- **Evidens:**
  ```go
  // policy.go:140-147
  if !r.Pattern.Match(path) { continue }
  if r.Perm == config.PermDeny { return config.PermDeny, r }
  // policy.go:185
  if r.Perm == config.PermDeny && strings.HasSuffix(r.Pattern.String(), "/**") && r.Pattern.Match(dir) {
  ```
- **Konsekvens:** en dataförvaltare som skriver det intuitiva `deny /srv/data/<känslig katalog>` öppnar oavsiktligt hela katalogen för läsning, och för skrivning om en bredare `write`-regel finns. I en miljö med blandad klassning är detta den troligaste vägen till ett personuppgiftsincident via verktyget. Unix-separationen (villkor 1) begränsar konsekvensen.
- **Åtgärdsförslag:** låt `validate` och `serve` varna eller ge fel när en `deny`-regel utan jokertecken pekar på en befintlig katalog. Ett alternativ är att låta `deny` på en katalog implicit omfatta `/**`. Lokalt: skriv alltid `deny …/**` och verifiera med `pathlatch explain` på en fil i katalogen.

### F-02: Låg projektmognad, ingen extern granskning och en enda förvaltare
- **Allvarlighet:** Medel
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Leveranskedja / förvaltning
- **Plats:** `SECURITY.md:3-5`, `README.md:20-21`, `.git/logs/HEAD`
- **Beskrivning:** Projektet beskriver sig själv som proof of concept och inte externt granskat. Git-historiken har en enda bidragsgivare. Alla cirka 50 commits, inklusive tre releasetaggar och flera rundor säkerhetsrättningar i `fsguard` och `sshd`, gjordes under ett dygn (2026-12-04).
- **Evidens:**
  > "Pathlatch is a proof of concept and has **not been externally audited**. Do not rely on it as the only barrier in front of sensitive data until it has been." (`SECURITY.md:3-5`)
- **Konsekvens:** säkerhetskritisk kod har inte hunnit utsättas för verklig drift eller oberoende granskning. Om förvaltaren slutar finns ingen som tar emot sårbarhetsrapporter (bus factor 1).
- **Åtgärdsförslag:** använd verktyget bara som en extra barriär (villkor 1). Låt en oberoende part granska `fsguard`, `policy` och `glob` före bredare användning, och gör dynamiska tester i en isolerad miljö. Planera för egen förvaltning (avsnitt 6) och pinna en granskad commit.

### F-03: Byte av riktiga kataloger mellan kontroll och öppning skyddas inte
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Misstänkt (teoretisk, inte verifierad dynamiskt)
- **Kategori:** Race condition / TOCTOU (CWE-367)
- **Plats:** `internal/fsguard/fsguard.go:244-256`, `fsguard.go:151-155`
- **Beskrivning:** `fsguard` löser upp sökvägen, prövar policyn mot den verkliga sökvägen och öppnar sedan samma sträng med `RESOLVE_NO_SYMLINKS`. Det stoppar symlänkar som byts in, men inte en `rename` av en riktig katalog. En lokal användare med skrivrätt i en överordnad katalog kan i tidsfönstret flytta en annan katalog till den kontrollerade sökvägen. Efter öppningen kontrolleras inte att den öppnade filen är densamma som den kontrollerade, till exempel genom att jämföra `/proc/self/fd/N` eller inod.
- **Evidens:**
  ```go
  real, err := resolve(clean)                    // 244
  d := g.Policy().Check(id, real, policy.OpRead) // 248
  ...
  f, err := openNoFollow(real, unix.O_RDONLY, 0) // 256
  ```
- **Konsekvens:** kräver en lokal angripare med skrivrätt i det serverade trädet och att tjänstekontot på Unix-nivå når målfilen. Med villkor 1 uppfyllt är påverkan liten.
- **Åtgärdsförslag:** öppna komponent för komponent från en katalog-fd med `RESOLVE_BENEATH`, eller kontrollera efter öppningen att `readlink(/proc/self/fd/N)` är lika med den prövade sökvägen. Lokalt: ge inte andra lokala användare skrivrätt i kataloger ovanför de serverade.

### F-04: Filtret för värdnyckelalgoritmer beräknas men tillämpas inte
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Misstänkt (att filtret inte används är bekräftat; konsekvensen beror på biblioteksversion och nyckeltyp)
- **Kategori:** Kryptografi (CWE-327)
- **Plats:** `internal/sshd/sshd.go:158-164`, `sshd.go:177-191`
- **Beskrivning:** `algorithms()` tar fram en filtrerad lista `HostKeys`, men den skickas aldrig till `ssh.ServerConfig`. Värdnyckeln läggs till direkt med `AddHostKey(o.HostKey)`. Med den automatiskt skapade ed25519-nyckeln har det ingen betydelse. Om operatören anger en RSA-värdnyckel via `host_key_file` kan biblioteket erbjuda signaturalgoritmen `ssh-rsa` (SHA-1), i strid med `README.md:287`.
- **Evidens:**
  ```go
  HostKeys:       keep(lib.HostKeys),   // 162, används inte
  ...
  s.cfg.AddHostKey(o.HostKey)           // 191
  ```
- **Konsekvens:** liten i praktiken. Den kräver att operatören väljer en RSA-värdnyckel och en klient som accepterar SHA-1-signaturer.
- **Åtgärdsförslag:** omslut värdnyckeln med `ssh.NewSignerWithAlgorithms` och den filtrerade listan, eller avvisa andra värdnyckeltyper än ed25519. Lokalt: använd den automatiskt skapade ed25519-nyckeln och kontrollera med `ssh-audit`.

### F-05: Konfigurationsfiler läses via symlänkar och behörigheten kontrolleras bara en nivå upp
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad (dokumenterat beteende)
- **Kategori:** Konfiguration (CWE-59, CWE-732)
- **Plats:** `internal/config/load.go:47-51`, `load.go:240`, `load.go:258-259`, `SECURITY.md:34-41`
- **Beskrivning:** keys- och rules-filerna läses med `os.ReadFile`, som följer symlänkar. `CheckPermissions` använder `os.Stat`, som också följer symlänkar, och kontrollerar bara filen och dess närmaste katalog. Om tjänstekontot kan skriva i en katalog högre upp, eller i målkatalogen för en symlänk, kan det byta ut konfigurationen och ge sig själv åtkomst.
- **Evidens:** `fi, err := os.Stat(p)` (`load.go:240`), `check(filepath.Dir(f.path), …)` (`load.go:259`)
- **Konsekvens:** bara relevant om installationen avviker från dokumentationen (`/etc/pathlatch` ägd av root, inga symlänkar).
- **Åtgärdsförslag:** följ installationsanvisningen exakt och använd inga symlänkar för konfigurationen. Föreslå uppströms att `O_NOFOLLOW` används för konfigurationsfilerna (som redan görs för värdnyckeln, `load.go:154`) och att hela katalogkedjan upp till `/` kontrolleras.

### F-06: FIDO2-nycklar kräver touch men inte PIN (ingen användarverifiering)
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Autentisering (CWE-308)
- **Plats:** `internal/config/keys.go:157-163`, `README.md:364-366`
- **Beskrivning:** `verify-required` avvisas eftersom SSH-biblioteket inte exponerar flaggan för användarverifiering. `require security-key` ger alltså bara innehav av nyckeln plus fysisk beröring, inte "något du vet".
- **Evidens:**
  ```go
  el.add(lineNo, "verify-required is not supported in this version: the PIN (UV) flag cannot be checked yet; ...")
  ```
- **Konsekvens:** en stulen säkerhetsnyckel räcker för inloggning. Det kan strida mot organisationens krav på tvåfaktorsautentisering för åtkomst till känsliga personuppgifter.
- **Åtgärdsförslag:** stäm av mot organisationens autentiseringspolicy. Kombinera vid behov med en åtkomstväg som redan kräver tvåfaktorsautentisering, till exempel VPN, och begränsa källadresser.

### F-07: Standardvärdena för sessionslängd är generösa för känsliga data
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Sessionshantering (CWE-613)
- **Plats:** `internal/config/settings.go:35-36`, `internal/sshd/sshd.go:649-661`
- **Beskrivning:** Standardvärdena är `max_session = 8h` och `idle_activity = traffic`. Det betyder att klientens keepalive-paket räknas som aktivitet och en obevakad, monterad klient (till exempel sshfs) förblir ansluten i upp till 8 timmar.
- **Evidens:** `IdleTimeout: 15 * time.Minute, MaxSession: 8 * time.Hour` (`settings.go:35-36`)
- **Konsekvens:** längre exponering om en klientdator lämnas olåst eller komprometteras.
- **Åtgärdsförslag:** sätt `max_session = 1h` till `2h` och `idle_activity = sftp` (villkor 6). Projektet rekommenderar själv detta (`README.md:273-274`).

### F-08: Tillåtna anrop begränsas inte, så en full loggdisk stoppar all åtkomst
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad (dokumenterat)
- **Kategori:** Tillgänglighet (CWE-400)
- **Plats:** `internal/sftpfront/sftpfront.go:54-71`, `SECURITY.md:49-51`
- **Beskrivning:** bara avvisningar begränsas (20 per sekund). En behörig identitet kan generera obegränsat med tillåtna loggposter, till exempel genom upprepade open och close. När loggen inte kan skrivas vägras all åtkomst (fail closed).
- **Evidens:** `if e.Result == audit.Denied { if s.inWindow >= MaxDeniedPerSecond { … } }` (`sftpfront.go:61-68`)
- **Konsekvens:** en komprometterad eller felaktig klient kan göra tjänsten otillgänglig för alla. Om journald roterar loggen kan äldre loggposter också gå förlorade.
- **Åtgärdsförslag:** bevaka diskutrymme och loggvolym och skicka loggen vidare centralt. Föreslå uppströms en hastighetsgräns per identitet även för tillåtna operationer.

### F-09: Skrivfel loggas alltid med op `append`
- **Allvarlighet:** Låg
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Loggning (CWE-117/CWE-778, felaktig loggpost)
- **Plats:** `internal/sftpfront/sftpfront.go:316-321`
- **Beskrivning:** när `WriteAt` misslyckas loggas operationen som `append` även när filen öppnats med `write`-behörighet.
- **Evidens:**
  ```go
  t.s.log(t.s.event("write", "append", t.path, fsguard.Resolved{Real: t.real}, err))
  ```
- **Konsekvens:** missvisande loggposter kan försvåra incidentutredning.
- **Åtgärdsförslag:** logga `t.writeOp.String()` i stället för den fasta strängen.

### F-10: Metadata (stat) för läsbara filer loggas inte
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad (dokumenterat)
- **Kategori:** Loggning
- **Plats:** `internal/sftpfront/sftpfront.go:400-410`, `SECURITY.md:42-44`
- **Beskrivning:** lyckade `Stat`- och `Lstat`-anrop loggas inte, bara avvisningar. Storlek och tidsstämplar för filer som identiteten får läsa kan alltså hämtas utan loggpost. Öppning och listning loggas alltid.
- **Konsekvens:** liten. Filnamnen syns ändå i loggade listningar.
- **Åtgärdsförslag:** ingen åtgärd krävs. Notera det i loggpolicyn.

### F-11: Den lokala loggfilen är inte manipulationsskyddad och innehåller personuppgifter
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad (dokumenterat)
- **Kategori:** Loggning / dataskydd
- **Plats:** `internal/config/load.go:264-268`, `README.md:259-268`, `README.md:376-378`
- **Beskrivning:** den valfria loggfilen skrivs av tjänstekontot med läge 0640 och har ingen hashkedja. Loggposterna innehåller klientadress, identitet, nyckelfingeravtryck och filsökvägar, och vid misslyckade inloggningar det angivna användarnamnet.
- **Konsekvens:** en komprometterad tjänst kan ändra den lokala loggfilen. Loggen är själv ett register med personuppgifter.
- **Åtgärdsförslag:** använd journald som primär källa och skicka loggen till en central loggserver (villkor 5). Besluta om läsbehörighet och gallring, och undvik direkt identifierande uppgifter i fil- och katalognamn.

### F-12: Gränser per adress slår mot delade källadresser
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Trolig
- **Kategori:** Tillgänglighet
- **Plats:** `internal/sshd/sshd.go:340-349`, `sshd.go:371-373`, `sshd.go:398-405`
- **Beskrivning:** back-off efter misslyckade handskakningar och gränsen på 2 samtidiga oautentiserade anslutningar gäller per IP-adress. Användare bakom samma NAT, VPN-koncentrator eller hoppvärd delar adress, så en felkonfigurerad klient kan låsa ute de andra i upp till 5 minuter. För IPv6 räknas varje enskild adress, inte varje prefix.
- **Konsekvens:** tillgänglighetsstörningar. Ingen påverkan på konfidentialiteten.
- **Åtgärdsförslag:** ta hänsyn till detta vid nätverksdesignen. Övervaka loggposter med `connect` och `denied`.

### F-13: Filer öppnas innan filtypen kontrolleras
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad (dokumenterat och mitigerat)
- **Kategori:** Indata
- **Plats:** `internal/fsguard/fsguard.go:256-263`, `SECURITY.md:45-48`
- **Beskrivning:** en enhetsfil som en regel når öppnas (icke-blockerande) innan `requireServable` avvisar den. Att öppna vissa enheter kan ha sidoeffekter.
- **Konsekvens:** försumbar med `PrivateDevices=yes` (`deploy/pathlatch.service:27`).
- **Åtgärdsförslag:** behåll `PrivateDevices=yes` och låt inga regler nå `/dev` eller andra enhetsfiler.

### F-14: Binär i arbetskatalogen (`.tools/govulncheck.exe`)
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad
- **Kategori:** Leveranskedja
- **Plats:** `.tools/govulncheck.exe`, `.gitignore:5`
- **Beskrivning:** en Windows-binär finns i den lokala klonen men är git-ignorerad och ingår inte i projektets källkod. Den har inte granskats.
- **Konsekvens:** ingen för projektet. Binären bör inte köras utan att ursprunget har verifierats.
- **Åtgärdsförslag:** ta bort den eller ersätt den med `go run golang.org/x/vuln/cmd/govulncheck@<version>`, som verifieras mot checksumdatabasen.

### F-15: Ingen självbegränsning i processen (Landlock/seccomp)
- **Allvarlighet:** Info
- **Säkerhet i bedömning:** Bekräftad (dokumenterat)
- **Kategori:** Härdning
- **Plats:** `README.md:367-368`, `deploy/pathlatch.service:16-57`
- **Beskrivning:** processen begränsar inte själv vilka filsystemsträd den kan nå. Djupförsvaret ligger helt i systemd-enheten och Unix-behörigheter. Enheten är väl härdad (`ProtectSystem=strict`, `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, `MemoryDenyWriteExecute`).
- **Konsekvens:** om Pathlatch körs utan den medföljande enheten försvinner det extra skyddet.
- **Åtgärdsförslag:** kör bara med den medföljande enheten, eller en strängare variant med `InaccessiblePaths=` för känsliga trädstrukturer.

---

## 8. Beroenden

| Paket | Version | Pinnad (ja/nej) | Kända sårbarheter | Licens | Kommentar |
|---|---|---|---|---|---|
| `golang.org/x/crypto` | v0.59.0 | Ja (`go.mod:9`, `go.sum:11-12`) | Inte uppslagen i denna granskning (se avsnitt 9). Programmet kräver ≥ v0.52.0 med hänvisning till CVE-2026-39831 (`internal/sshd/deps.go:10-16`). Den uppgiften har inte verifierats. | BSD-3-Clause | SSH-servern. Officiellt Go-projekt. |
| `golang.org/x/sys` | v0.50.0 | Ja (`go.mod:10`) | Inte uppslagen | BSD-3-Clause | `openat2`, `statfs`, `ioctl`, `capget`. Officiellt Go-projekt. |
| `github.com/pkg/sftp` | v1.13.13 | Ja (`go.mod:8`) | Inte uppslagen | BSD-2-Clause | SFTP-protokollet (request-server). Välkänt och spritt. |
| `github.com/kr/fs` | v0.1.0 (indirekt) | Ja (`go.mod:13`) | Inte uppslagen | BSD-3-Clause | Beroende till `pkg/sftp`. Gammalt men litet och stabilt. |
| Go-verktygskedjan | go1.26.11 | Ja (`go.mod:5`) | Inte uppslagen | BSD-3-Clause | Standardbiblioteket kompileras in. |

`go.sum` innehåller också `testify`, `go-spew`, `go-difflib`, `yaml.v3` och `x/term`. Det är moduler i beroendegrafen (främst för tester i `pkg/sftp`) som enligt `go.mod` inte är direkta beroenden. Om de kompileras in i binären har inte verifierats. Releasens SBOM (`release.yml:44-46`) visar det.

**Licenser:** projektet har MIT-licens och alla beroenden har tillåtande BSD-licenser. Vi ser ingen konflikt med intern användning eller med att publicera denna rapport.

---

## 9. Begränsningar i granskningen

- **Ingen exekvering:** inget bygge och inga tester kördes. Påståenden om testtäckning bygger på att testerna finns och vad de heter, inte på att de passerar.
- **CVE-uppslag:** externa sårbarhetsdatabaser (OSV, GHSA, NVD) kunde inte slås upp i denna session. Kör `govulncheck` mot exakt den commit som ska driftsättas och kontrollera `osv.dev` för beroendena ovan.
- **Beroendenas källkod** (`x/crypto/ssh`, `pkg/sftp`) har inte granskats. Pathlatch litar på att dessa bibliotek hanterar protokolltolkning och kryptografi korrekt.
- **Linux-specifikt beteende:** detektering av skiftlägesokänsliga filsystem (statfs-magiska tal, `FS_CASEFOLD_FL`), `openat2`-semantik och systemd-direktivens effekt har bedömts teoretiskt. Kända oupptäckbara fall (ZFS `casesensitivity=insensitive`, JFS och FUSE över skiftlägesokänsliga filsystem) beskrivs i `README.md:318-321`.
- **Arbetskatalogens tillstånd:** granskningen gäller filerna i arbetskatalogen. `.git/HEAD` pekar på `main` @ `4a3830c`. Om arbetskatalogen har ändringar som inte är incheckade har inte kunnat kontrolleras utan att köra git.
- **GitHub-metadata** (öppna ärenden, säkerhetsrådgivningar, releaseattesteringar) har inte kontrollerats.
- **Binärer:** `.tools/govulncheck.exe` har inte granskats (F-14).
- **Rekommenderade kompletterande åtgärder:**
  1. Kör `go test -race ./...`, `go vet ./...`, `govulncheck ./...` och `staticcheck`/`gosec` i en isolerad Linux-miljö.
  2. Testa dynamiskt i en isolerad miljö med en testkonfiguration som speglar den planerade: försök med `..`, symlänkar, hårda länkar, F-01 (deny på katalog) och F-03 (rename-race), och kör `ssh-audit` mot tjänsten.
  3. Granska manuellt eller externt `internal/fsguard/fsguard.go`, `internal/fsguard/casefold.go`, `internal/policy/policy.go` och `internal/glob/glob.go`.
  4. Verifiera releasens attestering och SBOM om en färdig release används i stället för ett eget bygge.

---

## 10. Svar på särskilda frågor

Inga särskilda frågor angavs.
