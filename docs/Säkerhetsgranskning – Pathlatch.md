# Säkerhetsgranskning – Pathlatch

**Granskad version:** `0.1.0-poc`
**Datum:** 2026-12-04
**Typ av granskning:** manuell källkodsgranskning (statisk analys) av all produktionskod, tester, CI, systemd-enhet, exempelkonfiguration och kravdokument (PRD, användarspecifikation).

---

## Åtgärdsstatus

Granskningen gäller version `0.1.0-poc`. Tabellen visar läget efter två åtgärdsomgångar. Varje åtgärdat fynd har ett regressionstest som misslyckades före rättningen. Testerna listas i README under *Guarantees and their tests*.

| ID | Status | Vad som gjorts |
| --- | --- | --- |
| PL-01 | **Åtgärdat** | En saknad sökväg bedöms på den plats där den faktiskt skulle ligga, efter att symlänkarna på vägen har följts. Dinglande symlänkar ger "permission denied". |
| PL-02 | **Åtgärdat** | Append-filer öppnas med `O_APPEND`, så kärnan placerar varje skrivning sist i filen. |
| PL-03 | **Åtgärdat** | Varje katalog som en förfrågan passerar kontrolleras. vfat, exFAT, NTFS, CIFS/SMB, 9p (WSL), HFS och vboxsf nekas utifrån filsystemstyp, och casefoldade kataloger (ext4, f2fs, tmpfs, bcachefs) utifrån `FS_CASEFOLD_FL`. Regelprefixen kontrolleras också vid start och omladdning. Kvarstående och dokumenterat: ZFS med `casesensitivity=insensitive`, JFS och FUSE kan inte upptäckas. |
| PL-04 | **Åtgärdat** | Sökvägar över 4 096 byte nekas. Matchningen är omskriven utan backtracking och tar O(segment × mönsterdelar). |
| PL-05 | **Åtgärdat** | Fel i `Accept` leder till nytt försök med backoff. Högst 256 anslutningar totalt, 64 oautentiserade samtidigt, 2 oautentiserade per adress och 10 sessioner per anslutning. Efter en misslyckad handskakning väntar adressen 1 s, med fördubbling upp till 5 minuter. En lyckad inloggning nollställer väntetiden, och adresser glöms efter en timmes inaktivitet. |
| PL-06 | **Åtgärdat** | Varje läsning och skrivning på en öppen fil prövas mot de aktuella reglerna. Nycklar som tagits bort återkallas även om nyckelfilen har fel på andra rader (tillagda nycklar väntar). Ändringar upptäcks via inod, ctime och SHA-256. |
| PL-07 | **Åtgärdat** | Hela katalogerna för inställningar, nycklar, regler och värdnyckel nekas före alla regler, och loggfilen nekas som enskild fil. Värdnyckeln öppnas med `O_NOFOLLOW`. Tjänsten startar inte, och behåller den gamla konfigurationen vid omladdning, om den själv, dess grupp eller andra kan skriva konfigurationsfilerna eller deras kataloger. |
| PL-08 | **Åtgärdat** | Test med en FIDO2-signatur utan touch-flagga (nekas) och med flagga (godkänns). Tjänsten vägrar starta om x/crypto är äldre än v0.52.0. |
| PL-09 | **Åtgärdat** | Kärna 5.6 eller senare (`openat2`) krävs. Reservvägen via `/proc/self/fd` är borttagen, och tjänsten startar inte utan `openat2`. |
| PL-10 | Dokumenterat | README beskriver nu det faktiska beteendet. |
| PL-11 | **Åtgärdat** | Nya filer skapas med `0640`, och enheten sätter `UMask=0027`. |
| PL-12 | **Åtgärdat** | Enheten har `ProtectSystem=strict` med kommenterade exempel på `ReadWritePaths=` och `InaccessiblePaths=`, samt `SystemCallFilter=@system-service`, `ProtectProc=invisible`, `ProcSubset=pid`, `UMask`, `LimitNOFILE` och `TasksMax`. Skrivningar som nekas av en skrivskyddad montering loggas med en hänvisning till `ReadWritePaths=`. Tjänsten startar inte med capabilities. Redan installerade enhetsfiler ändras inte förrän de ersätts. |
| PL-13 | **Åtgärdat** (hashkedja kvar) | Ingenting öppnas, listas eller visas utan en loggpost, och åtkomsten återkommer när loggen fungerar igen. Högst 20 nekade händelser per session och sekund loggas, och resten summeras på en rad. Misslyckade inloggningar loggar fingeravtryck och användarnamn, och klientstyrda fält kapas vid 1 KiB. Hashkedja saknas, så README rekommenderar att loggen vidarebefordras från servern. |
| PL-14 | **Åtgärdat** | Filer med fler än en hård länk nekas vid läsning, skrivning och stat, och de visas inte i listningar eller i `check`. |
| PL-15 | **Åtgärdat** | `go.sum` är incheckad. Actions är fästa med commit-SHA, govulncheck har en fast version och Dependabot håller dem uppdaterade. Releaser får signerad byggproveniens (`gh attestation verify`) och en CycloneDX-SBOM per arkiv. |
| PL-16, PL-17 | Info | |

---

## 1. Sammanfattning

Pathlatch är en SFTP-server med egen SSH-implementation som ger åtkomst till filer enligt en regelfil. Koden är liten, läsbar och i stort sett välstrukturerad. Den bygger på flera genomtänkta försvarsmekanismer: standardnekande, `deny` vinner alltid, regler matchas mot den upplösta sökvägen, `openat2(RESOLVE_NO_SYMLINKS)` används mot TOCTOU, felmeddelanden till klienten är generiska och tjänsten vägrar köras som root.

**Inget tyder på avsiktligt skadlig kod.** Det finns inga nätverksanrop utöver SSH-lyssnaren, ingen `os/exec`, inga dolda nycklar eller bakdörrar i autentiseringen, exempelfilen `keys` innehåller bara bortkommenterade platshållare och testerna skriver bara till temporära kataloger. Beroendena (`golang.org/x/crypto`, `golang.org/x/sys`, `github.com/pkg/sftp`, `github.com/kr/fs`) har korrekta, välkända modulsökvägar (inga typosquats).

Granskningen visar däremot att **flera påståenden i README inte håller fullt ut** och att det finns sårbarheter som en autentiserad användare, och i ett fall en oautentiserad angripare, kan utnyttja:

| ID | Fynd | Allvarlighet |
| --- | --- | --- |
| PL-01 | Existensorakel: filnamn utanför reglerna kan avslöjas via symlänkar | **Medel** |
| PL-02 | Append-only kan kringgås med samtidiga skrivningar från flera handtag | **Medel** |
| PL-03 | `deny`-regler kan kringgås på skiftlägesokänsliga filsystem | **Medel** (Hög där sådana filsystem används) |
| PL-04 | Algoritmisk DoS i mönstermatchningen när regler har flera `**` | **Medel** |
| PL-05 | Inga gränser för anslutningar; ett fel i `Accept` avslutar hela tjänsten | **Medel** |
| PL-06 | Ofullständig återkallelse av åtkomst | **Låg–Medel** |
| PL-07 | Inget skydd för Pathlatchs egna filer; konfigurationsfilernas rättigheter kontrolleras inte | **Medel** |
| PL-08 | FIDO2-påståendet (touch krävs) är varken testat eller kontrollerat vid start | **Medel** (verifieringslucka) |
| PL-09 | Fallback-vägen för äldre kärnor trunkerar/skapar filer innan verifieringen | Låg |
| PL-10 | Katalognamn läcker när regler har jokertecken i katalogdelen | Låg |
| PL-11 | Nya filer skapas med läsrätt för alla (0644) | Låg |
| PL-12 | Härdningen i systemd-enheten är ofullständig | Låg |
| PL-13 | Brister i auditloggen (saknade fält, loggflod, tysta skrivfel) | Låg |
| PL-14 | Hårda länkar och bind mounts kringgår den sökvägsbaserade modellen | Info |
| PL-15 | Leveranskedja/CI: `go.sum` saknas (CI kan inte passera), opinnade actions | Låg |
| PL-16 | Avvikelser från PRD:n | Info |
| PL-17 | Övriga observationer (SSH-algoritmer, enhetsfiler, diskfyllnad, användbarhet) | Info |

**Bedömning:** Använd inte Pathlatch som enda skydd framför känsliga data i nuvarande skick (det säger även författarens `SECURITY.md`). Om ni ändå vill använda det bör åtminstone PL-01–PL-05 och PL-07 åtgärdas, och tjänsten bör köras så att **Unix-rättigheterna ensamma** hindrar användaren `pathlatch` från att nå de känsliga filerna. Det lagret neutraliserar helt eller delvis PL-01, PL-03, PL-07 och PL-14.

---

## 2. Omfattning, metod och begränsningar

**Granskat:** `cmd/`, `internal/{cli,config,glob,policy,fsguard,sftpfront,sshd,audit,archtest}`, alla `_test.go`-filer, `.github/workflows/ci.yml`, `deploy/pathlatch.service`, `examples/`, `README.md`, `SECURITY.md`, `go.mod` och kravdokumenten i `docs/`.

**Metod:**
1. Varje påstående i README:s avsnitt *Security model* och *Guarantees and their tests* jämfördes med koden och med de tester som påstås täcka det.
2. Varje kodväg från SFTP-begäran till systemanrop följdes för att hitta bypass, kapplöpningar (TOCTOU) och informationsläckor.
3. Koden söktes igenom efter tecken på skadligt beteende (nätverk, exekvering, dolda nycklar, `init`-funktioner, `unsafe`, `go:linkname`, oväntade filoperationer i tester).
4. Koden jämfördes med PRD:n och med vedertagen praxis för SSH-tjänster, Go och systemd.

**Begränsningar (viktigt):**
- **Koden har inte körts.** Granskningen gjordes i en Windows-miljö utan skalverktyg, och Pathlatch går bara att bygga för Linux (`openat2`, `golang.org/x/sys/unix`). Den funktionella verifieringen bygger alltså på kodläsning och genomgång av testerna. Mina slutsatser om att koden gör det README säger är därför **analytiska, inte empiriskt bekräftade**. I [bilaga A](#bilaga-a--tester-för-att-bekräfta-fynden) finns färdiga tester och manuella steg som bekräftar de viktigaste fynden på en Linuxmaskin.
- Beroendena (`pkg/sftp`, `x/crypto`) har inte granskats på källkodsnivå. Versionerna i `go.mod` och CVE-2026-39831 som README hänvisar till har jag inte kunnat kontrollera.
- `go.sum` saknas, så exakt vilken beroendekod som byggs avgörs först när ni kör `go mod tidy` (se PL-15).

---

## 3. Verifiering av README:s påståenden

| Påstående (README) | Bedömning | Kommentar |
| --- | --- | --- |
| Endast publik nyckel; lösenord/keyboard-interactive erbjuds inte | ✅ Stämmer | `sshd.go:60-67`. Nyckeln jämförs fullt ut, inte bara fingeravtrycket (`keys.go:51-54`). Testat. |
| Endast SFTP; shell, exec, pty, forwarding nekas | ✅ Stämmer | `sshd.go:209-267`. Testat (`TestOnlySFTPIsAvailable`). Agent- och X11-forwarding täcks av koden men testas inte. |
| `..` och symlänkar kan inte användas för att ta sig ut | ✅ Stämmer för åtkomst | Regler matchas mot den upplösta sökvägen. Men se PL-01 (existens läcker), PL-03 (skiftläge) och PL-14 (hårda länkar). |
| Symlänk som byts in efter kontrollen kan inte styra om öppningen | ✅ Med `openat2` / ⚠️ fallback | `openat2` med `RESOLVE_NO_SYMLINKS` är korrekt. Fallback-vägen gör sidoeffekter före verifieringen (PL-09). Testet anropar `openNoFollow` direkt, inte hela kontroll–öppna-flödet. |
| "A missing file outside the rules looks the same as an existing one" | ❌ **Stämmer inte alltid** | Se PL-01. |
| Listningar filtreras; filnamn utanför reglerna visas aldrig | ⚠️ Delvis | Filnamn filtreras, men katalognamn som *kan* matcha ett jokertecken visas (PL-10). |
| Append-only upprätthålls | ⚠️ Delvis | Gäller för ett handtag i taget. Flera samtidiga handtag kan skriva över data (PL-02). |
| Rename, delete, chmod, chown, mkdir, link nekas | ✅ Stämmer | `sftpfront.go:186-213`. Testat. |
| Trasig regelfil: fail closed | ✅ Stämmer | Men "behåll föregående konfiguration" gör att en återkallelse kan utebli (PL-06). |
| Borttagen nyckel avslutar öppna sessioner | ⚠️ Delvis | Stämmer i normalfallet. Ändrade regler stänger inte öppna filhandtag, och några kantfall missas (PL-06). |
| FIFO kan inte låsa tjänsten | ✅ Stämmer | `O_NONBLOCK` + `requireRegular`. Testat (`TestSpecialFilesRefused`). |
| FIDO2 kräver touch | ❓ Ej verifierat | Ingen kod i Pathlatch och inget test; helt beroende av biblioteket (PL-08). |
| Vägrar köras som root | ✅ Stämmer för `serve` | Kontrollerar bara euid, inte capabilities (PL-12). |
| Klienter får inga sökvägar eller regeldetaljer i fel | ✅ Stämmer | `clientError` i `sftpfront.go:78-89`. |
| Auditloggen innehåller aldrig filinnehåll | ✅ Stämmer | Strukturen `Event` har inget innehållsfält. |
| "Every guarantee above is tested. Run `go test -race ./...`" | ⚠️ | Testerna finns och motsvarar tabellen, men CI kan inte passera som repot ser ut (saknad `go.sum`, PL-15). FIDO2 saknar test. |
| Endast `fsguard` rör de serverade filerna | ✅ I stort | `archtest` är en enkel AST-kontroll som inte täcker beroenden, metodvärden eller alias. Det är ett hjälpmedel, inte en garanti. |

---

## 4. Detaljerade fynd

### PL-01 – Existensorakel: filnamn utanför reglerna kan avslöjas via symlänkar
**Allvarlighet:** Medel · **Plats:** `internal/fsguard/fsguard.go:172-179` (`denyOrMissing`)

**Beskrivning.** När en sökväg inte kan lösas upp avgör `denyOrMissing` vilket fel klienten ska få genom att fråga policyn om den *ouppslagna* sökvägen (`clean`), inte om den sökväg filen faktiskt skulle få. Om en tillåten katalog innehåller en symlänk som pekar ut ur reglerna gäller följande:

| Begäran | Upplöses till | Klienten får |
| --- | --- | --- |
| `/srv/data/public/link/finns.csv` | `/srv/secret/finns.csv` (finns, ingen regel) | *permission denied* |
| `/srv/data/public/link/finns-inte.csv` | upplösningen misslyckas (ENOENT); `clean` matchar `read /srv/data/public/**` | ***no such file*** |

En användare med läsrätt kan alltså gissa sig fram till vilka filer och kataloger som finns i den hemliga katalogen. För kataloger ger `Stat` "permission denied" om katalogen finns och "no such file" om den saknas. Detta motsäger README:s semantikregel 7 och tabellraden *Discover file names*. Testet `TestNoExistenceOracle` täcker inte fallet trots att testträdet redan har symlänken `public/dirlink -> ../secret`.

**Förutsättning.** En symlänk i ett tillåtet område pekar ut ur reglerna. Det är vanligt i praktiken (`latest -> ../releases/…`, länkar skapade av lokala användare). Användaren `pathlatch` måste ha sökrätt (`x`) i målkatalogen. Har den inte det blir felet EACCES och orakeln försvinner. Det är ytterligare ett skäl att låta Unix-rättigheterna vara en egen barriär.

**Åtgärd.** Avgör felkoden utifrån *hur långt upplösningen kom*. Lös upp komponent för komponent (eller använd `openat2` med `RESOLVE_NO_SYMLINKS` steg för steg) och returnera "not found" bara om den längsta existerande, *upplösta* föräldern är synlig och den saknade sökvägen under den skulle ha varit läsbar. Det enklaste alternativet är att alltid returnera "permission denied" när upplösningen misslyckas och en symlänk har passerats. Lägg till ett regressionstest (bilaga A.1).

---

### PL-02 – Append-only kan kringgås med samtidiga skrivningar
**Allvarlighet:** Medel · **Plats:** `internal/fsguard/fsguard.go:296-317` (`appendWriter.WriteAt`), `internal/sftpfront/sftpfront.go:151-160`

**Beskrivning.** Append-skyddet läser filstorleken med `fstat` och skriver sedan med `pwrite` på den positionen. Mutexen gäller **per handtag**. Två handtag mot samma fil, från samma session, olika sessioner eller tillsammans med en lokal process som också skriver i filen, kan båda läsa storleken *N* och sedan båda skriva på position *N*. Då skrivs data som redan har lagts till över. En angripare med `append`-rätt till exempelvis en loggfil kan på så sätt skriva över rader som någon annan nyss har lagt till (manipulation av loggar), trots att README lovar att data bara kan läggas till i slutet.

**Åtgärd.** Låt kärnan sköta append-skyddet. Öppna filen med `O_APPEND` när den effektiva rättigheten är `append` och skriv med `write` (inte `pwrite`, som på Linux ignorerar offset tillsammans med `O_APPEND`, se `pwrite(2)` BUGS). Kontrollera att klientens offset är lika med `fstat`-storleken innan skrivningen, så att semantiken behålls, men låt kärnan placera datan. Alternativt kan `flock`/OFD-lås tas runt stat+write. Det hjälper dock inte mot externa skrivare som inte låser. Ett stresstest finns i bilaga A.2.

---

### PL-03 – `deny`-regler kan kringgås på skiftlägesokänsliga filsystem
**Allvarlighet:** Medel (Hög där sådana filsystem används) · **Plats:** `internal/glob/glob.go` (byte-exakt matchning), `internal/fsguard/fsguard.go:76-82`

**Beskrivning.** Matchningen är byte-exakt (avsiktligt, enligt PRD regel 8). `filepath.EvalSymlinks` normaliserar inte skiftläge. På ett skiftlägesokänsligt filsystem, till exempel ext4 med `casefold` (`chattr +F`), CIFS/SMB-monterade utdelningar, vfat/exFAT eller ZFS med `casesensitivity=insensitive`, når `/srv/data/projects/INTERNAL-x.md` samma fil som `internal-x.md`. Begäran matchar då `write /srv/data/projects/*.md` men inte `deny /srv/data/projects/internal-*.md`, och **deny-regeln kringgås**. Samma sak gäller katalogregler (`deny …/hr/**` kringgås med `…/HR/x`) och Unicode-normalisering på casefold-ext4. PRD:n kräver en attacksvit med "Unicode and case variants". Den finns inte.

Monterade SMB-utdelningar är vanliga i universitetsmiljöer, så risken är verklig om sådana utdelningar ska serveras.

**Åtgärd.** (1) Upptäck och vägra serva sökvägar på skiftlägesokänsliga filsystem: kontrollera `statfs`-typ och `FS_CASEFOLD_FL` (`ioctl FS_IOC_GETFLAGS`) på varje regels statiska prefix vid start och vid omladdning. (2) Dokumentera begränsningen tydligt. (3) Lägg till tester med casefold-katalog (bilaga A.4).

---

### PL-04 – Algoritmisk DoS i mönstermatchningen
**Allvarlighet:** Medel · **Plats:** `internal/glob/glob.go:122-166` (`matchSegs`, `prefixMatch`), anropat från `fsguard.go:172-179`

**Beskrivning.** `matchSegs` och `prefixMatch` provar rekursivt varje möjlig längd för varje `**`. Med *k* stycken `**` i en regel blir värsta fallet O(n^k) i antalet sökvägssegment *n*. Klienten styr *n* fritt: en sökväg som inte finns stoppas tidigt av `EvalSymlinks` (ENOENT vid första saknade komponent), men `denyOrMissing` kör ändå `Check` och `DirVisible` på **hela** den klientstyrda sökvägen. En SFTP-sökväg kan vara hundratals kilobyte, vilket ger runt 100 000 segment av typen `/a`. Med en regel som `read /srv/**/public/**` blir det ungefär 10¹⁰ segmentjämförelser per begäran, och begäran kan skickas många gånger parallellt. Det räcker för att en autentiserad användare ska kunna låsa tjänstens CPU.

Även utan flera `**` gör varje begäran `strings.Split` av hela sökvägen för varje regel. Det skalar dåligt med PRD:ns mål om regelfiler på 1 000 rader.

**Åtgärd.**
- Avvisa sökvägar som är längre än `PATH_MAX` (4096 byte) eller har fler segment än en rimlig gräns redan i `fsguard.Clean`/`sftpfront`, före policyn.
- Byt matchningen mot en algoritm utan backtracking (dynamisk programmering eller memoisering över (mönsterindex, segmentindex) ger O(n·m)).
- Begränsa antalet `**` per regel vid parsning, eller varna för det.
- Lägg till ett benchmark (bilaga A.3).

---

### PL-05 – Inga gränser för anslutningar; fel i `Accept` avslutar tjänsten
**Allvarlighet:** Medel · **Plats:** `internal/sshd/sshd.go:121-142`, `168-222`

**Beskrivning.**
1. **Oautentiserade anslutningar** begränsas bara av 30 sekunders handskakningstimeout. Det finns ingen motsvarighet till OpenSSH:s `MaxStartups` och ingen gräns per IP-adress eller totalt. Varje anslutning kostar en goroutine, en filbeskrivare och buffertar.
2. **`Serve` returnerar vid alla `Accept`-fel som inte är timeouts**, även tillfälliga fel som `EMFILE`/`ENFILE` (för många öppna filer). Då returnerar `serve()` 1, processen avslutas och **alla sessioner bryts**. Systemd startar om tjänsten efter 5 s, men angriparen kan upprepa attacken. En oautentiserad angripare som når porten kan alltså fälla tjänsten om filbeskrivargränsen är tillräckligt låg.
3. **Autentiserade användare** kan öppna obegränsat många kanaler per anslutning och obegränsat många samtidiga SFTP-begäranden.

**Åtgärd.** Gör som `net/http`: vid tillfälliga `Accept`-fel, vänta med exponentiell backoff och fortsätt. Inför gränser för samtidiga oautentiserade handskakningar (semafor), anslutningar per IP och totalt, samt sessionskanaler per anslutning (en räcker för SFTP). Sätt `LimitNOFILE`, `TasksMax` och `MemoryMax` i systemd-enheten. Lyssna bara på loopback eller bakom brandvägg/VPN (standardvärdet `127.0.0.1` är bra).

---

### PL-06 – Ofullständig återkallelse av åtkomst
**Allvarlighet:** Låg–Medel · **Plats:** `internal/sshd/sshd.go:97-118`, `internal/cli/cli.go:309-362`, `internal/config/load.go:139-146`

**Beskrivning.** README säger: *"To revoke access, remove the key line (open sessions end at once) or the rules."* Det finns flera luckor:
1. **Ändrade regler stänger inte öppna filhandtag.** Ett skrivhandtag som öppnades innan `write`-regeln togs bort fortsätter att fungera tills det stängs eller sessionen avslutas. Aktivitet håller idle-timeouten borta, så det kan dröja upp till `max_session` (8 h).
2. **Fel i keys-filen hindrar återkallelsen.** Om förvaltaren tar bort en nyckel men samtidigt råkar införa ett syntaxfel behålls *hela* den gamla konfigurationen, inklusive den nyckel som skulle tas bort. Felet loggas, men åtkomsten finns kvar.
3. **Ändringar upptäcks med mtime + storlek.** Verktyg som bevarar mtime (`rsync -t`, `cp -p`, vissa konfigurationshanteringsverktyg) kan byta ut filen utan att ändringen märks, särskilt om en nyckel byts mot en lika lång. Ändringen gäller då först vid `SIGHUP`.
4. **Kapplöpning vid inloggning.** En anslutning som har autentiserats mot den gamla nyckeluppsättningen men ännu inte lagts till i `s.conns` (`sshd.go:173-186`) missas av `SetKeys` och lever kvar.

**Åtgärd.** (1) Låt varje öppet handtag kontrollera policyn igen vid varje `ReadAt`/`WriteAt` (billigt; regelmotorn rör inte filsystemet), eller stäng sessioner vars regler har ändrats. (2) Överväg att *tillämpa borttagningar* även när den nya filen har fel: nycklar som saknas i den nya filen tas bort, inget nytt läggs till. (3) Upptäck ändringar med inod + ctime + innehållshash, gärna kompletterat med inotify. (4) Registrera anslutningen och kontrollera nyckeln igen efter handskakningen under samma lås som `SetKeys`.

---

### PL-07 – Inget skydd för Pathlatchs egna filer; konfigurationsfilernas rättigheter kontrolleras inte
**Allvarlighet:** Medel · **Plats:** `internal/config/load.go:42-52`, `83-123`; `internal/policy/policy.go`

**Beskrivning.**
- Användaren `pathlatch` *måste* kunna läsa värdnyckeln (`/var/lib/pathlatch/host_ed25519_key`) och skriva i auditloggen (`/var/log/pathlatch/…`, som ägs av `pathlatch` via `LogsDirectory`). En för bred regel, till exempel `read /**` eller `read /var/lib/**` för en admin-identitet eller `append /var/log/**/*.log`, ger SFTP-användaren **värdens privata nyckel** (möjliggör MITM mot alla användare) eller möjlighet att **manipulera auditloggen**. Inget i koden hindrar det. Regelfelet ligger hos förvaltaren, men konsekvensen är så allvarlig att ett hårdkodat skydd är motiverat.
- Ägare och rättigheter för `keys`, `rules` och `pathlatch.conf` kontrolleras inte. Om förvaltaren "löser" ett rättighetsproblem med `chown pathlatch /etc/pathlatch/*`, och någon identitet har en skrivregel som täcker `/etc/pathlatch`, kan en SFTP-användare **lägga till egna nycklar och regler**. Det blir en fullständig rättighetseskalering, och den nya konfigurationen laddas automatiskt inom 5 s.
- `LoadOrCreateHostKey` läser filen och gör sedan `os.Stat` (följer symlänkar, TOCTOU) och kontrollerar inte ägaren.

**Åtgärd.** Lägg in implicita `deny`-regler som går före alla användarregler för konfigurationsfilerna, värdnyckeln, loggfilen och deras kataloger. Vägra starta, och vägra ladda om, om `keys`, `rules` eller `pathlatch.conf` är skrivbara för tjänstens uid, för gruppen eller för andra, eller ägs av någon annan än root/tjänsteuid. Öppna värdnyckeln en gång med `O_NOFOLLOW` och gör `fstat` på samma beskrivare.

---

### PL-08 – FIDO2-påståendet är varken testat eller kontrollerat vid start
**Allvarlighet:** Medel (verifieringslucka) · **Plats:** `internal/sshd/sshd.go:72-83`, `go.mod`

**Beskrivning.** README och tabellen *Security model* lovar att FIDO2-nycklar alltid kräver touch. Pathlatch kontrollerar inte detta själv utan förlitar sig helt på att `golang.org/x/crypto` avvisar signaturer utan user presence-flaggan, med hänvisning till CVE-2026-39831. Det finns **inget test** för detta (PRD-test #4 saknas), och PRD-kravet att tjänsten ska kontrollera x/crypto-versionen vid start är inte uppfyllt. Om någon bygger med en äldre x/crypto (till exempel efter `go mod tidy` med en annan `go.mod`, eller via en `replace`) försvinner skyddet tyst. Jag har inte kunnat verifiera CVE-numret eller versionerna.

**Åtgärd.** Lägg till ett test som signerar en sk-signatur med flags = 0 och kontrollerar att inloggningen nekas. Kontrollera beroendeversionen vid start via `debug.ReadBuildInfo()` och vägra starta under minimiversionen. Överväg att verifiera flaggan i `PublicKeyCallback`/en egen `ssh.PublicKey`-wrapper, så att skyddet inte enbart beror på biblioteket.

---

### PL-09 – Fallback-vägen gör sidoeffekter innan verifieringen
**Allvarlighet:** Låg (gäller bara kärnor före 5.6 och kräver en lokal angripare) · **Plats:** `internal/fsguard/fsguard.go:141-153`

**Beskrivning.** Utan `openat2` öppnas filen med vanlig `open(…|O_NOFOLLOW)`. `O_NOFOLLOW` skyddar bara den sista komponenten. Om en mellanliggande katalog byts mot en symlänk mellan kontroll och öppning har `open` redan **trunkerat** (`O_TRUNC`) eller **skapat** (`O_CREAT|O_EXCL`) fel fil när `/proc/self/fd`-kontrollen upptäcker felet och stänger beskrivaren. Skadan är redan skedd: en fil utanför reglerna som `pathlatch` kan skriva till kan nollställas. Om `/proc` är otillgängligt misslyckas alla öppningar (fail closed, vilket är bra).

**Åtgärd.** I fallback-läget: gå igenom sökvägen komponent för komponent med `openat(dirfd, namn, O_NOFOLLOW|O_DIRECTORY)` och öppna den sista komponenten relativt den verifierade katalogbeskrivaren. Gör `O_TRUNC` som en separat `ftruncate` först efter verifieringen. Alternativt kan tjänsten kräva kärna ≥ 5.6 och vägra starta annars.

---

### PL-10 – Katalognamn läcker när regler har jokertecken i katalogdelen
**Allvarlighet:** Låg · **Plats:** `internal/policy/policy.go:118-136`, `internal/glob/glob.go:95-105`

**Beskrivning.** README säger: *"Directories are shown only if they lead to files the identity may use."* `DirVisible` kontrollerar dock bara om en regel **skulle kunna** matcha något under katalogen, inte om det faktiskt finns tillåtna filer där. Med `read /home/*/public/**` visar en listning av `/home` **alla** hemkataloger (alltså användarnamn), även de som saknar `public`. Dessutom döljer bara `deny`-regler som slutar på `/**` kataloger.

**Åtgärd.** Rätta README, eller kontrollera i `List` att underkatalogen faktiskt innehåller något synligt (kan bli dyrt; kan begränsas till ett djup och cachas). Rekommendera förvaltare att undvika jokertecken i katalogsegment.

---

### PL-11 – Nya filer skapas med läsrätt för alla
**Allvarlighet:** Låg · **Plats:** `internal/fsguard/fsguard.go:268`, `deploy/pathlatch.service`

**Beskrivning.** Filer skapas med läget `0644`, och enheten sätter ingen `UMask=`. En fil som en användare laddar upp blir därför läsbar för alla lokala användare på servern. Det går emot målet att data inte ska läcka.

**Åtgärd.** Skapa filer med `0600` eller `0640` (gärna konfigurerbart) och sätt `UMask=0027` i enheten.

---

### PL-12 – Härdningen i systemd-enheten är ofullständig
**Allvarlighet:** Låg (djupförsvar) · **Plats:** `deploy/pathlatch.service`

Bra: `NoNewPrivileges`, tom `CapabilityBoundingSet`, `PrivateTmp`, `PrivateDevices`, `MemoryDenyWriteExecute`, `RestrictNamespaces` m.fl.

Saknas eller kan förbättras:
- **`ProtectSystem=strict`** plus `ReadWritePaths=` för exakt de kataloger som får skrivas. Det viktigaste tillägget: i dag kan processen skriva överallt där Unix-rättigheterna tillåter.
- `ProtectHome=yes` (eller `tmpfs`) i stället för `read-only` om inga filer serveras från `/home`.
- `InaccessiblePaths=` för de känsliga katalogerna, alltså samma barriär som README rekommenderar men upprätthållen av kärnan.
- `SystemCallFilter=@system-service` och `SystemCallErrorNumber=EPERM` (kontrollera att `openat2` är tillåtet; det ingår i `@file-system` i aktuella systemd-versioner).
- `ProtectProc=invisible`, `ProcSubset=pid` (`/proc/self/fd` fungerar fortfarande).
- `UMask=0027` (PL-11), `LimitNOFILE=`, `TasksMax=`, `MemoryMax=` (PL-05).
- `RestrictAddressFamilies=AF_INET AF_INET6` (`AF_UNIX` behövs inte; loggning sker via stdout).
- `IPAddressDeny=any` + `IPAddressAllow=` för de nät som ska nå tjänsten.
- PRD:ns Landlock/seccomp-självbegränsning saknas (README medger det).
- `serve` kontrollerar bara `euid == 0`. Kontrollera även att den effektiva/permitterade capability-mängden är tom, eftersom t.ex. `CAP_DAC_READ_SEARCH` tar bort Unix-barriären.

---

### PL-13 – Brister i auditloggen
**Allvarlighet:** Låg · **Plats:** `internal/sshd/sshd.go:85-93`, `internal/audit/audit.go:55-72`

- Misslyckade inloggningar loggar inte vilken nyckel (fingeravtryck) eller vilket användarnamn som användes. Det behövs för incidentutredning (PRD L2).
- Klientens sökväg loggas oförändrad och utan längdgräns, och varje nekad begäran ger en loggrad. En autentiserad användare kan därför fylla disken eller journalen (loggflod). JSON-kodningen skyddar mot logginjektion, vilket är bra.
- Skrivfel ignoreras (avsiktligt, dokumenterat). För en granskningslogg i en reglerad miljö kan det vara bättre att avbryta tjänsten när loggen inte kan skrivas.
- Hashkedjan (PRD L5) är inte implementerad (README medger det). Loggfilen ägs av tjänsteanvändaren och kan alltså ändras av den.
- Loggningen sker synkront under en global mutex: en blockerad stdout blockerar alla begäranden.

**Åtgärd.** Logga fingeravtryck och användarnamn vid misslyckad autentisering, kapa loggade sökvägar (t.ex. 1 KiB), inför hastighetsbegränsning per session för nekade händelser, skicka loggen till en separat mottagare (journald + fjärrlogg) och implementera hashkedjan.

---

### PL-14 – Hårda länkar och bind mounts kringgår den sökvägsbaserade modellen
**Allvarlighet:** Info · **Plats:** designnivå

Reglerna gäller sökvägar, inte filer. En hård länk till en känslig fil som ligger i en tillåten katalog blir läsbar (och skrivbar med `write`). Detsamma gäller bind mounts. SFTP-användare kan inte skapa länkar, men lokala användare och processer kan. Linux skyddar delvis med `fs.protected_hardlinks=1`, som hindrar länkar till filer man inte äger.

**Åtgärd.** Dokumentera begränsningen. Kontrollera att `fs.protected_hardlinks=1`. Överväg att neka filer med `st_nlink > 1` som standard. Det viktigaste skyddet är att `pathlatch` saknar Unix-åtkomst till de känsliga filerna.

---

### PL-15 – Leveranskedja och CI
**Allvarlighet:** Låg · **Plats:** `go.mod`, `.github/workflows/ci.yml`

- **`go.sum` saknas.** Med standardläget `-mod=readonly` misslyckas `go vet`/`go test` i CI med "missing go.sum entry". **CI-flödet kan alltså inte passera som repot ser ut.** Antingen har CI aldrig körts på denna version, eller så har `go.sum` tagits bort. Påståendet att varje garanti är testad går därför inte att bekräfta utifrån repot. Go:s checksummedatabas (sum.golang.org) skyddar mot att *publicerade* modulversioner manipuleras, så risken är låg, men kör `go mod tidy` själva, granska `go.sum` och checka in den.
- Actions är fästa med taggar (`@v4`, `@v5`) i stället för commit-SHA, och `govulncheck@latest` är inte låst till en version.
- Releaser är inte signerade och saknar SBOM och proveniens (README medger det).
- README:s `sed`-kommando för att byta modulsökväg är ofarligt.

**Åtgärd.** Checka in `go.sum`, fäst actions med SHA, lås verktygsversioner, lägg till `-mod=readonly`, och signera med cosign/SLSA enligt PRD:n. **Bygg själva från granskad källkod** i stället för att använda binärer från författaren.

---

### PL-16 – Avvikelser från PRD:n
**Allvarlighet:** Info

| PRD-krav | Status |
| --- | --- |
| A3 `verify-required` med UV-kontroll | Ej implementerat; avvisas korrekt (fail closed) |
| Kontroll av x/crypto-version vid start | Saknas (PL-08) |
| TOCTOU: "check och open använder samma handtag; ingen andra uppslagning", `RESOLVE_BENEATH` mot öppnad rot | Annan design: `EvalSymlinks` följt av `openat2(RESOLVE_NO_SYMLINKS)`. Säker med `openat2`, men det är två uppslagningar (PL-09 för fallback) |
| F1 "kontroll innan något filsystemanrop görs" | Upplösningen (`lstat`) görs före policykontrollen; det är nödvändigt för designen, men kravet uppfylls inte bokstavligt |
| Landlock, seccomp, `internal/sandbox`, `require_sandbox` | Saknas |
| L5 hashkedja | Saknas |
| Test: Unicode/skiftläge, FIDO2-flaggor, OpenSSH `sftp`/`sshfs` | Saknas |
| Signerade releaser, SBOM, Scorecard | Saknas |

---

### PL-17 – Övriga observationer
**Allvarlighet:** Info

- **SSH-algoritmer:** `ssh.ServerConfig` använder bibliotekets standardval. Ange KEX, chiffer, MAC och `PublicKeyAuthAlgorithms` uttryckligen (t.ex. utan SHA-1-baserad `ssh-rsa`), så att säkerheten inte förändras tyst vid biblioteksuppdateringar.
- **Banner:** `SSH-2.0-pathlatch` avslöjar vilken produkt som körs. Det spelar liten roll.
- **Nyckelsondering:** Precis som i OpenSSH kan en angripare utan privat nyckel testa om en *publik* nyckel (t.ex. från GitHub) är godkänd och på så sätt kartlägga vilka som har åtkomst. Det är standardbeteende men bra att känna till.
- **Enhetsfiler:** `open` sker före `requireRegular`. Att öppna vissa tecken- eller blockenheter kan ha sidoeffekter. `PrivateDevices=yes` begränsar detta. Gör en `fstat` på en `O_PATH`-beskrivare först.
- **Diskfyllnad:** En `write`-identitet kan fylla disken (även via glesa filer genom att skriva på stor offset). Använd diskkvoter eller en separat partition.
- **Användbarhet med säkerhetspåverkan:** `sudo pathlatch fingerprint` före första start skapar en värdnyckel som ägs av root och som tjänsten inte kan läsa. Tjänsten misslyckas då (fail closed). `check`/`explain` som körs som root eller som en annan användare visar en annan bild än vad tjänsten faktiskt når. Kör dem som `pathlatch` (`sudo -u pathlatch …`).
- **`archtest`:** Den enkla AST-kontrollen missar beroenden, alias (`f := os.Open`) och metoder på `*os.File`. Se den som ett hjälpmedel, inte en garanti.

---

## 5. Positiva iakttagelser

- Standardnekande och `deny vinner` är korrekt och enkelt implementerat (`policy.go:75-113`). Okända operationer kräver `PermDeny` och kan därför aldrig beviljas.
- Regelparsern avvisar hela filen vid minsta fel och rapporterar radnummer. Mönster med `..`, `.`, `//`, NUL och avslutande `/` avvisas.
- `openat2` med `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` är rätt verktyg mot TOCTOU. Skapande sker alltid med `O_CREAT|O_EXCL`, så dinglande symlänkar följs inte.
- Nyckeluppslag jämför hela den publika nyckeln. RSA under 3072 bitar och okända nyckeltyper avvisas. `authorized_keys`-options avvisas. `verify-required` avvisas i stället för att ignoreras (fail closed).
- Klienter får generiska SFTP-felkoder. Detaljer hamnar bara i loggen.
- Standardinställningarna är säkra: lyssnar på `127.0.0.1`, har idle-timeout och maximal sessionslängd, skapar värdnyckeln med `0600` och avvisar en befintlig nyckel som är läsbar för grupp eller andra.
- Rimlig testtäckning av huvudflödena, inklusive båda kärnvägarna (`openat2` och fallback) och fuzzing av mönstermatchningen.

---

## 6. Rekommenderad åtgärdsordning

**Innan någon driftsättning:**
1. Driftsätt så att **Unix-rättigheter ensamma** hindrar `pathlatch` från att läsa de känsliga filerna (egen användare, inga gemensamma grupper, ACL:er kontrollerade), och lägg till `InaccessiblePaths=` och `ProtectSystem=strict` (PL-12). Detta är det enskilt viktigaste skyddet.
2. Kontrollera att serverade kataloger **inte** ligger på skiftlägesokänsliga filsystem (PL-03) och inte innehåller symlänkar som pekar ut ur reglerna (PL-01).
3. `chown root:root` och `chmod 0644` (eller `0640 root:pathlatch`) på `/etc/pathlatch/*`, och använd inga regler som täcker `/etc/pathlatch`, `/var/lib/pathlatch` eller loggkatalogen (PL-07).
4. Undvik regler med flera `**` (PL-04) och `append`-regler på filer som också skrivs av andra processer (PL-02).
5. Exponera inte porten mot internet. Använd loopback, VPN eller brandvägg (PL-05).
6. Bygg själva, checka in en granskad `go.sum` och kör testerna och bilaga A på Linux (PL-15).

**Kodändringar, i prioritetsordning:** PL-05 (backoff + gränser) → PL-01 → PL-02 (`O_APPEND`) → PL-04 (längdgräns + ny matchning) → PL-07 (implicita deny + rättighetskontroll) → PL-03 (upptäck casefold) → PL-08 (FIDO2-test + versionskontroll) → PL-06 → övriga.

---

## Bilaga A – Tester för att bekräfta fynden

Testerna nedan kräver Linux och Go ≥ 1.26. De är skrivna mot den befintliga testinfrastrukturen (`tree`, `guardFor`, `readAll` i `fsguard_test.go`). Kör dem i en kopia av repot. Varje test **misslyckas om sårbarheten finns**.

### A.1 Existensorakel via symlänk (PL-01) – lägg i `internal/fsguard/fsguard_test.go`

```go
func TestPoC_ExistenceOracleThroughSymlink(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	// public/dirlink -> ../secret, där secret/personal.csv finns.
	_, errMissing := readAll(t, g, root+"/public/dirlink/does-not-exist.csv")
	_, errExisting := readAll(t, g, root+"/public/dirlink/personal.csv")
	if !errors.Is(errMissing, fs.ErrPermission) || !errors.Is(errExisting, fs.ErrPermission) {
		t.Errorf("existence oracle: missing=%v, existing=%v (want both permission denied)", errMissing, errExisting)
	}
}
```

### A.2 Kapplöpning i append-only (PL-02) – samma fil, kräver `sync` och `sync/atomic`

```go
func TestPoC_AppendRaceAcrossHandles(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	p := root + "/logs/app.log"
	before, _ := os.Stat(p)
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		w, _, err := g.OpenWrite("anna", p, WriteFlags{})
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		wg.Add(1)
		go func(w Writer) {
			defer wg.Done()
			buf := []byte("0123456789\n")
			for j := 0; j < 20000; j++ {
				size, _ := w.Size()
				if n, err := w.WriteAt(buf, size); err == nil {
					accepted.Add(int64(n))
				}
			}
		}(w)
	}
	wg.Wait()
	after, _ := os.Stat(p)
	if grew := after.Size() - before.Size(); grew != accepted.Load() {
		t.Errorf("accepted %d bytes but the file grew by %d: appended data was overwritten",
			accepted.Load(), grew)
	}
}
```

Testet är probabilistiskt. Kör det med `-count=20` och gärna `-cpu=4`.

### A.3 Komplexitet i mönstermatchningen (PL-04) – lägg i `internal/glob/glob_test.go`, kräver `strings` och `time`

```go
func TestPoC_DoubleStarComplexity(t *testing.T) {
	p, err := Compile("/srv/**/a/**/b")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{5000, 10000, 20000} {
		name := "/srv" + strings.Repeat("/a", n)
		start := time.Now()
		p.Match(name)
		p.CouldMatchBelow(name)
		t.Logf("n=%d: %v", n, time.Since(start))
	}
}
```

Om tiden ungefär fyrdubblas när *n* fördubblas är beteendet kvadratiskt. Kör med `go test -run PoC_DoubleStar -v ./internal/glob`.

### A.4 Skiftlägesokänsligt filsystem (PL-03) – manuellt, som root på en testmaskin

```sh
truncate -s 64M /tmp/cf.img && mkfs.ext4 -q -O casefold /tmp/cf.img
mkdir -p /srv/cf && mount -o loop /tmp/cf.img /srv/cf
mkdir /srv/cf/projects && chattr +F /srv/cf/projects
echo hemligt > /srv/cf/projects/internal-x.md && chown -R pathlatch /srv/cf
# rules:  [anna]  write /srv/cf/projects/*.md   deny /srv/cf/projects/internal-*.md
sftp -P 2222 anna@localhost   # get /srv/cf/projects/INTERNAL-x.md  -> lyckas = sårbart
```

### A.5 `Accept`-fel avslutar tjänsten (PL-05) – manuellt

Starta tjänsten med en låg filbeskrivargräns (`prlimit --nofile=64:64 pathlatch serve …` eller `LimitNOFILE=64` i enheten). Öppna sedan cirka 100 TCP-anslutningar utan att handskaka, till exempel `for i in $(seq 100); do nc localhost 2222 & done`. Om processen avslutas och `journalctl` visar `accept …: too many open files` är tjänsten sårbar.

### A.6 FIDO2 utan touch (PL-08)

Skriv ett test i `internal/sshd` som implementerar en `ssh.Signer` för `sk-ssh-ed25519@openssh.com` och returnerar en signatur med flags-byte `0x00`. Inloggningen ska nekas. Med en riktig nyckel: `ssh-keygen -t ed25519-sk -O no-touch-required` och anslut med `sftp -o …`. Inloggningen ska nekas.
