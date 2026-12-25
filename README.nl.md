![Lindevoort · Doorwerken bij uitval](assets/cover.nl.svg)

# Kunnen medewerkers doorwerken als Entra ID uitvalt?

[English](README.md) · [Alle demo’s](https://github.com/oomny-nl/.github/blob/main/profile/README.nl.md)

De dossierapplicatie vertrouwt één Keycloak-server. Normaal stuurt Keycloak iedereen door naar de directory. Verbreek die verbinding en passkeys nemen het over, zonder wijziging in de applicatie. Herstel haar daarna en bekijk welke sessies blijven bestaan.

In deze proef speelt een tweede Keycloak-server de rol van Entra ID. [Lees wat er verandert met de echte dienst](#voordat-je-entra-id-koppelt).

[Bekijk de storing · 64 s](walkthroughs/identity-continuity.nl.mp4) · [Lees de stappen](walkthroughs/identity-continuity.nl.md)

[![De stappen van de lokale proef · identity-continuity](walkthrough.nl.gif)](walkthroughs/identity-continuity.nl.mp4)

## Zelf uitvoeren

```sh
make demo LANGUAGE=nl
make test
make down
```

Je hebt Docker Compose en Make nodig. De eerste keer worden images en pakketten opgehaald. Alle gegevens zijn fictief.

## Lokale testresultaten

De lokale proef doorstond 35 tests en gaf deze uitkomsten.

```text
01  JA     Sanne logt in via de directory met een tweede factor.
02  JA     Zij kan toegangsrechten wijzigen.
03  JA     De directory valt weg. Haar open sessie werkt nog.
04  NEE    Noor kan niet opnieuw inloggen.
05  JA     Passkeys nemen het over na 3 mislukte controles, 1,2 s.
06  NEE    Rechten wijzigen wacht op de directory.
07  NEE    Omar ging uit dienst vóór de storing. Zijn passkey wordt geweigerd.
08  JA     Noor gaat tijdens de storing uit dienst. De broker weet dat nog niet.
09  NEE    De directory is terug. Noor is eruit na 3 controles, 1,4 s.
10  NEE    Ook de passkeysessie van Sanne is beëindigd.
11  NEE    Alleen met de passkey inloggen kan niet meer.
12  JA     Zij logt weer in via de directory. Hetzelfde account.
```

De seconden hangen af van het controle-interval van 0,5 s in deze proef. Met `FORMAT=json make demo` krijg je per stap één JSON-regel. Bij een onverwachte uitkomst stopt de demo.

## Zo werkt het

```mermaid
flowchart LR
    A["Browser"] --> B["Dossierapplicatie"] --> C["Keycloak-broker"]
    C -->|"normaal"| D["Directory<br/>in de rol van Entra ID"]
    C -->|"storing"| E["Eerder geregistreerde passkey"]
    F["Controller"] -->|"controleert en kopieert accountstatus"| D
    F -->|"wisselt de inlogroute"| C
```

- **Eén uitgever.** De applicatie kent alleen de broker. Het accountkenmerk is op beide routes hetzelfde.
- **Passkeys zijn vooraf geregistreerd.** Medewerkers voegen er een toe na een gewone login met tweede factor. Tijdens een storing kan niemand registreren.
- **De controller beslist, niet de gebruiker.** Hij wisselt na drie mislukte controles op rij en keert terug na drie goede. De passkeyroute is geen keuze op het inlogscherm.
- **Alleen bekende medewerkers komen binnen.** De controller kopieert de accountstatus zolang de directory werkt. Is die kopie ouder dan 24 uur, dan mag niemand via deze route inloggen.
- **Er mag minder.** Dossierwerk gaat door. Toegangsrechten wijzigen wacht tot de directory terug is.
- **Herstel ruimt op.** De controller zet de gewone route terug, beëindigt elke sessie die tijdens de storing begon en kopieert de accountstatus opnieuw.

## Welke pogingen mislukken?

De tests voeren deze pogingen uit tegen de twee Keycloak-servers.

| Poging | Uitkomst |
| --- | --- |
| Een geldige passkey gebruiken bij een verouderde kopie | Keycloak weigert de login |
| Inloggen nadat het account uit de directory is verwijderd | Keycloak weigert de login |
| Een passkeyscherm afronden dat vóór het herstel openstond | Geen sessie |
| Het verzoek aanpassen zodat de directory alleen een wachtwoord vraagt | Keycloak accepteert het. De applicatie weigert het |
| Een directoryaccount gebruiken dat de broker niet kent | Keycloak weigert de login |

De vierde regel is belangrijk. De broker geeft door of een tweede factor is gebruikt, maar dwingt die niet af. Elke applicatie moet dat zelf controleren, zoals de dossierapplicatie doet.

## Voordat je Entra ID koppelt

Deze proef is niet uitgevoerd met Entra ID. Drie verschillen vragen eerst werk.

- **Accountkoppeling.** Entra ID geeft elke applicatie een andere `sub`. Koppel accounts op `oid`, het [kenmerk dat in alle applicaties gelijk blijft](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference). De ingebouwde Microsoft-provider van Keycloak 26.8.3 gebruikt al de `id` uit Graph, en dat is dezelfde waarde.
- **Tweede factor.** De nagebootste directory geeft een tekstwaarde in `acr`. Entra ID meldt authenticatiecontexten in `acrs`, een [lijst met waarden](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference). De Keycloak-mapper in deze proef slaat lijsten over en zou dus elke login als onvolledig zien.
- **Accountstatus.** De controller leest de beheer-API van Keycloak. Voor Entra ID moet hij Microsoft Graph lezen.

## Wat dit niet oplost

- Wie tijdens de storing uit dienst gaat, houdt tot het herstel toegang tot dossierwerk. Stap 8 laat dat zien. Wil je iemand eerder stoppen, blokkeer het account dan bij de broker.
- Applicaties die Entra ID rechtstreeks vertrouwen, hebben hier niets aan. Dat geldt ook voor Microsoft 365 en de Azure-portal.
- Iedereen wordt afhankelijk van de broker. Deze proef draait er één, zonder uitwijk.
- De controles kijken naar de gepubliceerde configuratie en de sleutels. Een directory die daarop antwoordt maar bij het inloggen zelf faalt, start de wissel niet.
- De controller bewaart zijn toestand in het geheugen. Na een herstart mag niemand via passkeys inloggen tot de volgende kopie, en bij herstel eindigen alle sessies.
- Zijn serviceaccount mag de hele realm wijzigen, omdat deze proef de inlogroute van de hele realm wisselt. Bescherm het als een beheerdersaccount.
- Een sessie duurt zo lang als één accesstoken: vijf minuten. De applicatie verlengt haar niet.

IAM 2027 · [Apache-2.0](LICENSE)
