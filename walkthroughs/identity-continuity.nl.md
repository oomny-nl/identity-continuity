# Kunnen medewerkers doorwerken als Entra ID uitvalt?

[Terug naar de demo](../README.nl.md) · [Opname · 64 s](identity-continuity.nl.mp4)

Lokale test · een tweede Keycloak-server speelt Entra ID · fictieve gegevens

| Stap | Gebeurtenis | Uitkomst | Detail |
| --- | --- | --- | --- |
| 1 | Sanne logt in via de directory met een tweede factor. | JA | `Sanne / dossier lezen / C-17 / ingelogd via de directory` |
| 2 | Zij kan toegangsrechten wijzigen. | JA | `Sanne / rechten wijzigen / toegangsrechten / ingelogd via de directory` |
| 3 | De directory valt weg. Haar open sessie werkt nog. | JA | `Sanne / dossier lezen / C-17 / ingelogd via de directory` |
| 4 | Noor kan niet opnieuw inloggen. | NEE | `Noor / inloggen / dossierapplicatie / directory onbereikbaar` |
| 5 | Passkeys nemen het over na 3 mislukte controles, 1,2 s. | JA | `Sanne / dossier lezen / C-17 / ingelogd via de passkeyroute` |
| 6 | Rechten wijzigen wacht op de directory. | NEE | `Sanne / rechten wijzigen / toegangsrechten / directory verplicht` |
| 7 | Omar ging uit dienst vóór de storing. Zijn passkey wordt geweigerd. | NEE | `Omar / dossier lezen / C-17 / niet ingelogd` |
| 8 | Noor gaat tijdens de storing uit dienst. De broker weet dat nog niet. | JA | `Noor / dossier lezen / C-17 / ingelogd via de passkeyroute` |
| 9 | De directory is terug. Noor is eruit na 3 controles, 1,4 s. | NEE | `Noor / dossier lezen / C-17 / sessie beëindigd` |
| 10 | Ook de passkeysessie van Sanne is beëindigd. | NEE | `Sanne / dossier lezen / C-17 / sessie beëindigd` |
| 11 | Alleen met de passkey inloggen kan niet meer. | NEE | `Sanne / inloggen met passkey / dossierapplicatie / directory verplicht` |
| 12 | Zij logt weer in via de directory. Hetzelfde account. | JA | `Sanne / dossier lezen / C-17 / ingelogd via de directory` |
