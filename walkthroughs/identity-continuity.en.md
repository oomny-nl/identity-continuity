# Can staff keep working when Entra ID is unavailable?

[Back to the lab](../README.md) · [Recording · 64 s](identity-continuity.en.mp4)

Local run · a second Keycloak server stands in for Entra ID · synthetic data

| Step | Event | Result | Detail |
| --- | --- | --- | --- |
| 1 | Sanne signs in through the directory with a second factor. | ALLOW | `sanne / read / C-17 / signed_in_through_directory` |
| 2 | She can change access rights. | ALLOW | `sanne / change_rights / rights / signed_in_through_directory` |
| 3 | The directory is cut off. Her open session still works. | ALLOW | `sanne / read / C-17 / signed_in_through_directory` |
| 4 | Noor cannot start a new sign-in. | DENY | `noor / sign_in / case-desk / directory_unreachable` |
| 5 | Passkeys take over after 3 failed checks, 1.3 s. | ALLOW | `sanne / read / C-17 / signed_in_through_continuity` |
| 6 | Changing rights waits for the directory. | DENY | `sanne / change_rights / rights / directory_required` |
| 7 | Omar left before the outage. His passkey is refused. | DENY | `omar / read / C-17 / not_signed_in` |
| 8 | Noor leaves during the outage. The broker cannot know that yet. | ALLOW | `noor / read / C-17 / signed_in_through_continuity` |
| 9 | The directory is back. Noor is out after 3 checks, 1.5 s. | DENY | `noor / read / C-17 / session_ended` |
| 10 | Sanne's passkey session has ended too. | DENY | `sanne / read / C-17 / session_ended` |
| 11 | Signing in with only the passkey is no longer offered. | DENY | `sanne / passkey_sign_in / case-desk / directory_required` |
| 12 | She signs in through the directory again. Same account. | ALLOW | `sanne / read / C-17 / signed_in_through_directory` |
