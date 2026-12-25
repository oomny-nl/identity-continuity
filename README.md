![Lindevoort · Identity continuity](assets/cover.en.svg)

# Can staff keep working when Entra ID is unavailable?

[Nederlands](README.nl.md) · [All demos](https://github.com/oomny-nl)

The case desk trusts one Keycloak server. Keycloak normally sends everyone to the directory. Cut that connection and watch passkeys take over, without a change to the application. Then restore it and see which sessions survive.

In this lab a second Keycloak server stands in for Entra ID. [Read what changes with the real service](#before-you-connect-entra-id).

[Watch the outage · 64 s](walkthroughs/identity-continuity.en.mp4) · [Read the transcript](walkthroughs/identity-continuity.en.md)

[![Local outcomes in order · identity-continuity](walkthrough.en.gif)](walkthroughs/identity-continuity.en.mp4)

## Run the case

```sh
make demo
make test
make down
```

Requires Docker Compose and Make. The first build downloads images and packages. Every case uses synthetic data.

## Local test results

The local run passed 35 tests and produced these decisions.

```text
01  ALLOW  Sanne signs in through the directory with a second factor.
02  ALLOW  She can change access rights.
03  ALLOW  The directory is cut off. Her open session still works.
04  DENY   Noor cannot start a new sign-in.
05  ALLOW  Passkeys take over after 3 failed checks, 1.2 s.
06  DENY   Changing rights waits for the directory.
07  DENY   Omar left before the outage. His passkey is refused.
08  ALLOW  Noor leaves during the outage. The broker cannot know that yet.
09  DENY   The directory is back. Noor is out after 3 checks, 1.5 s.
10  DENY   Sanne's passkey session has ended too.
11  DENY   Signing in with only the passkey is no longer offered.
12  ALLOW  She signs in through the directory again. Same account.
```

The seconds depend on the check interval of 0.5 s in this lab. Use `FORMAT=json make demo` for one JSON record per step. Unexpected outcomes stop the demo.

## How it works

```mermaid
flowchart LR
    A["Browser"] --> B["Case desk"] --> C["Keycloak broker"]
    C -->|"normal"| D["Directory<br/>stands in for Entra ID"]
    C -->|"outage"| E["Passkey registered earlier"]
    F["Controller"] -->|"checks and copies account status"| D
    F -->|"switches the sign-in flow"| C
```

- **One issuer.** The case desk knows only the broker. The account identifier stays the same on both routes.
- **Passkeys are registered in advance.** People add one after a normal sign-in with a second factor. Nobody can register during an outage.
- **The controller decides, not the user.** It switches after three failed checks in a row and returns after three good ones. The passkey route is not a choice on the sign-in page.
- **Only known employees get in.** The controller copies the account status while the directory works. A snapshot older than 24 hours makes nobody eligible.
- **Less is allowed.** Case work continues. Changing access rights waits until the directory is back.
- **Recovery cleans up.** The controller restores the normal route, ends every session that began during the outage and copies the account status again.

## Which attempts fail?

The tests run these attempts against the two Keycloak servers.

| Attempt | Result |
| --- | --- |
| Use a valid passkey with an outdated snapshot | Keycloak refuses the sign-in |
| Sign in after the account was removed from the directory | Keycloak refuses the sign-in |
| Finish a passkey prompt that was opened before recovery | No session |
| Edit the request so the directory asks for a password only | Keycloak accepts it. The case desk refuses it |
| Use a directory account that the broker does not know | Keycloak refuses the sign-in |

The fourth row matters. The broker passes on whether a second factor was used, but does not enforce it. Each application has to check it, as the case desk does.

## Before you connect Entra ID

This lab has not been run against Entra ID. Three differences need work first.

- **Account link.** Entra ID issues a different `sub` for each application. Link accounts by `oid`, the [identifier that stays the same across applications](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference). The Microsoft provider built into Keycloak 26.8.3 already uses the Graph `id`, which is the same value.
- **Second factor.** The stand-in returns a text value in `acr`. Entra ID reports authentication contexts in `acrs`, a [list of values](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference). The Keycloak mapper in this lab skips lists, so it would treat every sign-in as incomplete.
- **Account status.** The controller reads the Keycloak Admin API. For Entra ID it has to read Microsoft Graph.

## What this does not solve

- Someone who leaves during the outage keeps access to case work until recovery. Step 8 shows that. To stop someone earlier, disable the account at the broker.
- Applications that trust Entra ID directly do not benefit. That includes Microsoft 365 and the Azure portal.
- The broker becomes the component everyone depends on. This lab runs one copy, without failover.
- The checks see the published configuration and the signing keys. A directory that answers those but fails at the sign-in itself does not trigger the switch.
- The controller keeps its state in memory. After a restart nobody is eligible until the next copy, and recovery ends all sessions.
- Its service account may change the whole realm, because this lab switches the sign-in flow of the realm. Protect it like an administrator.
- A session lasts as long as one access token, five minutes. The case desk does not renew it.

IAM 2027 · [Apache-2.0](LICENSE)
