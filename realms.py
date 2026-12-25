"""Generate two disposable Keycloak realms: a stand-in for Entra ID and the broker in front of it."""

import json
import secrets
from pathlib import Path

DIRECTORY_URL = "http://localhost:8090/realms/directory"
BROKER_URL = "http://localhost:8080/realms/lindevoort"
APP_URL = "http://localhost:8081"
OUTPUT = Path("/realm")
# Equal to the token lifetime. A later token has to come from a new passkey check.
PASSKEY_SECONDS = 300
PEOPLE = {
    "sanne": "5a7e1d10-0000-4000-8000-000000000001",
    "omar": "5a7e1d10-0000-4000-8000-000000000002",
    "noor": "5a7e1d10-0000-4000-8000-000000000003",
}


def execution(authenticator: str, priority: int, requirement: str = "REQUIRED", **extra) -> dict:
    """One step in an authentication flow."""
    return {
        "authenticator": authenticator,
        "requirement": requirement,
        "priority": priority,
        "authenticatorFlow": False,
        **extra,
    }


def subflow(alias: str, priority: int, requirement: str = "CONDITIONAL") -> dict:
    return {
        "flowAlias": alias,
        "requirement": requirement,
        "priority": priority,
        "authenticatorFlow": True,
    }


def flow(alias: str, steps: list[dict], top: bool = False) -> dict:
    return {
        "alias": alias,
        "providerId": "basic-flow",
        "topLevel": top,
        "builtIn": False,
        "authenticationExecutions": steps,
    }


def person(name: str, **extra) -> dict:
    return {
        "username": name,
        "enabled": True,
        "email": f"{name}@example.invalid",
        "emailVerified": True,
        "firstName": name.capitalize(),
        "lastName": "Lindevoort",
        **extra,
    }


def services(grants: dict[str, list[str]]) -> list[dict]:
    """Service accounts with realm management roles and nothing else."""
    return [
        {
            "username": f"service-account-{client}",
            "enabled": True,
            "serviceAccountClientId": client,
            "clientRoles": {"realm-management": roles},
        }
        for client, roles in grants.items()
    ]


def machine(client: str, secret: str) -> dict:
    return {
        "clientId": client,
        "secret": secret,
        "publicClient": False,
        "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "fullScopeAllowed": False,
        "defaultClientScopes": ["basic", "roles"],
        "optionalClientScopes": ["kc-admin-api"],
    }


def management(grants: dict[str, list[str]]) -> dict:
    """Limit each token to the roles its service account needs."""
    return {
        "realm-management": [{"client": name, "roles": roles} for name, roles in grants.items()]
    }


def note(name: str, session_note: str, claim: str) -> dict:
    """Expose a server-side session note to the application."""
    return {
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usersessionmodel-note-mapper",
        "config": {
            "user.session.note": session_note,
            "claim.name": claim,
            "jsonType.label": "String",
            "access.token.claim": "true",
            "id.token.claim": "true",
            "introspection.token.claim": "true",
        },
    }


def directory(keys: dict) -> dict:
    """The stand-in for Entra ID. Its acr value depends on the factors actually completed."""
    levels = [
        {
            "alias": f"level-{level}",
            "config": {"loa-condition-level": str(level), "loa-max-age": "0"},
        }
        for level in (1, 2)
    ]
    condition = "conditional-level-of-authentication"
    grants = {"directory-sync": ["view-users"], "personnel": ["manage-users"]}
    return {
        "realm": "directory",
        "enabled": True,
        "clientScopeMappings": management(grants),
        "sslRequired": "none",
        "browserFlow": "sign-in",
        "attributes": {"acr.loa.map": json.dumps({"pwd": "1", "mfa": "2"})},
        "authenticatorConfig": levels,
        "authenticationFlows": [
            flow("sign-in", [subflow("factors", 10, "REQUIRED")], top=True),
            flow("factors", [subflow("password", 10), subflow("second-factor", 20)]),
            flow(
                "password",
                [
                    execution(condition, 10, authenticatorConfig="level-1"),
                    execution("auth-username-password-form", 20),
                ],
            ),
            flow(
                "second-factor",
                [
                    execution(condition, 10, authenticatorConfig="level-2"),
                    execution("auth-otp-form", 20),
                ],
            ),
        ],
        "clients": [
            {
                "clientId": "broker",
                "secret": keys["broker"],
                "publicClient": False,
                "directAccessGrantsEnabled": False,
                "fullScopeAllowed": False,
                "redirectUris": [BROKER_URL + "/broker/entra/endpoint"],
                "attributes": {
                    "pkce.code.challenge.method": "S256",
                    "default.acr.values": "mfa",
                },
            },
            machine("directory-sync", keys["sync"]),
            machine("personnel", keys["personnel"]),
        ],
        "users": [
            person(
                name,
                id=identifier,
                credentials=[
                    {"type": "password", "value": keys["people"][name]["password"]},
                    {
                        "type": "otp",
                        "secretData": json.dumps({"value": keys["people"][name]["otp"]}),
                        "credentialData": json.dumps(
                            {
                                "subType": "totp",
                                "digits": 6,
                                "period": 30,
                                "counter": 0,
                                "algorithm": "HmacSHA1",
                            }
                        ),
                    },
                ],
            )
            for name, identifier in PEOPLE.items()
        ]
        + services(grants),
    }


def broker_flows() -> list[dict]:
    """Normal sign-in only knows the directory. The continuity flow only knows passkeys."""
    return [
        flow(
            "directory-only",
            [
                execution("auth-cookie", 10, "ALTERNATIVE"),
                execution(
                    "identity-provider-redirector",
                    20,
                    "ALTERNATIVE",
                    authenticatorConfig="to-directory",
                ),
            ],
            top=True,
        ),
        flow(
            "continuity",
            [
                execution("auth-cookie", 10, "ALTERNATIVE"),
                subflow("continuity-passkey", 20, "ALTERNATIVE"),
            ],
            top=True,
        ),
        flow(
            "continuity-passkey",
            [
                execution("auth-username-form", 10),
                execution("webauthn-authenticator-passwordless", 20, authenticatorConfig="passkey"),
                subflow("not-eligible", 30),
            ],
        ),
        flow(
            "not-eligible",
            [
                execution("conditional-user-role", 10, authenticatorConfig="lacks-eligibility"),
                execution("deny-access-authenticator", 20),
            ],
        ),
        flow("no-new-accounts", [execution("deny-access-authenticator", 10)], top=True),
    ]


def identity_provider(secret: str) -> dict:
    protocol = DIRECTORY_URL + "/protocol/openid-connect"
    return {
        "alias": "entra",
        "providerId": "oidc",
        "enabled": True,
        "trustEmail": False,
        "firstBrokerLoginFlowAlias": "no-new-accounts",
        "config": {
            "issuer": DIRECTORY_URL,
            "authorizationUrl": protocol + "/auth",
            "tokenUrl": protocol + "/token",
            "jwksUrl": protocol + "/certs",
            "useJwksUrl": "true",
            "validateSignature": "true",
            "clientId": "broker",
            "clientSecret": secret,
            "clientAuthMethod": "client_secret_post",
            "defaultScope": "openid",
            "pkceEnabled": "true",
            "pkceMethod": "S256",
            "syncMode": "IMPORT",
        },
    }


def broker(keys: dict) -> dict:
    """The only issuer the application trusts, before, during and after an outage."""
    grants = {"continuity-controller": ["manage-realm", "manage-users", "view-users"]}
    return {
        "realm": "lindevoort",
        "enabled": True,
        "clientScopeMappings": management(grants),
        "scopeMappings": [{"client": "case-desk", "roles": ["case-worker", "case-admin"]}],
        "sslRequired": "none",
        "browserFlow": "directory-only",
        "webAuthnPolicyPasswordlessRpId": "localhost",
        "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
        "webAuthnPolicyPasswordlessRequireResidentKey": "Yes",
        "roles": {
            "realm": [
                {"name": name} for name in ("case-worker", "case-admin", "continuity-eligible")
            ]
        },
        "authenticatorConfig": [
            {"alias": "to-directory", "config": {"defaultProvider": "entra"}},
            {
                "alias": "passkey",
                "config": {
                    "default.reference.value": "passkey",
                    # Without a maximum age Keycloak drops the value after one second.
                    "default.reference.maxAge": str(PASSKEY_SECONDS),
                },
            },
            {
                "alias": "lacks-eligibility",
                "config": {"condUserRole": "continuity-eligible", "negate": "true"},
            },
        ],
        "authenticationFlows": broker_flows(),
        "identityProviders": [identity_provider(keys["broker"])],
        "identityProviderMappers": [
            {
                "name": "second factor",
                "identityProviderAlias": "entra",
                "identityProviderMapper": "oidc-user-session-note-idp-mapper",
                "config": {
                    "syncMode": "FORCE",
                    "claims": json.dumps([{"key": "acr", "value": "mfa"}]),
                    "are.claim.values.regex": "false",
                },
            }
        ],
        "clients": [
            {
                "clientId": "case-desk",
                "secret": keys["application"],
                "publicClient": False,
                "directAccessGrantsEnabled": False,
                "fullScopeAllowed": False,
                "redirectUris": [APP_URL + "/callback"],
                "attributes": {"pkce.code.challenge.method": "S256"},
                "protocolMappers": [
                    note("sign-in route", "identity_provider", "signed_in_through"),
                    note("directory assurance", "acr", "directory_acr"),
                    {
                        # Introspection only answers clients in the token's audience.
                        "name": "own audience",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "config": {
                            "included.client.audience": "case-desk",
                            "access.token.claim": "true",
                            "introspection.token.claim": "true",
                        },
                    },
                    {
                        "name": "methods",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-amr-mapper",
                        "config": {
                            "id.token.claim": "true",
                            "access.token.claim": "true",
                            "introspection.token.claim": "true",
                        },
                    },
                ],
            },
            machine("continuity-controller", keys["controller"]),
        ],
        "users": [
            person(
                name,
                realmRoles=["case-worker"] + (["case-admin"] if name == "sanne" else []),
                federatedIdentities=[
                    {"identityProvider": "entra", "userId": identifier, "userName": name}
                ],
            )
            for name, identifier in PEOPLE.items()
        ]
        + services(grants),
    }


def fresh_keys() -> dict:
    """Random secrets for one disposable lab. They never leave the Docker volume."""
    names = ("broker", "sync", "personnel", "application", "controller")
    keys: dict = {name: secrets.token_hex(24) for name in names}
    keys["people"] = {
        name: {"password": secrets.token_urlsafe(18), "otp": secrets.token_hex(10)}
        for name in PEOPLE
    }
    return keys


def main() -> None:
    target = OUTPUT / "keys.json"
    if target.is_file():
        return
    keys = fresh_keys()
    for name, content in (("directory", directory(keys)), ("broker", broker(keys))):
        folder = OUTPUT / name
        folder.mkdir(exist_ok=True)
        (folder / "realm.json").write_text(json.dumps(content))
    target.write_text(json.dumps(keys))


if __name__ == "__main__":
    main()
