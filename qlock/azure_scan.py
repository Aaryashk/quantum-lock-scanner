"""The inspector's walk through an Azure account.

It visits these kinds of rooms:
    1. Key Vaults - the safe rooms, holding keys and certificates
    2. Storage accounts - the filing rooms, whose files are locked with AES
    3. Web apps (App Service) and Front Door - the reception desks, whose setting
       "oldest TLS version allowed" decides how old a visitor's lock may be
It reads the label on every lock and fills in one index card (a Lock) for each.

Azure's answers are long forms. The small "translator" functions below copy only
the three things we care about - where, kind, size - onto our index cards.
"""

import base64

from qlock.azure_cli import AzureError, run_az
from qlock.locks import CERTIFICATE, HANDSHAKE, KEY, STORAGE, Lock

# Elliptic-curve ("EC") locks are named by their curve. The number is the key size.
CURVE_SIZES = {"P-256": 256, "P-256K": 256, "P-384": 384, "P-521": 521}


def normalize_key_type(kty: str) -> str:
    """Turn Azure's name for a lock type into the simple name our rulebook knows."""
    kty = (kty or "").upper()

    # "-HSM" only means the key lives in a tamper-proof box; the lock itself is the same.
    # Azure calls AES keys "oct" (octet = byte).
    if kty == "RSA-HSM":
        return "RSA"
    if kty == "EC-HSM":
        return "EC"
    if kty == "OCT":
        return "AES"
    if kty == "OCT-HSM":
        return "AES"
    return kty


def rsa_size_from_modulus(n: str) -> int:
    """Work out an RSA key's size (bits) from its public number 'n'.

    Azure sends 'n' in a compact text format (base64url) with the padding removed,
    so we put the padding back before decoding it.
    """
    padded = n + "=" * (-len(n) % 4)
    return len(base64.urlsafe_b64decode(padded)) * 8


# ---------- translators: one Azure form -> one index card ----------

def lock_from_vault_key(vault: str, key_doc: dict) -> Lock:
    key = key_doc.get("key") or {}
    # A key's address looks like: https://<vault>.vault.azure.net/keys/<NAME>/<version>
    parts = (key.get("kid") or "").split("/")
    name = parts[parts.index("keys") + 1] if "keys" in parts else "?"
    kind = normalize_key_type(key.get("kty", ""))
    if key.get("crv"):
        size = CURVE_SIZES.get(key["crv"], 0)
    elif key.get("n"):
        size = rsa_size_from_modulus(key["n"])
    else:
        size = 0
    return Lock(where=f"Key Vault '{vault}': key '{name}'", kind=kind, size=size, job=KEY)


def lock_from_vault_certificate(vault: str, cert_doc: dict) -> Lock:
    props = (cert_doc.get("policy") or {}).get("keyProperties") or {}
    kind = normalize_key_type(props.get("keyType", ""))
    size = props.get("keySize") or CURVE_SIZES.get(props.get("curve") or "", 0)
    name = cert_doc.get("name", "?")
    return Lock(where=f"Key Vault '{vault}': certificate '{name}'", kind=kind, size=size,
                job=CERTIFICATE)


def lock_from_storage_account(account: dict) -> Lock:
    # Azure always locks stored files with AES-256 (whether Microsoft or the
    # customer holds the key), so every storage account gets the same card.
    return Lock(where=f"Storage account '{account.get('name', '?')}'", kind="AES", size=256,
                job=STORAGE)


# ---------- the walk itself ----------

def scan_azure(run=run_az) -> tuple[list[Lock], list[str]]:
    """Walk the signed-in Azure subscription. Returns (locks found, notes for a human).

    `run` is the messenger. Real runs use the real one; tests pass in a stand-in
    ("stunt double") that returns pre-written answers, so tests never touch Azure.
    """
    locks: list[Lock] = []
    notes: list[str] = []

    # Room type 1: Key Vaults
    vaults = run(["keyvault", "list"]) or []
    if not vaults:
        notes.append("No Key Vaults found in this subscription.")
    for vault in vaults:
        vname = vault.get("name", "?")
        try:
            for item in run(["keyvault", "key", "list", "--vault-name", vname]) or []:
                key_doc = run(["keyvault", "key", "show", "--id", item["kid"]])
                locks.append(lock_from_vault_key(vname, key_doc))
            for item in run(["keyvault", "certificate", "list", "--vault-name", vname]) or []:
                cert_doc = run(["keyvault", "certificate", "show", "--id", item["id"]])
                locks.append(lock_from_vault_certificate(vname, cert_doc))
        except AzureError as err:
            # One locked door must not stop the whole inspection.
            notes.append(f"Couldn't look inside Key Vault '{vname}' ({err}).")

    # Room type 2: Storage accounts
    accounts = run(["storage", "account", "list"]) or []
    if not accounts:
        notes.append("No storage accounts found in this subscription.")
    for account in accounts:
        locks.append(lock_from_storage_account(account))

    return locks, notes


# ---------- finding the doors (public web addresses) ----------

def _details(run, resource_type: str) -> list[dict]:
    """Full details of every resource of one type (e.g. every Container App)."""
    ids = [r["id"] for r in run(["resource", "list", "--resource-type", resource_type]) or []]
    if not ids:
        return []
    shown = run(["resource", "show", "--ids", *ids])
    return shown if isinstance(shown, list) else [shown]  # one id -> Azure returns one form


def find_web_doors(run=run_az) -> list[str]:
    """Read the building's directory board: every public web address in the subscription.

    Uses the custom address (e.g. app.example.com) when there is one - that's the door
    real visitors use - otherwise Azure's own default address.
    """
    hosts: list[str] = []

    for app in _details(run, "Microsoft.App/containerApps"):
        ingress = (app.get("properties") or {}).get("configuration", {}).get("ingress") or {}
        if not ingress.get("external"):
            continue  # internal-only app: no door to the street
        custom = [d["name"] for d in ingress.get("customDomains") or []]
        hosts += custom or [ingress.get("fqdn")]

    for site in _details(run, "Microsoft.Web/staticSites"):
        props = site.get("properties") or {}
        hosts += props.get("customDomains") or [props.get("defaultHostname")]

    # Remove blanks and repeats, keep the order.
    return list(dict.fromkeys(h for h in hosts if h))


# ---------- the reception desks: web apps and Front Door ----------

# Front Door's settings live one level below the profile, so we ask Azure's main
# address book (Resource Manager) directly. This is the version of its form we read.
CDN_API = "api-version=2024-02-01"


def normalize_tls_version(raw) -> str:
    """Azure spells TLS versions two ways: App Service says '1.2', Front Door says 'TLS12'.
    Turn both into one spelling for our rulebook: 'TLS1.2'."""
    text = str(raw or "").upper().replace("TLS", "").strip()
    if len(text) == 2 and text.isdigit():  # "12" -> "1.2"
        text = f"{text[0]}.{text[1]}"
    return f"TLS{text}" if text else "TLS-NOT-SET"


def lock_from_tls_floor(where: str, raw) -> Lock:
    # Not a lock itself, but the rule for which locks a visitor may use. TLS 1.3 is the
    # only version that can carry the new quantum-safe handshake (ML-KEM).
    return Lock(where=f"{where}: oldest TLS version allowed", kind=normalize_tls_version(raw),
                size=0, job=HANDSHAKE)


def _app_doors(app: dict) -> list[str]:
    """A running, public app's addresses: custom names if any, else Azure's own one."""
    if app.get("state") != "Running" or app.get("publicNetworkAccess") == "Disabled":
        return []
    names = app.get("hostNames") or []
    custom = [h for h in names if not h.endswith(".azurewebsites.net")]
    return custom or [app.get("defaultHostName")]


def scan_web_settings(run=run_az) -> tuple[list[Lock], list[str], list[str]]:
    """Read every web app's and Front Door domain's TLS setting.

    Returns (locks, notes for a human, public addresses to check from outside).
    """
    locks: list[Lock] = []
    notes: list[str] = []
    hosts: list[str] = []

    # App Service: the most common way to run a website on Azure.
    for app in run(["webapp", "list"]) or []:
        name = app.get("name", "?")
        try:
            config = run(["webapp", "config", "show", "--ids", app["id"]]) or {}
        except AzureError as err:
            notes.append(f"Couldn't read the settings of App Service '{name}' ({err}).")
            continue
        locks.append(lock_from_tls_floor(f"App Service '{name}'", config.get("minTlsVersion")))
        # The "back office" door used to upload new versions of the app has its own setting.
        if config.get("scmMinTlsVersion"):
            locks.append(lock_from_tls_floor(f"App Service '{name}' (deploy door)",
                                             config["scmMinTlsVersion"]))
        if app.get("httpsOnly") is False:
            notes.append(f"App Service '{name}' also accepts plain http:// visits with no lock "
                         "at all. Turning on 'HTTPS Only' fixes that.")
        hosts += _app_doors(app)

    # Front Door (Standard/Premium): Azure's front gate that sits before many websites.
    for profile in run(["resource", "list", "--resource-type", "Microsoft.Cdn/profiles"]) or []:
        if "AzureFrontDoor" not in ((profile.get("sku") or {}).get("name") or ""):
            continue  # a plain CDN profile, not a Front Door
        pname = profile.get("name", "?")
        try:
            domains = run(["rest", "--method", "get",
                           "--url", f"{profile['id']}/customDomains?{CDN_API}"]) or {}
            endpoints = run(["rest", "--method", "get",
                             "--url", f"{profile['id']}/afdEndpoints?{CDN_API}"]) or {}
        except AzureError as err:
            notes.append(f"Couldn't read Front Door '{pname}' ({err}).")
            continue
        for domain in domains.get("value") or []:
            props = domain.get("properties") or {}
            host = props.get("hostName", "?")
            tls = (props.get("tlsSettings") or {}).get("minimumTlsVersion")
            locks.append(lock_from_tls_floor(f"Front Door '{pname}': {host}", tls))
            hosts.append(host)
        for endpoint in endpoints.get("value") or []:
            props = endpoint.get("properties") or {}
            if props.get("enabledState", "Enabled") == "Enabled":
                hosts.append(props.get("hostName"))

    return locks, notes, list(dict.fromkeys(h for h in hosts if h))
