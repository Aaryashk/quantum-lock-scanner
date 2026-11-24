"""The front door of the program.

    python -m qlock --demo                  scan a pretend company (no Azure needed)
    python -m qlock --azure                 look (read-only) at your signed-in Azure subscription
    python -m qlock --host example.com      check one website's door (no Azure needed)
    python -m qlock --ssh server.example    check one SSH (remote-login) door, read-only
    python -m qlock --vpn vpn.example       check one VPN (IKEv2) door - only gateways you may test
    add  --cbom reports/cbom.json           also save a CBOM file (standard ingredients list)
"""

import argparse
import json
import os
import sys

from qlock.azure_cli import AzureError, run_az
from qlock.azure_scan import find_web_doors, scan_azure, scan_web_settings
from qlock.cbom import build_cbom
from qlock.doors import find_openssl, inspect_doors, make_runner
from qlock.report import build_report
from qlock.ike import inspect_vpn_doors, make_vpn_runner
from qlock.ssh import inspect_ssh_doors, make_ssh_runner
from qlock.sample_data import DEMO_COMPANY, DEMO_LOCKS

NO_OPENSSL = ("Doors not checked: needs OpenSSL 3.5 or newer (it comes with Git for Windows "
              "in C:\\Program Files\\Git\\usr\\bin).")


def check_doors(hosts: list[str]):
    if not hosts:
        return [], []
    openssl = find_openssl()
    if openssl is None:
        return [], [NO_OPENSSL]
    print(f"Checking {len(hosts)} door(s)...")
    return inspect_doors(hosts, make_runner(openssl))


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="qlock",
        description="Find encryption ('locks') and judge whether quantum computers could break them.",
    )
    parser.add_argument("--demo", action="store_true", help="scan a pretend company (no Azure needed)")
    parser.add_argument("--azure", action="store_true", help="look (read-only) at your signed-in Azure subscription")
    parser.add_argument("--host", action="append", default=[], metavar="ADDRESS",
                        help="check a website's door, e.g. --host example.com (can repeat)")
    parser.add_argument("--ssh", action="append", default=[], metavar="ADDRESS",
                        help="check an SSH door, e.g. --ssh server.example or host:2222 (can repeat)")
    parser.add_argument("--vpn", action="append", default=[], metavar="ADDRESS",
                        help="check a VPN (IKEv2) gateway you own or may test, e.g. --vpn vpn.example")
    parser.add_argument("--cbom", metavar="FILE",
                        help="also save the findings as a CBOM (CycloneDX 1.6 JSON) file")
    args = parser.parse_args()

    if args.demo:
        print(build_report(DEMO_COMPANY, DEMO_LOCKS))
        save_cbom(args.cbom, DEMO_COMPANY, DEMO_LOCKS)
        return

    if not (args.azure or args.host or args.ssh or args.vpn):
        parser.print_help()
        return

    locks, notes, title = [], [], "public doors"
    if args.azure:
        try:
            subscription = run_az(["account", "show"]).get("name", "?")
            print(f"Looking (read-only) at Azure subscription '{subscription}'...")
            locks, notes = scan_azure()
            web_locks, web_notes, web_hosts = scan_web_settings()
            locks, notes = locks + web_locks, notes + web_notes
            hosts = find_web_doors() + web_hosts
        except AzureError as err:
            print(f"Could not talk to Azure: {err}")
            print("Tip: run  az login  to sign in, then try again.")
            sys.exit(1)
        title = f"Azure subscription '{subscription}'"
    else:
        hosts = []

    door_locks, door_notes = check_doors(list(dict.fromkeys(hosts + args.host)))
    if args.ssh:
        print(f"Checking {len(args.ssh)} SSH door(s)...")
        ssh_locks, ssh_notes = inspect_ssh_doors(args.ssh, make_ssh_runner())
        door_locks, door_notes = door_locks + ssh_locks, door_notes + ssh_notes
    if args.vpn:
        print(f"Checking {len(args.vpn)} VPN door(s)...")
        vpn_locks, vpn_notes = inspect_vpn_doors(args.vpn, make_vpn_runner())
        door_locks, door_notes = door_locks + vpn_locks, door_notes + vpn_notes
    print()
    print(build_report(title, locks + door_locks, notes + door_notes))
    save_cbom(args.cbom, title, locks + door_locks)


def save_cbom(path: str | None, company: str, locks) -> None:
    if not path:
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)  # e.g. creates reports/
    with open(path, "w", encoding="utf-8") as f:
        json.dump(build_cbom(company, locks), f, indent=2)
    print(f"CBOM saved to {path} ({len(locks)} locks).")


if __name__ == "__main__":
    main()
