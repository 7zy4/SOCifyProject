"""Operator commands for MSSP links: python -m scripts.mssp link --provider <team id> --tenant <team id>.

Linking lets the provider team's manager grant provider staff a role in the client team. It is an operator decision
taken outside the web interface, recorded in the audit log of the provider team.
"""

import argparse

from socify import create_app
from socify.db import get_db, transaction
from socify.mssp import link


def main() -> None:
    parser = argparse.ArgumentParser(description="Link a client team to an MSSP provider team.")
    commands = parser.add_subparsers(dest="command", required=True)
    linking = commands.add_parser("link", help="let a provider team serve a client team")
    linking.add_argument("--provider", type=int, required=True)
    linking.add_argument("--tenant", type=int, required=True)
    commands.add_parser("list", help="list provider and client links")
    arguments = parser.parse_args()
    app = create_app()
    with app.app_context():
        if arguments.command == "link":
            with transaction():
                link(get_db(), arguments.provider, arguments.tenant)
            print(f"team {arguments.tenant} is now served by team {arguments.provider}")
        else:
            for row in get_db().execute("SELECT provider_workspace_id, tenant_workspace_id, linked_at FROM mssp_tenants ORDER BY 1, 2"):
                print(f"provider {row[0]} -> client {row[1]} (since {row[2]})")


if __name__ == "__main__":
    main()
