"""Operator CLI. Roles are granted only here (there is no HTTP endpoint for it):

    python -m app.cli grant-role <email> <support|billing_admin|admin>
    python -m app.cli revoke-role <email>

Each change writes an audit_log row (actor "cli", old -> new role). The new role reaches a user's access token at
their next login or refresh (within one access-token lifetime for a revoke).
"""

import argparse
import asyncio
import sys

from app.core.enums import UserRole, UserStatus
from app.db.session import async_session
from app.repositories.user_repository import UserRepository
from app.services.audit_service import AuditService

GRANTABLE = [r.value for r in UserRole if r is not UserRole.USER]


async def set_role(email: str, new_role: str, session_factory=async_session) -> tuple[str, str]:
    """Set a user's role and write the audit row in one transaction. Returns (old, new). Raises LookupError."""
    async with session_factory() as db:
        user = await UserRepository.get_by_email(db, email)
        if user is None or user.status == UserStatus.DELETED:
            raise LookupError(f"No such user: {email}")
        old = user.role
        user.role = new_role
        db.add(user)
        await AuditService.log_action(
            db=db, user_id=user.id,
            action="ROLE_GRANTED" if new_role != UserRole.USER.value else "ROLE_REVOKED",
            ip_address=None, user_agent=None,
            metadata_dict={"actor": "cli", "old": old, "new": new_role},
        )
        await db.commit()
        return old, new_role


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    grant = sub.add_parser("grant-role", help="give a user a staff role")
    grant.add_argument("email")
    grant.add_argument("role", choices=GRANTABLE)
    revoke = sub.add_parser("revoke-role", help="set a user back to the plain 'user' role")
    revoke.add_argument("email")
    args = parser.parse_args(argv)
    new_role = args.role if args.command == "grant-role" else UserRole.USER.value
    try:
        old, new = asyncio.run(set_role(args.email, new_role))
    except LookupError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"{args.email}: {old} -> {new}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
