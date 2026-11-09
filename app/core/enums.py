from enum import Enum

class UserStatus(str, Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    DELETED = "DELETED"


class UserRole(str, Enum):
    USER = "user"
    SUPPORT = "support"
    BILLING_ADMIN = "billing_admin"
    ADMIN = "admin"


# Access-token "roles" claim per stored role. A list so several can be granted later.
ROLE_CLAIMS: dict[str, list[str]] = {
    UserRole.USER.value: [],
    UserRole.SUPPORT.value: ["support"],
    UserRole.BILLING_ADMIN.value: ["billing_admin"],
    UserRole.ADMIN.value: ["admin", "billing_admin", "support"],
}


def roles_claim(role: str | None) -> list[str]:
    """The JWT roles for a stored role; unknown or missing means no roles."""
    return list(ROLE_CLAIMS.get(role or "", []))
