from argon2 import PasswordHasher as ArgonPasswordHasher
from argon2.exceptions import VerifyMismatchError

class PasswordHasher:
    _ph = ArgonPasswordHasher(
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32
    )

    @classmethod
    def hash(cls, password: str) -> str:
        """Hash a password using Argon2id."""
        return cls._ph.hash(password)

    _dummy_hash: str | None = None

    @classmethod
    def verify_or_dummy(cls, password_hash: str | None, password: str) -> bool:
        """Like verify, but a missing hash (Google-only account) costs the same Argon2 work and is always False, so
        it cannot be told apart from a wrong password by status or timing."""
        if password_hash is None:
            if cls._dummy_hash is None:
                cls._dummy_hash = cls._ph.hash("dummy-password-for-constant-time")
            cls.verify(cls._dummy_hash, password)
            return False
        return cls.verify(password_hash, password)

    @classmethod
    def verify(cls, password_hash: str, password: str) -> bool:
        """Verify a password against an Argon2id hash."""
        try:
            return cls._ph.verify(password_hash, password)
        except VerifyMismatchError:
            return False
        except Exception:
            return False