# auth-service leftovers 1: Google-only users

- `POST /auth/me/delete-code` (the spec's /users/me is /auth/me here): auth required, 3 per hour per user, always 204, emails a 6-digit code (template `account_deletion_code`) through the email outbox.
- Storage: new purpose-scoped table `account_deletion_codes` (one row per user: `code_hash` keyed HMAC bound to purpose and user, `expires_at` 10 min, `attempts`). A new code replaces the row; 5 wrong attempts, expiry or success delete it. Created by `init_db.py` (create_all); deleted explicitly in `AccountDeletionService` (the user row is erased in place, so the FK cascade does not fire).
- `DELETE /auth/me` takes `{password?, code?}`: password users must send the password (a code is refused), users without one must send a valid code; every failure is 401 "Couldn't confirm it's you." The old password message changed accordingly.
- Reset on a null-hash user: verified and tested (sets the password, revokes sessions and refresh tokens, `has_password` true). Server unchanged.
- README documents both flows.
- Tests added in `tests/test_google_signin.py` (10). The attempt limit is tested at the service because the endpoint's own 5/min limit answers 429 first.
