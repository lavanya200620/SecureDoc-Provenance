import argparse
import getpass

from app.core.config import settings
from app.db.base import Base
from app.db.session import SessionLocal, engine
import app.models  # noqa: F401
from app.services.auth_service import ensure_initial_admin


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap initial Main Officer (ADMIN) user.")
    parser.add_argument("--username", default=settings.initial_admin_username)
    parser.add_argument("--email", default=settings.initial_admin_email)
    parser.add_argument("--full-name", default=settings.initial_admin_full_name)
    parser.add_argument("--password", default=settings.initial_admin_password)
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass("Enter Main Officer password (min 10 chars): ")
    if len(password) < 10:
        raise SystemExit("Error: Password must be at least 10 characters.")

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        admin = ensure_initial_admin(
            db,
            username=args.username,
            password=password,
            full_name=args.full_name,
            email=args.email,
        )
        if admin is None:
            print("An ADMIN account already exists. No changes made.")
        else:
            print(f"Initial Main Officer '{admin.username}' created successfully.")


if __name__ == "__main__":
    main()
