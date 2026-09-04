import asyncio
import sys
import os
import argparse
from sqlalchemy import select
import bcrypt

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from database import init_db, User, async_session


def get_password_hash(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


async def set_admin_credentials(username: str = "admin", password: str = "admin", email: str = "admin@vulnerax.local"):
    await init_db()
    async with async_session() as session:
        result = await session.execute(select(User).where((User.username == username) | (User.email == email)))
        admin = result.scalars().first()
        hashed_password = get_password_hash(password)
        
        if not admin:
            new_admin = User(username=username, email=email, hashed_password=hashed_password)
            session.add(new_admin)
            await session.commit()
            print(f"[+] Admin account created successfully!")
        else:
            admin.username = username
            admin.email = email
            admin.hashed_password = hashed_password
            await session.commit()
            print(f"[+] Admin account updated successfully!")

        print("\n" + "=" * 55)
        print("  VulneraX Constant Admin Credentials")
        print(f"  Username / Login : {username}")
        print(f"  Password         : {password}")
        print(f"  Email            : {email}")
        print("=" * 55 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Set constant admin credentials for VulneraX")
    parser.add_argument("--username", "-u", default="admin", help="Admin username (default: admin)")
    parser.add_argument("--password", "-p", default="admin", help="Admin password (default: admin)")
    parser.add_argument("--email", "-e", default="admin@vulnerax.local", help="Admin email (default: admin@vulnerax.local)")
    
    args = parser.parse_args()
    asyncio.run(set_admin_credentials(args.username, args.password, args.email))
