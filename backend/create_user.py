import asyncio
import sys
import getpass
from database import User, async_session
from core.security import get_password_hash
from sqlalchemy import select

async def create_user(username: str, password: str):
    async with async_session() as session:
        result = await session.execute(select(User).where(User.username == username))
        user = result.scalars().first()
        hashed_pw = get_password_hash(password)
        
        if user:
            user.hashed_password = hashed_pw
        else:
            user = User(username=username, hashed_password=hashed_pw)
            session.add(user)
            
        await session.commit()
        print(f"User '{username}' created/updated successfully.")

if __name__ == "__main__":
    if len(sys.argv) >= 3:
        username = sys.argv[1]
        password = sys.argv[2]
    else:
        username = input("Username: ").strip()
        if not username:
            print("Error: Username is required.")
            sys.exit(1)
        password = getpass.getpass("Password: ")
        if not password:
            print("Error: Password is required.")
            sys.exit(1)
    asyncio.run(create_user(username, password))
