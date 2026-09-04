import os
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from sqlalchemy import Column, Integer, String, Text, ForeignKey, DateTime
import datetime
from sqlalchemy.orm import relationship

# Import WebSocket broadcaster
from api.ws_scan import broadcast_scan_update

import platform

def get_app_data_dir():
    if platform.system() == "Windows":
        base = os.getenv("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "VulneraX")
    else:
        return os.path.join(os.path.expanduser("~"), ".vulnerax")

_APP_DATA_DIR = get_app_data_dir()
os.makedirs(_APP_DATA_DIR, exist_ok=True)

_DEFAULT_DB_PATH = os.path.join(_APP_DATA_DIR, "vulnerax_v2.db").replace("\\", "/")

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite+aiosqlite:///{_DEFAULT_DB_PATH}")

engine = create_async_engine(DATABASE_URL, echo=False)
async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=False, server_default="placeholder@vulnerax.local")
    hashed_password = Column(String(128), nullable=False)
    reset_token = Column(String(100), nullable=True, index=True)
    reset_token_expires = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")

class Scan(Base):
    __tablename__ = "scans"
    id = Column(String(36), primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    target = Column(String, nullable=False)
    timestamp = Column(String, nullable=False)
    status = Column(String, default="pending")
    current_phase = Column(String, default="")
    results_json = Column(Text, default="{}")
    risk_score = Column(Integer, default=100)

    user = relationship("User", back_populates="scans")

async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Ensure persistent admin account exists
    try:
        from sqlalchemy import select
        import bcrypt
        async with async_session() as session:
            result = await session.execute(select(User).where(User.username == "admin"))
            admin = result.scalars().first()
            if not admin:
                hashed = bcrypt.hashpw(b"admin", bcrypt.gensalt()).decode("utf-8")
                admin_user = User(
                    username="admin",
                    email="admin@vulnerax.local",
                    hashed_password=hashed
                )
                session.add(admin_user)
                await session.commit()
    except Exception as e:
        print(f"[DB] Admin initialization check: {e}")

async def save_scan(scan_id: str, target: str, timestamp: str, status: str = "pending",
                     current_phase: str = "", results_json: str = "{}", risk_score: int = 100, user_id: int = None):
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            scan = Scan(
                id=scan_id,
                target=target,
                timestamp=timestamp,
                status=status,
                current_phase=current_phase,
                results_json=results_json,
                risk_score=risk_score,
                user_id=user_id
            )
            session.add(scan)
        else:
            scan.status = status
            scan.current_phase = current_phase
            scan.results_json = results_json
            scan.risk_score = risk_score
        await session.commit()

async def get_scan(scan_id: str) -> dict | None:
    from sqlalchemy import select
    async with async_session() as session:
        result = await session.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalars().first()
        if scan:
            return {
                "id": scan.id,
                "target": scan.target,
                "timestamp": scan.timestamp,
                "status": scan.status,
                "current_phase": scan.current_phase,
                "results_json": scan.results_json,
                "risk_score": scan.risk_score,
                "user_id": scan.user_id
            }
    return None

async def get_all_scans(user_id: int = None) -> list[dict]:
    from sqlalchemy import select
    async with async_session() as session:
        stmt = select(Scan).order_by(Scan.timestamp.desc())
        if user_id is not None:
            stmt = stmt.where(Scan.user_id == user_id)
            
        result = await session.execute(stmt)
        scans = result.scalars().all()
        return [
            {
                "id": s.id,
                "target": s.target,
                "timestamp": s.timestamp,
                "status": s.status,
                "risk_score": s.risk_score,
                "user_id": s.user_id
            }
            for s in scans
        ]

async def update_scan_status(scan_id: str, status: str, current_phase: str = ""):
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if scan:
            if scan.status == "aborted" and status != "aborted":
                return  # Do not overwrite aborted status
            scan.status = status
            if current_phase:
                scan.current_phase = current_phase
            await session.commit()
            
            # Broadcast the update
            try:
                await broadcast_scan_update(
                    scan_id, 
                    "status_update", 
                    {"status": status, "current_phase": current_phase}
                )
            except Exception:
                pass

async def update_scan_results(scan_id: str, results_json: str, risk_score: int, status: str = "completed"):
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if scan:
            if scan.status == "aborted" and status != "aborted":
                # Save partial results json but retain aborted status and 0 risk score
                scan.results_json = results_json
                scan.risk_score = 0
                await session.commit()
                return
            scan.results_json = results_json
            scan.risk_score = risk_score
            scan.status = status
            await session.commit()

            # Broadcast the results update
            import json
            try:
                await broadcast_scan_update(
                    scan_id,
                    "results_update",
                    {"status": status, "results": json.loads(results_json)}
                )
            except Exception:
                pass

async def delete_scan(scan_id: str) -> bool:
    from sqlalchemy import delete
    async with async_session() as session:
        stmt = delete(Scan).where(Scan.id == scan_id)
        result = await session.execute(stmt)
        await session.commit()
        return result.rowcount > 0
