import asyncio
import json
import jwt
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query

router = APIRouter()

# Keep track of active connections per scan_id
_active_connections: dict[str, list[WebSocket]] = {}

async def broadcast_scan_update(scan_id: str, event_type: str, data: dict):
    """
    Broadcast an update to all connected WebSockets for a specific scan_id.
    This should be called by the scan logic whenever it discovers something new.
    """
    if scan_id in _active_connections:
        dead_connections = []
        for ws in _active_connections[scan_id]:
            try:
                await ws.send_json({"event": event_type, "data": data})
            except Exception:
                dead_connections.append(ws)
                
        # Clean up dead connections
        for ws in dead_connections:
            _active_connections[scan_id].remove(ws)


def _verify_ws_token(token: str) -> int | None:
    """Verify a JWT token and return the user_id, or None if invalid."""
    from core.security import SECRET_KEY, ALGORITHM
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        if user_id is not None:
            return int(user_id)
    except (jwt.PyJWTError, ValueError, TypeError):
        pass
    return None


@router.websocket("/ws/scan/{scan_id}")
async def websocket_scan_endpoint(websocket: WebSocket, scan_id: str, token: str = Query(default=None)):
    # Authenticate before accepting the connection
    if not token:
        await websocket.close(code=4001, reason="Authentication required: pass ?token=<jwt>")
        return

    user_id = _verify_ws_token(token)
    if user_id is None:
        await websocket.close(code=4001, reason="Invalid or expired token")
        return

    # Verify the user owns this scan
    from database import get_scan
    scan = await get_scan(scan_id)
    if not scan or scan.get("user_id") != user_id:
        await websocket.close(code=4003, reason="Scan not found or access denied")
        return

    await websocket.accept()
    if scan_id not in _active_connections:
        _active_connections[scan_id] = []
    _active_connections[scan_id].append(websocket)
    
    try:
        # Keep connection open and listen for client disconnects
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if scan_id in _active_connections and websocket in _active_connections[scan_id]:
            _active_connections[scan_id].remove(websocket)
