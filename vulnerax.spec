# -*- mode: python ; coding: utf-8 -*-
"""
VulneraX PyInstaller Spec File
================================
Configures how PyInstaller packages the VulneraX desktop application.

Usage:
    pyinstaller vulnerax.spec --noconfirm
"""

import os

PROJECT_ROOT = os.path.dirname(os.path.abspath(SPEC))

block_cipher = None

a = Analysis(
    [os.path.join(PROJECT_ROOT, 'main_desktop.py')],
    pathex=[
        PROJECT_ROOT,
        os.path.join(PROJECT_ROOT, 'backend'),
    ],
    binaries=[],
    datas=[
        # Frontend production build output
        (os.path.join(PROJECT_ROOT, 'frontend', 'dist'), 'frontend/dist'),
        # Backend source (FastAPI app, core, recon & 15 DAST scanners)
        (os.path.join(PROJECT_ROOT, 'backend', 'api'), 'backend/api'),
        (os.path.join(PROJECT_ROOT, 'backend', 'core'), 'backend/core'),
        (os.path.join(PROJECT_ROOT, 'backend', 'scanner'), 'backend/scanner'),
        (os.path.join(PROJECT_ROOT, 'backend', 'scanners'), 'backend/scanners'),
        (os.path.join(PROJECT_ROOT, 'backend', 'templates'), 'backend/templates'),
        (os.path.join(PROJECT_ROOT, 'backend', 'main.py'), 'backend'),
        (os.path.join(PROJECT_ROOT, 'backend', 'database.py'), 'backend'),
        (os.path.join(PROJECT_ROOT, 'backend', 'models.py'), 'backend'),
        (os.path.join(PROJECT_ROOT, 'backend', 'tasks.py'), 'backend'),
    ],
    hiddenimports=[
        # Uvicorn internals
        'uvicorn.logging',
        'uvicorn.loops',
        'uvicorn.loops.auto',
        'uvicorn.loops.asyncio',
        'uvicorn.protocols',
        'uvicorn.protocols.http',
        'uvicorn.protocols.http.auto',
        'uvicorn.protocols.http.h11_impl',
        'uvicorn.protocols.http.httptools_impl',
        'uvicorn.protocols.websockets',
        'uvicorn.protocols.websockets.auto',
        'uvicorn.protocols.websockets.websockets_impl',
        'uvicorn.lifespan',
        'uvicorn.lifespan.on',
        'uvicorn.lifespan.off',
        # SQLAlchemy / Database
        'aiosqlite',
        'sqlalchemy.dialects.sqlite',
        'sqlalchemy.dialects.sqlite.aiosqlite',
        # FastAPI / Starlette / Pydantic
        'starlette.responses',
        'starlette.routing',
        'starlette.middleware',
        'starlette.middleware.base',
        'starlette.middleware.cors',
        'starlette.staticfiles',
        'multipart',
        'fastapi',
        'fastapi.middleware.cors',
        'fastapi.staticfiles',
        'pydantic',
        'pydantic_settings',
        # PyWebView
        'webview',
        'clr',
        # Cryptography & Auth
        'bcrypt',
        'jwt',
        'cryptography',
        'cryptography.x509',
        'cryptography.x509.oid',
        'cryptography.hazmat.backends.openssl',
        # HTTP / Scanning / Async
        'httpx',
        'httpcore',
        'h11',
        'anyio',
        'anyio._backends._asyncio',
        'certifi',
        'aiohttp',
        'bs4',
        'nmap',
        'whois',
        'dns',
        'dns.resolver',
        # Modular Scanner Engine
        'scanners.registry',
        'core.scanner_context',
        'core.endpoint',
        'core.evidence',
        'core.finding',
        'core.verifier',
        # AI
        'google.genai',
        'google.genai.types',
        # Reporting
        'fpdf',
        'jinja2',
        # Standard library async
        'asyncio',
        'concurrent.futures',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'matplotlib',
        'numpy',
        'pandas',
        'scipy',
        'tkinter',
        'test',
        'xmlrpc',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='VulneraX',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='vulnerax.ico',
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='VulneraX',
)
