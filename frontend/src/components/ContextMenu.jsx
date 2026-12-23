import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
  RefreshCw, Clipboard, ClipboardPaste, History,
  Settings, Info, Maximize, X, Scan, Shield, Activity
} from 'lucide-react';

export default function ContextMenu() {
  const [visible, setVisible] = useState(false);
  const [position, setPosition] = useState({ x: 0, y: 0 });
  const [showAbout, setShowAbout] = useState(false);
  const menuRef = useRef(null);
  const navigate = useNavigate();
  const location = useLocation();

  const handleContextMenu = useCallback((e) => {
    e.preventDefault();

    // Calculate position ensuring menu stays within viewport
    const x = Math.min(e.clientX, window.innerWidth - 240);
    const y = Math.min(e.clientY, window.innerHeight - 420);

    setPosition({ x, y });
    setVisible(true);
  }, []);

  const handleClick = useCallback(() => {
    setVisible(false);
  }, []);

  const handleKeyDown = useCallback((e) => {
    if (e.key === 'Escape') {
      setVisible(false);
      setShowAbout(false);
    }
  }, []);

  useEffect(() => {
    document.addEventListener('contextmenu', handleContextMenu);
    document.addEventListener('click', handleClick);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('contextmenu', handleContextMenu);
      document.removeEventListener('click', handleClick);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [handleContextMenu, handleClick, handleKeyDown]);

  const menuItems = [
    {
      label: 'Refresh',
      icon: RefreshCw,
      shortcut: 'F5',
      action: () => window.location.reload(),
    },
    {
      label: 'Copy',
      icon: Clipboard,
      shortcut: 'Ctrl+C',
      action: () => {
        const selection = window.getSelection()?.toString();
        if (selection) navigator.clipboard.writeText(selection);
      },
    },
    {
      label: 'Paste',
      icon: ClipboardPaste,
      shortcut: 'Ctrl+V',
      action: async () => {
        try {
          const text = await navigator.clipboard.readText();
          const el = document.activeElement;
          if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) {
            el.value += text;
            el.dispatchEvent(new Event('input', { bubbles: true }));
          }
        } catch { /* clipboard access denied */ }
      },
    },
    { type: 'separator' },
    {
      label: 'Quick Scan',
      icon: Scan,
      action: () => navigate('/scanner'),
      highlight: true,
    },
    {
      label: 'Scan History',
      icon: History,
      action: () => navigate('/database'),
    },
    {
      label: 'Active Scans',
      icon: Activity,
      action: () => navigate('/websites'),
    },
    { type: 'separator' },
    {
      label: 'Settings',
      icon: Settings,
      action: () => navigate('/settings'),
    },
    {
      label: 'About VulneraX',
      icon: Info,
      action: () => {
        setVisible(false);
        setShowAbout(true);
      },
    },
    { type: 'separator' },
    {
      label: 'Toggle Fullscreen',
      icon: Maximize,
      action: () => {
        if (window.pywebview?.api?.toggle_fullscreen) {
          window.pywebview.api.toggle_fullscreen();
        } else if (document.fullscreenElement) {
          document.exitFullscreen();
        } else {
          document.documentElement.requestFullscreen();
        }
      },
    },
    {
      label: 'Quit VulneraX',
      icon: X,
      action: () => {
        if (window.pywebview?.api?.quit_app) {
          window.pywebview.api.quit_app();
        } else {
          window.close();
        }
      },
      danger: true,
    },
  ];

  return (
    <>
      {/* Context Menu */}
      <AnimatePresence>
        {visible && (
          <motion.div
            ref={menuRef}
            initial={{ opacity: 0, scale: 0.92, y: -4 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.92, y: -4 }}
            transition={{ duration: 0.12, ease: 'easeOut' }}
            className="fixed z-[9999] min-w-[220px] rounded-xl overflow-hidden shadow-2xl"
            style={{
              left: position.x,
              top: position.y,
              backdropFilter: 'blur(24px) saturate(1.8)',
              WebkitBackdropFilter: 'blur(24px) saturate(1.8)',
              background: 'rgba(10, 10, 15, 0.88)',
              border: '1px solid rgba(255, 255, 255, 0.08)',
              boxShadow: '0 24px 64px rgba(0,0,0,0.5), 0 0 0 1px rgba(255,255,255,0.04) inset, 0 0 40px rgba(225, 29, 72, 0.06)',
            }}
          >
            {/* VulneraX Brand Header */}
            <div className="px-3 py-2 border-b border-white/5 flex items-center gap-2">
              <Shield className="h-3.5 w-3.5 text-rose-400" />
              <span className="text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300/80">VulneraX</span>
            </div>

            <div className="py-1">
              {menuItems.map((item, i) => {
                if (item.type === 'separator') {
                  return <div key={`sep-${i}`} className="my-1 mx-3 border-t border-white/5" />;
                }

                const Icon = item.icon;
                const isActive = item.action?.toString().includes(location.pathname) && location.pathname !== '/';

                return (
                  <button
                    key={item.label}
                    onClick={(e) => {
                      e.stopPropagation();
                      setVisible(false);
                      item.action();
                    }}
                    className={`
                      w-full flex items-center gap-3 px-3 py-[7px] text-[13px] font-medium
                      transition-all duration-100 group
                      ${item.danger
                        ? 'text-rose-400 hover:bg-rose-500/15 hover:text-rose-300'
                        : item.highlight
                        ? 'text-cyan-300 hover:bg-cyan-500/10 hover:text-cyan-200'
                        : 'text-neutral-300 hover:bg-white/[0.06] hover:text-white'
                      }
                      ${isActive ? 'bg-white/[0.04] text-white' : ''}
                    `}
                  >
                    <Icon className={`h-[15px] w-[15px] shrink-0 opacity-60 group-hover:opacity-100 transition-opacity ${
                      item.danger ? 'text-rose-400' : item.highlight ? 'text-cyan-400' : ''
                    }`} />
                    <span className="flex-1 text-left">{item.label}</span>
                    {item.shortcut && (
                      <span className="text-[10px] font-mono text-neutral-500 group-hover:text-neutral-400 tracking-wide">
                        {item.shortcut}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* About Modal */}
      <AnimatePresence>
        {showAbout && (
          <div
            className="fixed inset-0 z-[9999] flex items-center justify-center p-4"
            onClick={() => setShowAbout(false)}
          >
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="absolute inset-0 bg-black/60 backdrop-blur-sm"
            />
            <motion.div
              initial={{ opacity: 0, scale: 0.9, y: 20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.9, y: 20 }}
              transition={{ duration: 0.2, ease: 'easeOut' }}
              onClick={(e) => e.stopPropagation()}
              className="relative w-full max-w-sm rounded-2xl overflow-hidden"
              style={{
                background: 'rgba(10, 10, 18, 0.95)',
                border: '1px solid rgba(255, 255, 255, 0.08)',
                boxShadow: '0 32px 80px rgba(0,0,0,0.6), 0 0 80px rgba(225, 29, 72, 0.08)',
              }}
            >
              <div className="p-8 text-center">
                <div className="mx-auto w-16 h-16 rounded-2xl bg-gradient-to-br from-rose-500 to-rose-700 flex items-center justify-center mb-5 shadow-lg shadow-rose-500/20">
                  <Shield className="h-8 w-8 text-white" />
                </div>
                <h2 className="text-2xl font-bold text-white tracking-tight">VulneraX</h2>
                <p className="text-rose-300/80 text-sm font-mono mt-1">v2.3.1 — Security Scanner</p>
                <div className="mt-5 space-y-2 text-xs text-neutral-400">
                  <p>AI-Powered Web Application Security Assessment</p>
                  <p className="text-neutral-500">15 Vulnerability Scanners · 9 Scan Phases</p>
                  <p className="text-neutral-500">Built with React, FastAPI, and Gemini AI</p>
                </div>
                <div className="mt-6 pt-4 border-t border-white/5">
                  <p className="text-[10px] font-mono uppercase tracking-[0.25em] text-neutral-600">
                    © 2024-2026 VulneraX Security
                  </p>
                </div>
              </div>
              <button
                onClick={() => setShowAbout(false)}
                className="absolute top-3 right-3 p-1.5 rounded-lg text-neutral-500 hover:text-white hover:bg-white/10 transition-all"
              >
                <X className="h-4 w-4" />
              </button>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </>
  );
}
