import React from 'react';
import '@testing-library/jest-dom';
import { cleanup } from '@testing-library/react';
import { afterEach, vi } from 'vitest';

globalThis.React = React;

// Mock HTMLCanvasElement.getContext so Three.js (CyberOrb3D) and RiskGauge run cleanly in jsdom
HTMLCanvasElement.prototype.getContext = vi.fn(() => null);

// Provide ResizeObserver stub for React Flow (@xyflow/react)
if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

// Automatically cleanup after each test
afterEach(() => {
  cleanup();
});
