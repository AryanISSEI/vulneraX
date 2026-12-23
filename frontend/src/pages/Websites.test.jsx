import React from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import Websites from '../pages/Websites';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual('../api/client');
  return {
    ...actual,
    getScanHistory: vi.fn().mockResolvedValue({
      data: {
        scans: [
          {
            scan_id: 'live-scan-42',
            target: 'demo.example.com',
            timestamp: '2026-12-23T08:00:00+00:00',
            status: 'running',
            current_phase: 'Port Scanning',
          },
        ],
      },
    }),
    getScanStatus: vi.fn().mockResolvedValue({
      data: { status: 'running', current_phase: 'Port Scanning' },
    }),
  };
});

test('navigates Live Dashboard button to /scanner?scan=<id>', async () => {
  const user = userEvent.setup();
  render(
    <MemoryRouter initialEntries={['/websites']}>
      <Routes>
        <Route path="/websites" element={<Websites />} />
        <Route path="/scanner" element={<div>Scanner Route Loaded</div>} />
      </Routes>
    </MemoryRouter>
  );

  expect(await screen.findByText('demo.example.com')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /live dashboard/i }));
  expect(await screen.findByText('Scanner Route Loaded')).toBeInTheDocument();
});
