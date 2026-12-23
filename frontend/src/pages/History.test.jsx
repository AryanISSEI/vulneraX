import React from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import History from '../pages/History';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual('../api/client');
  return {
    ...actual,
    getScanHistory: vi.fn().mockResolvedValue({
      data: {
        scans: [
          {
            scan_id: 'scan-123',
            target: 'example.com',
            timestamp: '2026-12-23T08:00:00+00:00',
            status: 'completed',
            risk_score: 72,
          },
        ],
      },
    }),
    getScanResults: vi.fn().mockResolvedValue({
      data: {
        scan_id: 'scan-123',
        target: 'example.com',
        status: 'completed',
        risk_score: { overall: 72, high_count: 1 },
        headers: [
          { name: 'Content-Security-Policy', present: false, severity: 'high' },
        ],
        ssl: { tls_version: 'TLSv1.3', issues: ['Certificate expires in 10 days'] },
        vulnerabilities: [
          {
            name: 'Reflected XSS',
            category: 'xss',
            severity: 'high',
            url: 'https://example.com/search?q=test',
            description: 'Reflected input detected.',
            recommendation: 'Encode untrusted output.',
          },
        ],
      },
    }),
  };
});

test('opens AI Report modal using canonical ScanResult schema', async () => {
  const user = userEvent.setup();
  render(
    <MemoryRouter>
      <History />
    </MemoryRouter>
  );

  expect(await screen.findByText('example.com')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /ai report/i }));

  expect(await screen.findByText('Reflected XSS')).toBeInTheDocument();
  expect(screen.getByText('High Severity')).toBeInTheDocument();
  expect(screen.getByText('Risk Score: 72/100')).toBeInTheDocument();
  expect(screen.getByText(/Missing HTTP security headers \(Content-Security-Policy\)/)).toBeInTheDocument();
  expect(screen.getByText(/Certificate expires in 10 days/)).toBeInTheDocument();
});
