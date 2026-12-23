import React from 'react';
import { render, screen } from '@testing-library/react';
import AttackGraph from './AttackGraph';

test('renders unique nodes for target, headers, ssl, ports, and vulnerabilities', () => {
  const scanResult = {
    target: 'example.com',
    headers: [
      { name: 'Strict-Transport-Security', present: true, severity: 'info' },
      { name: 'Content-Security-Policy', present: false, severity: 'high' },
    ],
    ssl: { tls_version: 'TLSv1.3', days_remaining: 90, issues: [] },
    ports: [{ port: 443, service: 'HTTPS', state: 'open' }],
    vulnerabilities: [
      { name: 'Reflected XSS', severity: 'high', description: 'Reflected payload' },
      { name: 'Open Redirect', severity: 'medium', description: 'Unvalidated redirect' },
    ],
  };

  render(<AttackGraph scanResult={scanResult} />);

  expect(screen.getByText('example.com')).toBeInTheDocument();
  expect(screen.getByText('1 present')).toBeInTheDocument();
  expect(screen.getByText('1 missing')).toBeInTheDocument();
  expect(screen.getByText('TLSv1.3')).toBeInTheDocument();
  expect(screen.getByText('Port 443')).toBeInTheDocument();
  expect(screen.getAllByText('Reflected XSS')).toHaveLength(1);
  expect(screen.getAllByText('Open Redirect')).toHaveLength(1);
});
