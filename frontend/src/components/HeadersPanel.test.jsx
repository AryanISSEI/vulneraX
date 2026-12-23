import React from 'react';
import { render, screen } from '@testing-library/react';
import HeadersPanel from './HeadersPanel';

test('renders present, weak, and missing security headers accurately', () => {
  const headers = [
    { name: 'Strict-Transport-Security', present: true, value: 'max-age=31536000', severity: 'info' },
    { name: 'Content-Security-Policy', present: true, value: "default-src 'unsafe-inline'", severity: 'medium' },
    { name: 'X-Frame-Options', present: false, value: '', severity: 'medium' },
  ];

  render(<HeadersPanel headers={headers} />);

  expect(screen.getByText('Strict-Transport-Security')).toBeInTheDocument();
  expect(screen.getByText('Present')).toBeInTheDocument();
  expect(screen.getByText('Weak')).toBeInTheDocument();
  expect(screen.getByText('Missing')).toBeInTheDocument();
  expect(screen.getByText(/2 present · 1 weak · 1 missing/i)).toBeInTheDocument();
});
