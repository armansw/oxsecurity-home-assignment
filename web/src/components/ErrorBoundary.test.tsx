import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ErrorBoundary } from './ErrorBoundary';

function Boom(): never {
  throw new Error('render exploded');
}

describe('ErrorBoundary', () => {
  afterEach(() => {
    delete window.__cgReport;
    vi.restoreAllMocks();
  });

  it('shows a notice instead of a blank page and reports the crash', () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined); // React logs the caught error
    const report = vi.fn();
    window.__cgReport = report;
    render(
      <ErrorBoundary>
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Something went wrong');
    expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument();
    expect(report).toHaveBeenCalledWith('render', expect.stringContaining('render exploded'));
  });

  it('renders its children when nothing fails', () => {
    render(
      <ErrorBoundary>
        <p>fine</p>
      </ErrorBoundary>,
    );
    expect(screen.getByText('fine')).toBeInTheDocument();
  });
});
