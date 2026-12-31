import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { HoistLogoMark, HoistWordmark } from '../BrandLogo';

describe('BrandLogo (Hoist Panel futuristic SVG identity)', () => {
  it('renders an accessible HoistLogoMark by default and hides it when decorative', () => {
    const { rerender, container } = render(<HoistLogoMark size={40} />);
    const svg = screen.getByRole('img', { name: 'Hoist Panel' });
    expect(svg).toHaveAttribute('width', '40');
    expect(svg).toHaveAttribute('height', '40');

    rerender(<HoistLogoMark size={32} decorative />);
    expect(screen.queryByRole('img', { name: 'Hoist Panel' })).not.toBeInTheDocument();
    expect(container.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
  });

  it('generates distinct SVG gradient IDs across concurrent instances to avoid defs collisions', () => {
    const { container } = render(
      <div>
        <HoistLogoMark size={32} />
        <HoistLogoMark size={48} />
      </div>,
    );

    const gradients = Array.from(container.querySelectorAll('linearGradient, radialGradient'));
    expect(gradients.length).toBeGreaterThanOrEqual(8);

    const ids = gradients.map((el) => el.getAttribute('id'));
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('renders expanded HoistWordmark with title and subtitle, and hides copy when compact', () => {
    const { rerender } = render(<HoistWordmark />);
    expect(screen.getByText('Hoist Panel')).toBeInTheDocument();
    expect(screen.getByText('Cloud Control')).toBeInTheDocument();

    rerender(<HoistWordmark compact />);
    expect(screen.queryByText('Hoist Panel')).not.toBeInTheDocument();
    expect(screen.queryByText('Cloud Control')).not.toBeInTheDocument();
  });
});
