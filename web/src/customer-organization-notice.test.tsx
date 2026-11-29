import type {} from 'vitest/jsdom';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CustomerOrganizationNotice } from './customer-organization-notice';
import { setLocale } from './i18n';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); setLocale('en', false); });
describe('customer organization disclosure, not authorization', () => {
    it.each([
        ['en', false, 'Customer records do not separate access', /grant no collection, action, API or export rights/, /separate identities, trust, state and backups/],
        ['en', true, 'Permanent assignment · no extra access', /grant no collection, action, API or export rights/, /separate identities, trust, state and backups/],
        ['de', false, 'Kundenstammdaten trennen keine Zugriffe', /keine Erfassungs-, Aktions-, API- oder Exportrechte/, /eigenen Identitäten, Vertrauensdaten, Zuständen und Backups/],
        ['de', true, 'Dauerhafte Zuordnung · keine zusätzlichen Rechte', /keine Erfassungs-, Aktions-, API- oder Exportrechte/, /eigenen Identitäten, Vertrauensdaten, Zuständen und Backups/],
    ] as const)('exposes the boundary in %s (assignment=%s) without requesting or granting anything', (locale, assignment, summary, rights, separate) => {
        setLocale(locale, false);
        const fetch = vi.fn(); vi.stubGlobal('fetch', fetch);
        const { container } = render(<CustomerOrganizationNotice assignment={assignment}/>);
        const disclosure = container.querySelector('details')!;
        expect(screen.getByText(summary)).toBeVisible();
        expect(disclosure).not.toHaveAttribute('open');
        expect(screen.getByText(rights)).not.toBeVisible();
        fireEvent.click(screen.getByText(summary));
        expect(disclosure).toHaveAttribute('open');
        for (const text of [rights, separate]) expect(screen.getByText(text)).toBeVisible();
        expect(container.querySelector('button,input,select,form,a')).toBeNull();
        expect(fetch).not.toHaveBeenCalled();
    });
});
