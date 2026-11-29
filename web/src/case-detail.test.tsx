import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { mutate, request } from './api';
import { CaseDetail } from './details';
import { setLocale } from './i18n';
import type { Case } from './types';

vi.mock('./api', async original => ({
    ...await original<typeof import('./api')>(),
    request: vi.fn(),
    mutate: vi.fn(),
}));
vi.mock('./ai', () => ({ AIAnalysisPanel: () => null }));

afterEach(() => { cleanup(); vi.resetAllMocks(); });

it('puts the next diagnostic check before evidence and keeps the case actions working', async () => {
    setLocale('en', false);
    const createdAt = '2026-11-05T12:00:00Z';
    const item: Case = {
        id: 'case-inventory-fixture', title: 'Service stopped', deviceId: 'fixture-device', deviceName: 'Test workstation',
        severity: 'warning', status: 'open', category: 'service', summary: 'The service reported stopped.',
        ruleId: 'fixture-rule', confidence: 'limited', createdAt, updatedAt: createdAt, evidenceIds: ['fixture-observation'],
        evidence: [{ id: 'fixture-observation', title: 'Service observation', source: 'fixture', quality: 'healthy', collectedAt: createdAt, detail: 'Fixture record', value: 'Stopped', synthetic: true }],
        runbookId: 'fixture-runbook', nextSteps: ['Review the service journal.', 'Check the previous observation.'],
        timeline: [], notes: [], synthetic: true,
    };
    vi.mocked(request).mockResolvedValue(item);
    const onChanged = vi.fn(), onDevice = vi.fn(), user = userEvent.setup();
    render(<CaseDetail id={item.id} onBack={vi.fn()} onDevice={onDevice} onChanged={onChanged}/>);
    const check = await screen.findByText('Review the service journal.');
    const evidence = screen.getByText('Service observation');
    expect(check.compareDocumentPosition(evidence) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText('Check the previous observation.')).not.toBeVisible();
    await user.click(screen.getByText('More checks'));
    expect(screen.getByText('Check the previous observation.')).toBeVisible();
    expect(mutate).not.toHaveBeenCalled();

    await user.click(screen.getByRole('button', { name: item.deviceName }));
    expect(onDevice).toHaveBeenCalledWith(item.deviceId);
    const investigating: Case = { ...item, status: 'investigating' };
    vi.mocked(mutate).mockResolvedValueOnce(investigating);
    await user.click(screen.getByRole('button', { name: 'Start investigation' }));
    expect(await screen.findByRole('button', { name: 'Resolve case' })).toBeVisible();
    expect(mutate).toHaveBeenCalledWith(`/cases/${item.id}/status`, { status: 'investigating' });

    const note = 'Reviewed the fixture event.';
    vi.mocked(mutate).mockResolvedValueOnce({ ...investigating, notes: [{ id: 'fixture-note', author: 'Operator', text: note, createdAt }] });
    await user.type(screen.getByRole('textbox', { name: 'Investigation note' }), note);
    await user.click(screen.getByRole('button', { name: 'Save note' }));
    await waitFor(() => expect(mutate).toHaveBeenLastCalledWith(`/cases/${item.id}/notes`, { text: note }));
    expect(await screen.findByText(note)).toBeVisible();
    expect(onChanged).toHaveBeenCalledTimes(2);
});
