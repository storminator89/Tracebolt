import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { DeviceFinder, finderDestination } from './device-finder';
import { deviceLabels, shortDeviceId } from './device-id-label';
import { setLocale } from './i18n';
import { windowsCapacityDevice } from './windows-capacity-fixture';
import type { Device } from './types';

const machine = (id: string, platform: Device['platform'] = 'windows') => ({
    ...windowsCapacityDevice(), id, platform, os: platform, name: id, tags: [], status: 'unknown', synthetic: false, source:'lan',
} satisfies Device);

beforeEach(() => {
    window.history.replaceState({}, '', '/#/devices');
    setLocale('de', false);
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it('opens only the requested Windows log route and reads no events', async () => {
    const onClose = vi.fn(), fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    const devices = [machine('GERAET-01'), machine('GERAET-02'), machine('MAC-STUDIO', 'macos')];
    render(<DeviceFinder devices={devices} identities={new Map()} lan onClose={onClose}/>);
    const input = screen.getByRole('combobox', { name: 'Gerät finden' });
    expect(input).toHaveFocus();
    fireEvent.change(screen.getByLabelText('Direkt öffnen'), { target: { value: 'logs' } });
    expect(within(screen.getByRole('listbox')).getAllByRole('option')).toHaveLength(2);
    await userEvent.keyboard('geraet{ArrowDown}');
    expect(input).toHaveAttribute('aria-activedescendant', 'finder-row-1');
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(onClose).toHaveBeenCalled();
    expect(window.location.hash).toBe('#/devices/GERAET-02/logs');
    expect(fetch).not.toHaveBeenCalled();
});
it('keeps pages navigable and resets the selection when narrowing the query', async () => {
    const devices = Array.from({length: 19}, (_, i) => machine('device-' + String(i).padStart(2, '0')));
    render(<DeviceFinder devices={devices} identities={new Map()} lan onClose={() => {}}/>);
    const input = screen.getByRole('combobox', {name:'Gerät finden'});
    await userEvent.keyboard('{PageDown}{PageDown}');
    expect(input).toHaveAttribute('aria-activedescendant', 'finder-row-16');
    expect(screen.getByRole('status')).toHaveTextContent('17–19 von 19');
    await userEvent.keyboard('device-06');
    expect(input).toHaveAttribute('aria-activedescendant', 'finder-row-0');
    await userEvent.keyboard('xyz{Enter}');
    expect(input).not.toHaveAttribute('aria-activedescendant');
    expect(window.location.hash).toBe('#/devices');
    expect(screen.getByRole('status')).toHaveTextContent('Keine passenden Geräte');
});
it('respects platform, LAN mode and synthetic devices', () => {
    const win = machine('win'), linux = machine('linux', 'linux'), mac = machine('mac','macos');
    expect(finderDestination(win,'software',true)).toEqual({tab:'inventory',section:'software'});
    expect(finderDestination(linux,'software',true)).toEqual({tab:'inventory',section:'packages'});
    expect(finderDestination(linux,'storage',true)).toEqual({tab:'inventory',section:'volumes'});
    expect(finderDestination(mac,'processes',true)).toEqual({tab:'inventory',section:'processes'});
    expect(finderDestination(mac,'logs',true)).toBeNull();
    expect(finderDestination(win,'logs',false)).toBeNull();
    expect(finderDestination({...win, synthetic:true},'updates',true)).toBeNull();
});
it('resolves even long shared device suffixes exactly like the single-device label', () => {
    const peers = ['12345678', 'x12345678', 'z12345678', 'x12345678','xyz','same',...Array.from({ length: 256 }, (_, i) => 'agent_' + i + 'a'.repeat(30))];
    for (const [id,label] of deviceLabels(peers)) expect(label).toBe(shortDeviceId(id, peers));
});
