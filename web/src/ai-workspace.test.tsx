import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { AIWorkspace } from './ai-workspace';
import { askFleet, comparePeers } from './ai-fleet';
import { mutate, request } from './api';
import { setLocale } from './i18n';
import type { Case, Device, Overview } from './types';

vi.mock('./api',async importOriginal => ({ ...await importOriginal<typeof import('./api')>(), request:vi.fn(), mutate:vi.fn() }));

const now = '2026-10-04T10:00:00Z';
const metric = { value: 70, unit:'%', quality:'healthy' as const, source:'test', collectedAt:now };
function host(id: string, value: number, patch: Partial<Device> = {}): Device {
    return { id, name:'WIN-'+id, platform:'windows', os:'Windows', site:'Berlin', group:'Lab', ip:'192.0.2.3', status:'attention',
        source:'synthetic', synthetic:true, lastSeen:now, agentVersion:'', cpu:{ ...metric,value }, memory:metric, disk:metric,
        uptime:'', tags:[], capabilities:[], evidence:[], trend:[], caseIds:[], ...patch };
}
const devices = [host('a',90),host('b',80),host('c',81,{ platform:'linux' }),host('d',92,{status:'stale'})];
const item: Case = { id:'case-test', deviceId:'a', deviceName:'WIN-a', title:'Synthetic case', severity:'critical', status:'open', category:'service',
    summary:'Example', ruleId:'fixture', confidence:'limited', createdAt:now, updatedAt:now, evidenceIds:['ev'], evidence:[], runbookId:'service', nextSteps:[], timeline:[], notes:[], synthetic:true };
const snapshot: Overview = { devices, cases:[item], activity:[], generatedAt:now, product:'Tracebolt', mode:'development',
    stats:{totalDevices:4,healthyDevices:0,attentionDevices:3,unknownDevices:1,openCases:1,criticalCases:1} };
const config = { revision:'rev', configured:true, provider:'openai-compatible', baseURL:'http://127.0.0.1:11434/v1', endpointOrigin:'http://127.0.0.1:11434', model:'fixture', keyConfigured:false, useLegacyMaxTokens:false, allowRemoteEvidence:false, storage:'memory-only', resetsOnRestart:true, busy:false, limitations:[] };
const preview = { packetSHA256:'a'.repeat(64), packet:{ case:{ id:item.id, title:item.title, synthetic:true },
    evidence:[{id:'ev',title:'Service state',source:'fixture',quality:'healthy',collectedAt:now,value:'stopped',detail:'Synthetic data',synthetic:true}] } };
function answer(focus = 'diagnosis', id = 'ev') {
    return { id:focus, schemaVersion:'tracebolt.analysis.v1', packet:preview.packet, generatedAt:now, superseded:false, rootCauseConfirmed:false, configRevision:config.revision,
        ai:{status:'completed',provenance:{model:config.model,endpointOrigin:config.endpointOrigin,packetSHA256:preview.packetSHA256,promptVersion:'tracebolt.diagnostics-prompt.v2.'+focus+'.en'},
            findings:{observedEvidenceIDs:['ev'],hypotheses:[{statement:'Unverified '+focus,evidenceIDs:[id]}],counterevidence:[],missingData:[],nextCheck:'none'}} };
}
beforeEach(() => {
    setLocale('en',false);
    vi.mocked(request).mockReset().mockImplementation(async path => path === '/ai/config' ? config : preview);
    vi.mocked(mutate).mockReset().mockResolvedValue(answer());
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });
const show = () => render(<AIWorkspace overview={snapshot} loading={false} onRefresh={vi.fn()}/>);
async function review(name = 'Diagnosis') {
    fireEvent.click(await screen.findByRole('button',{name}));
    await screen.findByRole('dialog');
}
const send = () => fireEvent.click(screen.getByText('Send now'));

it.each([
    ['Welche Windows-Geräte haben über 80 % CPU?', ['a']],
    ['Which devices have at least 80% CPU?', ['a','c','b']],
    ['CPU unter 80,5 %', ['b']],
    ['Linux Berlin', ['c']],
    ['CPU < 0%', []],
    ['Datenlücken', ['d']],
    ['Offene Fälle', ['a']],
    ['192.0.2.3 CPU >= 90', ['a']],
] as const)('evaluates %s locally', (q,ids) => {
    expect(askFleet(devices,[item],q).rows.map(d => d.id)).toEqual(ids);
});
it.each(['CPU > 110%', 'RAM >', 'RAM and CPU < 50%', 'over 80%', 'CPU > -10%'])('rejects ambiguous limits %s', q => {
    expect(askFleet(devices,[],q).invalid).toBe(true);
});
it('excludes missing, denied, stale and impossible measurements and keeps peer cohorts separate', () => {
    const bad = ['denied','unknown','stale'].map(quality => host(quality,90,{cpu:{...metric,quality:quality as Device['cpu']['quality']}}));
    bad.push(host('wrong',120),host('zero',0,{cpu:{...metric,collectedAt:'0001-01-01T00:00:00Z'}}),host('bytes',0,{cpu:{...metric,unit:'B'}}));
    expect(askFleet(bad,[],'CPU').rows).toEqual([]);
    expect(askFleet(bad,[],'CPU denied').rows.map(d => d.id)).toEqual(['denied']);
    expect(comparePeers(devices[0],devices)).toEqual([]);
    const peers = [...devices,host('e',10),host('f',20),host('g',60),host('demo',95,{synthetic:false,source:'lan'}), ...bad];
    expect(comparePeers(devices[0],peers)[0]).toMatchObject({key:'cpu',count:4,median:40,delta:50});
});
it('opens an exact packet locally, cancels and never sends the search or preview text', async () => {
    show();
    fireEvent.change(screen.getByRole('searchbox'),{target:{value:'Berlin CPU > 89%'}});
    await review();
    expect(screen.getByText('Synthetic data')).toBeVisible();
    expect(screen.getByText(config.baseURL)).toBeVisible();
    fireEvent.click(screen.getByText('Cancel'));
    expect(mutate).not.toHaveBeenCalled();
    expect(vi.mocked(request).mock.calls.every(([p]) => ['/ai/config','/cases/case-test/analysis-preview'].includes(p))).toBe(true);
});
it('compares separately confirmed, cited answers and clears them on case change', async () => {
    show(); await review(); send();
    expect(await screen.findByText('Unverified diagnosis')).toBeVisible();
    expect(mutate).toHaveBeenCalledWith('/cases/case-test/analyze-focused',{focus:'diagnosis',language:'en',configRevision:'rev',packetSHA256:preview.packetSHA256},expect.any(AbortSignal));
    vi.mocked(mutate).mockResolvedValueOnce(answer('challenge'));
    await review('Second opinion'); expect(mutate).toHaveBeenCalledTimes(1); send();
    expect(await screen.findByText('Unverified challenge')).toBeVisible();
    expect(screen.getByText('Unverified diagnosis')).toBeVisible();
    fireEvent.click(screen.getAllByText(/Evidence · 1/)[0]);
    expect(screen.getAllByText('Synthetic data')[0]).toBeVisible();
    fireEvent.click(screen.getByText('WIN-b'));
    expect(screen.queryByText('Unverified diagnosis')).toBeNull();
});
it.each([answer('gaps'),answer('diagnosis','foreign'),{...answer(),superseded:true},{...answer(),rootCauseConfirmed:true},
    {...answer(),packet:{...preview.packet,evidence:[]}}])('rejects unbound or superseded answers', async value => {
    vi.mocked(mutate).mockResolvedValueOnce(value);
    show(); await review(); send();
    expect(await screen.findByRole('alert')).toBeVisible();
    expect(screen.queryByText(/Unverified/)).toBeNull();
});
it('discards a late reply on navigation and requests cancellation', async () => {
    let finish!: (value: unknown) => void;
    vi.mocked(mutate).mockImplementationOnce(() => new Promise(resolve => { finish=resolve; }));
    show(); await review(); send();
    const signal = vi.mocked(mutate).mock.calls[0][2];
    act(() => window.dispatchEvent(new Event('hashchange')));
    await waitFor(() => expect(signal?.aborted).toBe(true));
    await act(async () => finish(answer()));
    expect(screen.queryByText('Unverified diagnosis')).toBeNull();
});
