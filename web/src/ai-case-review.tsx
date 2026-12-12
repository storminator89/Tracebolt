import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Check, ChevronRight, Send, Sparkles, X } from 'lucide-react';
import { createPortal } from 'react-dom';
import { APIError, mutate, request } from './api';
import { useAIConfig } from './ai';
import { endpointInfo } from './ai-types';
import type { AIConfig, AnalysisResult, Claim } from './ai-types';
import { Dialog } from './components';
import { t, useLocale } from './i18n';
import type { Case, Evidence } from './types';
import { fullDate, qualityLabels } from './utils';

const modes = ['diagnosis', 'challenge', 'gaps'] as const;
type Mode = typeof modes[number];
type Snapshot = { packet: AnalysisResult['packet']; packetSHA256: string };
type Review = Snapshot & { config: AIConfig; focus: Mode; language: 'de' | 'en' };
type Reading = { review: Review; result: AnalysisResult };

function sameDestination(config: AIConfig | null, expected: AIConfig) {
    return config?.configured && config.revision === expected.revision && config.baseURL === expected.baseURL
        && config.model === expected.model && config.endpointOrigin === expected.endpointOrigin;
}

function matches(result: AnalysisResult, review: Review) {
    const { config, packet, packetSHA256, focus, language } = review;
    const source = result.ai?.provenance, findings = result.ai?.findings;
    if (result.schemaVersion !== 'tracebolt.analysis.v1' || result.superseded !== false || result.rootCauseConfirmed !== false
        || result.configRevision !== config.revision || JSON.stringify(result.packet) !== JSON.stringify(packet)
        || source?.packetSHA256 !== packetSHA256 || source.endpointOrigin !== config.endpointOrigin || source.model !== config.model
        || source.promptVersion !== `tracebolt.diagnostics-prompt.v2.${focus}.${language}` || !findings) return false;
    const ids = new Set(packet.evidence.map(e => e.id));
    const cited = new Set(findings.observedEvidenceIDs);
    return Array.isArray(findings.observedEvidenceIDs) && findings.observedEvidenceIDs.every(id => ids.has(id))
        && [findings.hypotheses, findings.counterevidence].every(group => Array.isArray(group) && group.every(c =>
            typeof c.statement === 'string' && Array.isArray(c.evidenceIDs) && c.evidenceIDs.length && c.evidenceIDs.every((id: string) => cited.has(id))))
        && Array.isArray(findings.missingData) && findings.missingData.every(m => typeof m === 'string')
        && ['none','storage','network','service'].includes(findings.nextCheck);
}

function EvidenceRow({ item }: { item: Evidence }) {
    return <div className="assist-proof"><strong>{item.title} · {item.value}</strong>
        <span>{item.source} · {qualityLabels[item.quality]} · {fullDate(item.collectedAt)}{item.synthetic && ' · Demo'}</span>
        {item.detail && <p>{item.detail}</p>}</div>;
}

function Answer({ reading, title }: { reading: Reading; title: string }) {
    const [locale] = useLocale(), de = locale === 'de';
    const { result, review } = reading;
    const f = result.ai.findings!;
    const claims = (heading: string, rows: Claim[]) => rows.length > 0 && <>
        <h4>{heading}</h4>
        {rows.map((row,i) => <div key={i}><p>{row.statement}</p>
            <details><summary>{de ? 'Belege' : 'Evidence'} · {row.evidenceIDs.length}</summary>
                {row.evidenceIDs.map(id => <EvidenceRow key={id} item={review.packet.evidence.find(e => e.id === id)!}/>)}
            </details></div>)}
    </>;
    return <article className="assist-answer">
        <h3>{title}</h3>
        {claims(de ? 'Hypothesen' : 'Hypotheses', f.hypotheses)}
        {claims(de ? 'Gegenbelege' : 'Counterevidence', f.counterevidence)}
        {!!f.missingData.length && <><h4>{de ? 'Offen' : 'Missing'}</h4>{f.missingData.map((m,i) => <p key={i}>{m}</p>)}</>}
        {f.nextCheck !== 'none' && <details><summary>{de ? 'Prüfvorschlag' : 'Suggested check'} · {f.nextCheck}</summary>
            <ol>{result.ai.nextSteps.map((step,i) => <li key={i}>{step}</li>)}</ol></details>}
        <details><summary>{review.config.model} · {fullDate(result.generatedAt)}</summary>
            <span>{review.config.endpointOrigin} · {result.ai.provenance.promptVersion}</span><code>{review.packetSHA256}</code>
        </details>
    </article>;
}

export function CaseReview({ item }: { item: Case }) {
    const [language] = useLocale(), de = language === 'de';
    const labels = de ? { diagnosis: 'Diagnose', challenge: 'Gegenprüfung', gaps: 'Datenlücken' }
        : { diagnosis: 'Diagnosis', challenge: 'Second opinion', gaps: 'Data gaps' };
    const { config, refresh, loading, error } = useAIConfig();
    const [review, setReview] = useState<Review | null>(null);
    const [answers, setAnswers] = useState<Reading[]>([]);
    const [pending, setPending] = useState<Mode | null>(null);
    const [failure, setFailure] = useState('');
    const operation = useRef<AbortController | null>(null);
    useEffect(() => {
        const clear = () => {
            operation.current?.abort();
            operation.current = null;
            setReview(null);
            setPending(null);
            setAnswers([]);
        };
        const visibility = () => { if (document.hidden) clear(); };
        document.addEventListener('visibilitychange', visibility);
        window.addEventListener('pagehide', clear);
        window.addEventListener('hashchange', clear);
        return () => {
            operation.current?.abort();
            document.removeEventListener('visibilitychange', visibility);
            window.removeEventListener('pagehide', clear);
            window.removeEventListener('hashchange', clear);
        };
    }, []);
    const base = `/cases/${encodeURIComponent(item.id)}`;
    const changed = de ? 'Stand geändert. Erneut prüfen.' : 'Snapshot changed. Review again.';
    const run = async (focus: Mode, approved?: Review) => {
        if (operation.current || document.hidden) return;
        const controller = new AbortController();
        operation.current = controller;
        const { signal } = controller;
        setPending(focus);
        setFailure('');
        setReview(null);
        try {
            if (!approved) {
                const current = await refresh();
                if (signal.aborted) return;
                if (!current?.configured) { setAnswers([]); return; }
                const endpoint = endpointInfo(current.baseURL);
                if (!endpoint.valid || endpoint.origin !== current.endpointOrigin || !current.model
                    || !endpoint.local && !current.allowRemoteEvidence || endpoint.lan !== !!current.lanMode) throw new Error();
                if (current.busy) { setFailure(t('Andere Analyse läuft')); return; }
                const snapshot = await request<Snapshot>(base+'/analysis-preview', { signal });
                if (signal.aborted) return;
                if (snapshot.packet.case.id !== item.id || snapshot.packet.case.synthetic !== item.synthetic
                    || !Array.isArray(snapshot.packet.evidence) || !/^[a-f0-9]{64}$/.test(snapshot.packetSHA256)) throw new Error();
                setAnswers(old => old.filter(a => sameDestination(current,a.review.config) && snapshot.packetSHA256 === a.review.packetSHA256));
                setReview({ ...snapshot, config: current, focus, language });
                return;
            }
            const result = await mutate<AnalysisResult>(base+'/analyze-focused', {
                configRevision: approved.config.revision, packetSHA256: approved.packetSHA256, focus, language: approved.language,
            }, signal);
            if (signal.aborted) return;
            const current = await refresh();
            if (signal.aborted) return;
            if (!sameDestination(current,approved.config) || result.superseded) {
                setAnswers([]); setFailure(changed); return;
            }
            if (result.ai?.status !== 'completed' || !matches(result,approved)) {
                setFailure(result.ai?.status === 'timeout' ? t('Zeitlimit erreicht') : t('Antwort nicht verwendbar'));
                return;
            }
            setAnswers(old => [...old.filter(a => a.review.focus !== focus), { review: approved, result }]);
        } catch (err) {
            if (signal.aborted) return;
            if (err instanceof APIError && err.status === 409) {
                setAnswers([]); setFailure(changed);
            } else setFailure(err instanceof APIError && [403,422].includes(err.status ?? 0)
                ? (de ? 'Belege nicht freigegeben.' : 'Evidence not approved.') : t('Anbieterantwort nicht verfügbar'));
        } finally {
            if (operation.current === controller) { operation.current = null; setPending(null); }
        }
    };
    return <section className="assist-review">
        <div className="assist-line"><strong><Sparkles size={16}/> {de ? 'Fallanalyse' : 'Case analysis'}</strong>
            <a href={'#/cases/'+encodeURIComponent(item.id)}>{de ? 'Fall' : 'Case'} <ArrowUpRight size={14}/></a></div>
        <h3>{item.title}</h3>
        {item.status === 'resolved' && <small>{de ? 'Abgeschlossen' : 'Resolved'} · {fullDate(item.updatedAt)}</small>}
        <details className="assist-baseline">
            <summary>{de ? 'Regelbefund' : 'Rule finding'}</summary>
            <small>{item.ruleId}</small>
            <p>{item.summary}</p>
            {item.evidence?.filter(e => item.evidenceIds?.includes(e.id)).map(e => <EvidenceRow item={e} key={e.id}/>)}
            {!!item.nextSteps?.length && <ol>{item.nextSteps.map((step,i) => <li key={i}>{step}</li>)}</ol>}
        </details>
        {error ? <button className="button small" onClick={() => void refresh()}>{t('Erneut versuchen')}</button>
            : !config?.configured && !loading ? <a className="button" href="#/settings/ai">{de ? 'Modell einrichten' : 'Set up model'} <ChevronRight size={14}/></a>
            : <div className="assist-options">{modes.map(mode => <button className="button small" key={mode}
                disabled={!config || !!pending || loading} onClick={() => void run(mode)}>
                {answers.some(a => a.review.focus === mode) && <Check size={14}/>}{labels[mode]}</button>)}</div>}
        {pending && <button className="text-button" onClick={() => { operation.current?.abort(); operation.current = null; setPending(null); }}>
            {labels[pending]} … {de ? 'Abbrechen' : 'Cancel'}</button>}
        {failure && <p role="alert">{failure}</p>}
        {!!answers.length && <><div className="assist-line"><small>{de ? 'KI-Vorschläge · unbestätigt' : 'AI suggestions · unverified'}</small>
            <button className="icon-button" aria-label={de ? 'Antworten verwerfen' : 'Discard answers'} onClick={() => setAnswers([])}><X size={15}/></button></div>
            <div className="assist-answers">{answers.map(a => <Answer key={a.result.id} reading={a} title={labels[a.review.focus]}/>)}</div></>}
        {review && createPortal(<Dialog className="ai-confirm-dialog assist-modal" title={labels[review.focus]} onClose={() => setReview(null)}>
            <div className="assist-confirm">
                <h2>{labels[review.focus]}</h2>
                <strong>{review.config.model}</strong><code>{review.config.baseURL}</code>
                <p>{review.packet.case.synthetic && 'Demo · '}{review.packet.case.title}</p>
                <small>{de ? 'Fallmetadaten, Belege und Datenlücken' : 'Case metadata, evidence and gaps'}</small>
                <p>{review.packet.case.summary}</p>
                <div className="assist-sources">{review.packet.evidence.map(e => <EvidenceRow item={e} key={e.id}/>)}
                    <details><summary>{de ? 'Vollständiges Paket' : 'Full packet'} · JSON</summary><pre>{JSON.stringify(review.packet,null,2)}</pre></details>
                </div>
                <p>{de ? 'Diese Falldaten einmalig an den Anbieter senden?' : 'Send this case data to the provider once?'}</p>
                <div className="assist-options"><button className="button" onClick={() => setReview(null)}>{de ? 'Abbrechen' : 'Cancel'}</button>
                    <button className="button primary" onClick={() => void run(review.focus,review)}><Send size={14}/>{de ? 'Jetzt senden' : 'Send now'}</button></div>
            </div>
        </Dialog>, document.body)}
    </section>;
}
