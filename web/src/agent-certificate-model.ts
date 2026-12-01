import type { AgentCertificate } from './types';

const warningWindow = 48 * 60 * 60 * 1000;
type ExpiryState = 'unknown' | 'current' | 'expiring' | 'expired';

function timestamp(value: unknown): value is string {
    return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value)) && Date.parse(value) > 0 && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
}

/** Use the manager's explicit check time, never lastSeen, a TTL guess, browser
 * wall time, enrollment deadlines or a successful metadata refresh as renewal. */
export function certificateExpiry(value: unknown): { state: ExpiryState; certificate: AgentCertificate | null } {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return { state: 'unknown', certificate: null };
    const item = value as Record<string, unknown>;
    if (!['checkedAt,expiresAt,source', 'checkedAt,expiresAt,renewal,source'].includes(Object.keys(item).sort().join(',')) || (item.source !== 'manual-approval' && item.source !== 'guided-enrollment') || !timestamp(item.checkedAt) || (item.expiresAt !== null && !timestamp(item.expiresAt))) return { state: 'unknown', certificate: null };
    if ('renewal' in item) {
        const r = item.renewal;
        if (!r || typeof r !== 'object' || Array.isArray(r)) return { state: 'unknown', certificate: null };
        const renewal = r as Record<string, unknown>;
        if (item.source !== 'guided-enrollment' || Object.keys(renewal).sort().join(',') !== 'authorityExpiresAt,credentialGeneration,currentNotAfter,enabled,identityGeneration,status' ||
            !['healthy', 'due', 'retrying', 'blocked', 'inconsistent', 'expired', 'revoked'].includes(String(renewal.status)) || typeof renewal.enabled !== 'boolean' ||
            typeof renewal.identityGeneration !== 'string' || !/^identity_[a-f0-9]{32}$/.test(renewal.identityGeneration) || renewal.identityGeneration === 'identity_' + '0'.repeat(32) || !Number.isSafeInteger(renewal.credentialGeneration) || Number(renewal.credentialGeneration) < 1 ||
            !timestamp(renewal.currentNotAfter) || renewal.currentNotAfter !== item.expiresAt || !timestamp(renewal.authorityExpiresAt) || Date.parse(renewal.authorityExpiresAt) < Date.parse(renewal.currentNotAfter)) return { state: 'unknown', certificate: null };
    }
    const certificate = item as unknown as AgentCertificate;
    if (certificate.expiresAt === null) return { state: 'unknown', certificate };
    const remaining = Date.parse(certificate.expiresAt) - Date.parse(certificate.checkedAt);
    return { state: remaining <= 0 ? 'expired' : remaining <= warningWindow ? 'expiring' : 'current', certificate };
}
