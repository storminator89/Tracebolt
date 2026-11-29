import { APIError, request } from './api';

// These endpoints share the manager's single enrollment-store read slot.
// Its storage_busy response specifies a two-second backoff.
export async function readWindowsHealthView(path: string, signal: AbortSignal, maxResponseBytes: number, active: () => boolean): Promise<unknown> {
    try {
        return await request(path, { signal }, maxResponseBytes);
    } catch (error) {
        if (!(error instanceof APIError) || error.status !== 429 || error.code !== 'storage_busy' || signal.aborted || !active()) throw error;
        await new Promise<void>(resolve => {
            const finish = () => {
                window.clearTimeout(timer);
                signal.removeEventListener('abort', finish);
                resolve();
            };
            const timer = window.setTimeout(finish, 2000);
            signal.addEventListener('abort', finish, { once: true });
        });
        if (signal.aborted || !active()) throw error;
        return request(path, { signal }, maxResponseBytes);
    }
}
