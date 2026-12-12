/** Display only. Increase the suffix until it distinguishes the device from its peers. */
export function shortDeviceId(id: string, peers: readonly string[]): string {
    let length = Math.min(8, id.length);
    while (length < id.length && peers.some(peer => peer !== id && peer.slice(-length) === id.slice(-length))) length++;
    return length < id.length ? `…${id.slice(-length)}` : id;
}

/** Only neighbours in reverse lexical order can share the longest suffix.
 * Build the entire directory once even when many machines share hostnames. */
export function deviceLabels(ids: readonly string[]): Map<string, string> {
    const bySuffix = [...new Set(ids)].map(id => ({ id, key: id.split('').reverse().join('') }))
        .sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
    const labels = new Map<string, string>();
    for (let i = 0; i < bySuffix.length; i++) {
        const { id } = bySuffix[i];
        labels.set(id, shortDeviceId(id, [bySuffix[i-1]?.id ?? '', bySuffix[i+1]?.id ?? '']));
    }
    return labels;
}
