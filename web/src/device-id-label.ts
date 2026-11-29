/** Display only. Increase the suffix until it distinguishes the device from its peers. */
export function shortDeviceId(id: string, peers: readonly string[]): string {
    let length = Math.min(8, id.length);
    while (length < id.length && peers.some(peer => peer !== id && peer.slice(-length) === id.slice(-length))) length++;
    return length < id.length ? `…${id.slice(-length)}` : id;
}
