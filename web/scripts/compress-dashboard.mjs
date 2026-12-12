// Only immutable, public Vite output. Never include API responses, HTML or
// anything outside the build. Keep each original for identity and Range reads.
import { gzipSync } from 'node:zlib';
import { readFile, readdir, writeFile } from 'node:fs/promises';

const assets = new URL('../dist/assets/', import.meta.url);
for (const file of await readdir(assets, { withFileTypes: true })) {
    if (!file.isFile() || !/^[\w.-]+-[\w-]{8}\.(css|js)$/.test(file.name)) continue;
    const bytes = await readFile(new URL(file.name, assets));
    if (bytes.length < 1024) continue;
    const compressed = gzipSync(bytes, { level: 9 });
    if (compressed.length < bytes.length) await writeFile(new URL(file.name + '.gz', assets), compressed);
}
