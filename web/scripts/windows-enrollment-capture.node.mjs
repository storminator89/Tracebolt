/** Inert contracts only: no browser, host action, listener or external request. */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { crc32, deflateSync } from 'node:zlib';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { assertPublicSafe, capturePublicPNG, capture, captureMatrix, compile, prepareSyntheticCaptureClock, compilerConfiguration, disclosure, fontWeights, origin, routeFixture, routeState, viewports } from './capture-windows-enrollment.mjs';
import { boundedRegular, diagnostic, publicSafeFailures, stages, requireHosted, validateDialogPNG, visibilityControlCases, visibilityControlPhases, visibilityControlStage } from './windows-enrollment-contract.mjs';
import { approvedBody, creation, csrf, invitation, now, secret } from './windows-enrollment-fixtures.mjs';
import { controlHTML, controlRoute, controlURL, runVisibilityControls, measureVisibilityControl, controlRangeExpectations, hiddenControlCases, acceptedControlCases, controlFailure } from './windows-enrollment-visibility-controls.mjs';
import { successfulReport, validateCaptureRow, validateEvidence, validateMetadata } from './check-windows-enrollment-evidence.mjs';
import { collectVisibilityDiagnostic, geometryDiagnosticBudgetMs, measureControlGeometry, registerVisibilityDiagnosticSignal, runVisibilityControls as diagnosticControls, validateVisibilityDiagnostic, visibilityDiagnosticFor } from './windows-enrollment-visibility-diagnostics.mjs';
import './windows-enrollment-capture-guard.node.mjs';
const compiled = await compile(), sourceSha = 'a'.repeat(40);
const requestId = `request_${'5'.repeat(32)}`, rawBody = approvedBody(requestId);
const headers = { 'x-csrf-token': csrf, 'content-type': 'application/json', origin };
function harness() {
 const state = routeState(), handler = routeFixture(compiled, state);
 const request = async (method, target, raw = null, requestHeaders = {}) => {
  let response, aborted = false;
  await handler({ request: () => ({ method: () => method, url: () => target.startsWith('https:') ? target : origin + target, postData: () => raw, headers: () => requestHeaders }), fulfill: value => { response = value; }, abort: () => { aborted = true; } });
  return { response, aborted };
 };
 return { state, request, session: () => request('GET', '/api/session'), create: (body = rawBody, h = headers) => request('POST', '/api/windows/enrollment/invitations', body, h) };
}
const chunk = (type, data) => { const bytes = Buffer.alloc(data.length + 12); bytes.writeUInt32BE(data.length); bytes.write(type, 4, 'latin1'); data.copy(bytes, 8); bytes.writeUInt32BE(crc32(bytes.subarray(4, -4)), bytes.length - 4); return bytes; };
function fixturePNG(row, channels = 3) {
 const width = Math.min(620, row.width - 40), height = row.height - 40, header = Buffer.alloc(13);
 header.writeUInt32BE(width); header.writeUInt32BE(height, 4); header[8] = 8; header[9] = channels === 4 ? 6 : 2;
 return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', header), chunk('IDAT', deflateSync(Buffer.alloc((width * channels + 1) * height))), chunk('IEND', Buffer.alloc(0))]);
}
const captureRow = (index, bytes = fixturePNG(captureMatrix[index])) => ({ ...captureMatrix[index], synthetic: true, publicSafe: true, fullPage: false, captureScope: 'production-dialog', imageWidth: bytes.readUInt32BE(16), imageHeight: bytes.readUInt32BE(20), sha256: createHash('sha256').update(bytes).digest('hex'), sourceDigest: compiled.sourceDigest, syntheticCreates: 1, csrfReads: 1, productionFontsLoaded: true });
const manifest = () => ({ sourceSha, sourceInputs: compiled.sourceInputs, dependencyInputs: compiled.dependencyInputs, sourceDigest: compiled.sourceDigest, captures: captureMatrix.map((_, index) => captureRow(index)), visibilityControls: { contexts: 1, cases: visibilityControlCases.length, passed: true, closedBodyRange: 'positive', closedBodyBox: 'positive', screenshots: 0, syntheticDocumentRequests: 1, requestsToRealAPI: 0, actualMutationRequests: 0 }, disclosure, browserExecuted: true, appMounted: false, nativeAcceptance: false, actualMutationRequests: 0, requestsToRealAPI: 0 });

test('eight unique instruction/release images in exactly four EN/DE desktop/mobile contexts', () => {
 assert.deepEqual(viewports, ['en', 'de'].flatMap(locale => [1440, 390].map(width => ({ locale, width, height: width === 390 ? 844 : 1100 }))));
 assert.equal(captureMatrix.length, 8); assert.equal(new Set(captureMatrix.map(row => row.file)).size, 8);
 assert.deepEqual(captureMatrix.map(row => row.scene), ['instructions', 'release', 'instructions', 'release', 'instructions', 'release', 'instructions', 'release']);
 assert.equal(new URL(origin).hostname, 'windows-enrollment.invalid');
});
test('invented Windows DTOs validate under the production bounded-inventory contract', () => {
 const created = creation(origin); assert(compiled.data.validSnapshot(created.snapshot));
 assert.equal(created.snapshot.binding.collectionProfile, 'windows-inventory-v1'); assert.equal(created.bootstrap.profile, 'tls'); assert.equal(secret.length, 43);
 assert.deepEqual(compiled.data.publicBootstrap(created.bootstrap, created.snapshot, secret), created.bootstrap);
 assert.equal(compiled.data.publicBootstrap({ ...created.bootstrap, invitationSecret: secret }, created.snapshot, secret), null);
});
test('initial Linux and selected Windows status remain isolated and read-only', async () => {
 const h = harness();
 for (const [route, platform] of [['/api/enrollment', 'linux'], ['/api/windows/enrollment', 'windows']]) {
  const { response, aborted } = await h.request('GET', route); assert.equal(aborted, false);
  const value = JSON.parse(response.body); assert.deepEqual(value.platforms, [platform]); assert.equal(value.items.length, 0); assert(compiled.data.validEnrollmentList(value, platform));
 }
 assert.equal(h.state.syntheticCreates, 0);
});
test('exact production POST bytes and one prior CSRF read create only one inert invitation', async () => {
 const h = harness(); await h.session(); const first = await h.create();
 assert.equal(first.aborted, false); const expected = creation(origin); expected.snapshot.createRequestID = requestId; assert.deepEqual(JSON.parse(first.response.body), expected);
 const list = JSON.parse((await h.request('GET', '/api/windows/enrollment')).response.body);
 assert.equal(list.items.length, 1); assert.equal(list.items[0].invitationID, invitation);
 assert.equal((await h.create()).aborted, true); assert.equal(h.state.syntheticCreates, 1); assert.equal(h.state.csrfReads, 1);
});
test('missing, duplicated or wrong CSRF preflight cannot create an invitation', async () => {
 for (const count of [0, 2]) { const h = harness(); for (let n = 0; n < count; n++) await h.session(); assert.equal((await h.create()).aborted, true); assert.equal(h.state.syntheticCreates, 0); }
 for (const bad of [{ ...headers, 'x-csrf-token': '' }, { ...headers, 'x-csrf-token': 'wrong' }, { ...headers, origin: 'https://other.invalid' }, { ...headers, 'content-type': 'text/plain' }, { ...headers, cookie: 'invented' }, { ...headers, authorization: 'invented' }]) {
  const h = harness(); await h.session(); assert.equal((await h.create(rawBody, bad)).aborted, true); assert.equal(h.state.syntheticCreates, 0);
 }
});
test('different consent, profile, platform, shape or raw byte ordering is rejected', async () => {
 const original = JSON.parse(rawBody);
 const invalid = [null, [], {}, { ...original, platform: 'linux' }, { ...original, collectionAcknowledged: false }, { ...original, insecureHTTPAcknowledged: true }, { ...original, collectionProfile: 'windows-read-admin' }, { ...original, requestId: 'wrong' }, { ...original, invitationSecret: secret }];
 const raws = [...invalid.map(value => JSON.stringify(value)), rawBody + ' ', rawBody.replace('"platform":"windows"', '"platform":"linux","platform":"windows"'), JSON.stringify({ platform: 'windows', requestId, collectionAcknowledged: true, insecureHTTPAcknowledged: false }), '{'];
 for (const raw of raws) { const h = harness(); await h.session(); assert.equal((await h.create(raw)).aborted, true); assert.equal(h.state.syntheticCreates, 0); }
});
test('approval, termination, foreign origins, query-bearing and unknown routes are blocked', async () => {
 for (const [method, target, raw] of [['POST', `/api/windows/enrollment/${invitation}/approve`, '{}'], ['POST', `/api/windows/enrollment/${invitation}/terminate`, '{}'], ['POST', '/api/enrollment/invitations', rawBody], ['GET', 'https://outside.invalid/', null], ['GET', '/api/windows/enrollment?token=unsafe', null], ['GET', '/api/macos/enrollment', null], ['PUT', '/api/windows/enrollment/invitations', rawBody], ['GET', '/api/windows/enrollment', '{}']]) {
  const h = harness(); assert.equal((await h.request(method, target, raw, headers)).aborted, true); assert.equal(h.state.syntheticCreates, 0);
 }
});
test('only bundled in-memory assets are served and no request is forwarded', async () => {
 const h = harness(); for (const asset of ['/', '/app.js', '/app.css']) assert.equal((await h.request('GET', asset)).aborted, false);
 assert.equal((await h.request('GET', '/missing.js')).aborted, true);
 const source = await readFile(new URL('./capture-windows-enrollment.mjs', import.meta.url), 'utf8');
 assert.doesNotMatch(source, /route\.(?:continue|fetch)\(|\bfetch\(|\bspawn\(|ignoreHTTPSErrors|CHROMIUM_PATH|executablePath/);
});
test('browser entry refuses execution outside hosted CI before touching a browser', async () => {
 const oldActions = process.env.GITHUB_ACTIONS, oldRunner = process.env.RUNNER_ENVIRONMENT;
 try { delete process.env.GITHUB_ACTIONS; delete process.env.RUNNER_ENVIRONMENT; assert.throws(() => requireHosted(), /Hosted CI only/); await assert.rejects(() => capture({ browser: null, expect: null, output: '/unused' }), /Hosted CI only/); await assert.rejects(() => runVisibilityControls({ browser: null, expect: null, assertPublicSafe: null }), /Hosted CI only/); }
 finally { if (oldActions === undefined) delete process.env.GITHUB_ACTIONS; else process.env.GITHUB_ACTIONS = oldActions; if (oldRunner === undefined) delete process.env.RUNNER_ENVIRONMENT; else process.env.RUNNER_ENVIRONMENT = oldRunner; }
});
test('diagnostics admit only closed stage and matrix metadata, never raw values', () => {
 for (const [index, row] of captureMatrix.entries()) for (const stage of stages) assert.deepEqual(diagnostic(stage, index), { stage, scene: row.scene, locale: row.locale, width: row.width });
 for (const value of ['secret', invitation, origin, {}, null]) assert.throws(() => diagnostic(value));
 for (const value of [-1, 8, 0.5, '1', Infinity]) assert.throws(() => diagnostic('screenshot', value));
});
test('success metadata requires the complete exact-source public-safe matrix', () => {
 validateMetadata(successfulReport(sourceSha), manifest(), sourceSha, compiled);
 for (const change of [{ screenshots: 4 }, { syntheticCreates: 8 }, { contexts: 8 }, { requestsToRealAPI: 1 }, { actualMutationRequests: 1 }, { nativeAcceptance: true }, { status: 'FAIL' }, { secret }]) assert.throws(() => validateMetadata({ ...successfulReport(sourceSha), ...change }, manifest(), sourceSha, compiled));
 for (const change of [{ captures: [] }, { sourceDigest: 'b'.repeat(64) }, { sourceInputs: [] }, { dependencyInputs: [] }, { appMounted: true }, { browserExecuted: false }, { rawInvitation: invitation }, { visibilityControls: null }, { visibilityControls: { ...manifest().visibilityControls, closedBodyRange: 'unknown' } }, { visibilityControls: { ...manifest().visibilityControls, passed: false } }, { visibilityControls: { ...manifest().visibilityControls, screenshots: 1 } }, { visibilityControls: { ...manifest().visibilityControls, raw: secret } }]) assert.throws(() => validateMetadata(successfulReport(sourceSha), { ...manifest(), ...change }, sourceSha, compiled));
});
test('every image row binds scene, viewport, cropped dimensions, hash and one synthetic POST', () => {
 for (const [index, row] of captureMatrix.entries()) {
  const bytes = fixturePNG(row), good = captureRow(index, bytes); validateCaptureRow(good, index, bytes, compiled.sourceDigest);
  for (const change of [{ file: '../unsafe.png' }, { width: row.width + 1 }, { imageWidth: good.imageWidth + 1 }, { fullPage: true }, { publicSafe: false }, { captureScope: 'full-page' }, { syntheticCreates: 0 }, { csrfReads: 2 }, { productionFontsLoaded: false }, { sha256: '0'.repeat(64) }, { invitation }]) assert.throws(() => validateCaptureRow({ ...good, ...change }, index, bytes, compiled.sourceDigest));
  const bad = Buffer.from(bytes); bad.writeUInt32BE(row.width + 1, 16); assert.throws(() => validateCaptureRow(captureRow(index, bad), index, bad, compiled.sourceDigest));
 }
});
test('capture uses the unchanged real dialog, scoped scroll and lifecycle secret clearing', async () => {
 const source = await readFile(new URL('./capture-windows-enrollment.mjs', import.meta.url), 'utf8');
 for (const pattern of ["dialog.locator('.enrollment-windows-install')", "window.dispatchEvent(new Event('pagehide'))", "window.dispatchEvent(new Event('pageshow'))", "await expect(input).toHaveCount(0)", "element.closest('[role=\"dialog\"]')", 'dialog.scrollTo', 'await capturePublicPNG(page, dialog, expect, stage => mark(stage, matrixIndex))', 'await dialog.screenshot(', 'await expect(target).toBeInViewport({ ratio: 1 })']) assert(source.includes(pattern), pattern);
 assert.doesNotMatch(source, /page\.setContent|innerHTML\s*=|outerHTML\s*=|page\.addStyleTag|mask:|maskColor:|visibility: hidden|\.fill\(|\.type\(|\.pressSequentially\(/);
});
test('existing hosted browser job runs the strict capture gate and uploads its eight exact images', async () => {
 const workflow = await readFile(new URL('../../.github/workflows/pr-checks.yml', import.meta.url), 'utf8');
 assert.match(workflow, /runs-on: ubuntu-24\.04/); assert.match(workflow, /contents: read/); assert.match(workflow, /persist-credentials: false/);
 for (const row of captureMatrix) assert(workflow.includes(`artifacts/review/${row.file}`));
 assert.match(workflow, /if: success\(\)/); assert.match(workflow, /node web\/scripts\/run-windows-enrollment-ci\.mjs/);
 assert.doesNotMatch(workflow, /workflow_dispatch|pull_request_target|secrets\.|ignoreHTTPSErrors|windows-inventory-browser|macos-enrollment/);
 const browserJob = workflow.split('\n  browser:\n')[1]?.split('\n  focused:\n')[0]; assert(browserJob);
 const expectedStep = '      - name: Verify synthetic Windows created-stage instructions\n' + `        if: ${independentGateCondition}\n` + '        run: |\n          node web/scripts/capture-windows-enrollment.mjs --check\n          node --test web/scripts/windows-enrollment-capture.node.mjs\n          node web/scripts/run-windows-enrollment-ci.mjs\n';
 assert(browserJob.includes(expectedStep)); assert(browserJob.indexOf('python3 -I -B tests/security/pr_checks.py browser') < browserJob.indexOf(expectedStep));
 assert(browserJob.indexOf(expectedStep) < browserJob.indexOf('if: success()')); assert.doesNotMatch(browserJob, /continue-on-error/);
 assert.match(workflow, /needs: \[select, backend, frontend, browser\]/);
 assert.match(browserJob, /if: \$\{\{ github\.event_name == 'push' \}\}/);
 const runner = await readFile(new URL('./run-windows-enrollment-ci.mjs', import.meta.url), 'utf8');
 assert(runner.indexOf('requireHosted();') < runner.indexOf('chromium.launch')); assert.match(runner, /validateEvidence\(output, sourceSha\)/);
});

test('PNG evidence requires valid bounded RGB/RGBA pixels, chunks, CRCs and exact zlib completion', () => {
 const row = captureMatrix[1], valid = fixturePNG(row), header = valid.subarray(16, 29), width = header.readUInt32BE(0), height = header.readUInt32BE(4);
 const compressed = valid.subarray(41, 41 + valid.readUInt32BE(33)), signature = valid.subarray(0, 8), end = chunk('IEND', Buffer.alloc(0));
 const pack = (data, ihdr = header) => Buffer.concat([signature, chunk('IHDR', ihdr), ...data, end]);
 const withData = data => pack([chunk('IDAT', data)]), raw = Buffer.alloc((width * 3 + 1) * height);
 for (const bytes of [valid, fixturePNG(row, 4), pack([chunk('IDAT', compressed.subarray(0, 5)), chunk('IDAT', compressed.subarray(5))])]) assert.deepEqual(validateDialogPNG(bytes, row.width, row.height), { width, height });
 const filtered = Buffer.from(raw); for (let n = 0; n < height; n++) filtered[n * (width * 3 + 1)] = n % 5;
 validateDialogPNG(withData(deflateSync(filtered)), row.width, row.height);
 const badHeaderCRC = Buffer.from(valid); badHeaderCRC[29] ^= 1;
 const badDataCRC = Buffer.from(valid); badDataCRC[41 + compressed.length] ^= 1;
 const badEndCRC = Buffer.from(valid); badEndCRC[badEndCRC.length - 1] ^= 1;
 const badLength = Buffer.from(valid); badLength.writeUInt32BE(0xffffffff, 33);
 const badStream = Buffer.from(compressed); badStream[badStream.length - 1] ^= 1;
 const badFilter = Buffer.from(raw); badFilter[0] = 5;
 const forged = Buffer.alloc(24); signature.copy(forged); forged.writeUInt32BE(1, 16); forged.writeUInt32BE(1, 20);
 const cases = [
  ['fake header', forged], ['missing IDAT', pack([])], ['empty IDAT', withData(Buffer.alloc(0))],
  ['truncated zlib', withData(compressed.subarray(0, -1))], ['corrupt zlib with valid CRC', withData(badStream)],
  ['non-deflate data', withData(Buffer.from('not pixel data'))], ['trailing compressed bytes', withData(Buffer.concat([compressed, Buffer.from([0])]))],
  ['concatenated zlib streams', withData(Buffer.concat([compressed, compressed]))], ['short output', withData(deflateSync(raw.subarray(1)))],
  ['excess output', withData(deflateSync(Buffer.alloc(raw.length + 1)))], ['inflation bomb', withData(deflateSync(Buffer.alloc(7 << 20)))],
  ['invalid filter', withData(deflateSync(badFilter))], ['IHDR CRC', badHeaderCRC], ['IDAT CRC', badDataCRC], ['IEND CRC', badEndCRC],
  ['chunk length overflow', badLength], ['truncated chunk', valid.subarray(0, -1)], ['missing IEND', valid.subarray(0, -12)],
  ['trailing file bytes', Buffer.concat([valid, Buffer.from([0])])], ['duplicate IHDR', pack([chunk('IHDR', header), chunk('IDAT', compressed)])],
  ['private ancillary chunk', pack([chunk('tEXt', Buffer.from('unexported')), chunk('IDAT', compressed)])], ['oversized input', Buffer.alloc((8 << 20) + 1)],
 ];
 for (const [name, index, value] of [['bit depth', 8, 16], ['palette', 9, 3], ['compression', 10, 1], ['filter method', 11, 1], ['interlace', 12, 1]]) {
  const changed = Buffer.from(header); changed[index] = value; cases.push([name, pack([chunk('IDAT', compressed)], changed)]);
 }
 for (const [name, bytes] of cases) assert.throws(() => validateDialogPNG(bytes, row.width, row.height), name);
 const hugeHeader = Buffer.from(header); hugeHeader.writeUInt32BE(0xffffffff); assert.throws(() => validateDialogPNG(pack([chunk('IDAT', compressed)], hugeHeader), row.width, row.height));
 assert.throws(() => validateDialogPNG(valid, 1, 1));
});
test('the complete evidence path rejects all eight forged 24-byte images before any Git acceptance', async () => {
 const output = await mkdtemp(path.join(os.tmpdir(), 'windows-forged-evidence-'));
 try {
  const current = manifest();
  current.captures = await Promise.all(captureMatrix.map(async (row, index) => {
   const bytes = Buffer.alloc(24); Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]).copy(bytes); bytes.writeUInt32BE(1, 16); bytes.writeUInt32BE(1, 20);
   await writeFile(path.join(output, row.file), bytes); return captureRow(index, bytes);
  }));
  await writeFile(path.join(output, 'windows-enrollment-results.json'), JSON.stringify(successfulReport(sourceSha), null, 2) + '\n');
  await writeFile(path.join(output, 'windows-enrollment-manifest.json'), JSON.stringify(current, null, 2) + '\n');
  await assert.rejects(() => validateEvidence(output, sourceSha), /Invalid PNG evidence/);
 } finally { await rm(output, { recursive: true, force: true }); }
});
test('production Inter inputs and exact non-inherited compiler config are included before bundling', async () => {
 const sourceMap = new Map(compiled.sourceInputs.map(row => [row.file, row.sha256]));
 for (const file of ['web/src/main.tsx', 'web/tsconfig.json', 'web/package.json', 'web/package-lock.json']) assert.equal(sourceMap.get(file), createHash('sha256').update(await readFile(new URL('../' + file.slice(4), import.meta.url))).digest('hex'));
 assert.equal(compiled.dependencyInputs.length, 13);
 for (const weight of fontWeights) for (const suffix of [`latin-${weight}.css`, `files/inter-latin-${weight}-normal.woff`, `files/inter-latin-${weight}-normal.woff2`]) assert(compiled.dependencyInputs.some(row => row.file === `web/node_modules/@fontsource/inter/${suffix}`));
 const css = compiled.assets.get('/app.css').body.toString(); assert.equal((css.match(/@font-face/g) || []).length, 4); assert.match(css, /data:font\/woff2;base64,/);
 for (const weight of fontWeights) assert(css.includes(`font-weight:${weight}`));
 const config = { compilerOptions: { jsx: 'react-jsx' } }; assert.deepEqual(compilerConfiguration(Buffer.from(JSON.stringify(config))), config);
 for (const value of [{ ...config, extends: './private-config.json' }, [], null, {}, '{']) assert.throws(() => compilerConfiguration(Buffer.from(typeof value === 'string' ? value : JSON.stringify(value))));
 const recipe = await readFile(new URL('./capture-windows-enrollment.mjs', import.meta.url), 'utf8');
 for (const text of ['tsconfigRaw, define:', "build.onLoad({ filter: /.*/, namespace: 'file' }", 'document.fonts.load', "face.status === 'loaded'", "getComputedStyle(sample).fontFamily", 'productionFontsLoaded: true']) assert(recipe.includes(text));
});
test('descriptor-bound reads reject oversize, empty, directories and symlinked file/parent inputs', async () => {
 const directory = await mkdtemp(path.join(os.tmpdir(), 'windows-bounded-read-')), file = path.join(directory, 'input');
 try {
  await writeFile(file, 'abc'); assert.equal((await boundedRegular(file, 3)).toString(), 'abc');
  await assert.rejects(() => boundedRegular(file, 2)); await assert.rejects(() => boundedRegular(directory, 100));
  await symlink(file, path.join(directory, 'link')); await assert.rejects(() => boundedRegular(path.join(directory, 'link'), 3));
  await symlink(directory, path.join(directory, 'parent')); await assert.rejects(() => boundedRegular(path.join(directory, 'parent/input'), 3));
  await writeFile(file, ''); await assert.rejects(() => boundedRegular(file, 3));
 } finally { await rm(directory, { recursive: true, force: true }); }
});
test('bounded reader fails closed on descriptor swaps, changed metadata, extra bytes and short reads', async () => {
 const source = await readFile(new URL('./windows-enrollment-contract.mjs', import.meta.url), 'utf8');
 const body = source.slice(source.indexOf('export async function boundedRegular'), source.indexOf('let pngDecoder')).replace('export async function', 'async function');
 for (const mode of ['pass', 'swapped-open', 'wrong-descriptor-path', 'growth', 'metadata-change', 'short-read']) {
  let closed = false, stats = 0, reads = 0;
  const info = { dev: 1n, ino: 2n, size: 3n, mtimeNs: 1n, ctimeNs: 1n, mode: 33188n, isFile: () => true, isSymbolicLink: () => false };
  const handle = { fd: 7, stat: async () => ({ ...info, ino: mode === 'swapped-open' ? 3n : 2n, mtimeNs: ++stats > 1 && mode === 'metadata-change' ? 2n : 1n }), read: async buffer => { const count = reads++ ? 0 : mode === 'short-read' ? 2 : mode === 'growth' ? 4 : 3; buffer.fill(97); return { bytesRead: count }; }, close: async () => { closed = true; } };
  const reader = new Function('assert', 'path', 'lstat', 'open', 'realpath', 'constants', 'process', `${body}; return boundedRegular;`)(assert, path, async () => info, async () => handle, async value => value === '/proc/self/fd/7' ? mode === 'wrong-descriptor-path' ? '/other/private' : '/fixture/input' : value, { O_RDONLY: 0, O_NOFOLLOW: 1, O_NONBLOCK: 2 }, { platform: 'linux' });
  if (mode === 'pass') assert.equal((await reader('/fixture/input', 3)).toString(), 'aaa'); else await assert.rejects(() => reader('/fixture/input', 3), mode);
  assert(closed);
 }
});

// Read-only DOM/geometry model, not a browser or a claim about Chromium layout.
function publicSafetyHarness({ text = 'Reviewed setup instructions', rectangles = [{ width: 1, height: 1 }], ancestry = 'ordinary', inputs = [], href = origin + '/', local = {}, session = {}, protectedCount = 0, inspectionError = false, returnedFailure, nativeOutcome = false, ownRectangles = [{ x: 0, y: 0, width: 1, height: 1 }], trailingText } = {}) {
 const element = (kind, parentElement = null) => ({
  kind, parentElement,
  matches(selector) { assert.equal(selector, 'details:not([open])'); return this.kind === 'closed-details'; },
  querySelector(selector) { assert.equal(selector, ':scope > summary'); return this.summary ?? null; },
  contains(target) { for (let node = target; node; node = node.parentElement) if (node === this) return true; return false; },
  closest(selector) { assert.equal(selector, 'script,style'); return ['script', 'style'].includes(this.kind) ? this : null; },
 });
 const root = element('dialog'); let parent = element('ordinary', root);
 if (['closed-body', 'closed-summary', 'open-body', 'nested-closed-body', 'summary-descendant', 'second-summary', 'outer-body-inner-summary', 'inner-body-outer-summary', 'no-summary'].includes(ancestry)) {
  const details = element(ancestry === 'open-body' ? 'open-details' : 'closed-details', root);
  details.summary = element('summary', details);
  parent = ancestry === 'closed-summary' ? details.summary : element('body', details);
  if (ancestry === 'nested-closed-body') parent = element('ordinary', parent);
  if (ancestry === 'summary-descendant') parent = element('ordinary', details.summary);
  if (ancestry === 'second-summary') parent = element('summary', details);
  if (ancestry === 'no-summary') details.summary = null;
  if (ancestry === 'outer-body-inner-summary') { const inner = element('open-details', parent); inner.summary = element('summary', inner); parent = inner.summary; }
  if (ancestry === 'inner-body-outer-summary') { const inner = element('closed-details', details.summary); inner.summary = element('summary', inner); parent = element('ordinary', inner); }
 } else if (ancestry === 'script' || ancestry === 'style') parent = element(ancestry, root);
 else if (ancestry === 'detached') parent = null;
 const textNode = { textContent: text, parentElement: parent }, trailing = { textContent: trailingText, parentElement: element('ordinary', root) }, events = []; let inspected = false;
 const nodes = trailingText === undefined ? [textNode] : [textNode, trailing];
 const document = {
  createTreeWalker(target, filter) { assert.equal(target, root); assert.equal(filter, 4); let used = 0; return { nextNode: () => nodes[used++] ?? null }; },
  createRange() { return { selectNodeContents: node => assert(nodes.includes(node)), getClientRects: () => rectangles }; },
  querySelectorAll(selector) { assert.equal(selector, 'input'); return inputs.map(value => ({ value })); },
 };
 const Element = function() {};
 if (ownRectangles !== 'unavailable') Element.prototype.getClientRects = function() { assert.equal(this, parent); if (ownRectangles === 'throw') throw new Error('unexported geometry error'); return ownRectangles; };
 if (nativeOutcome !== 'unavailable') Element.prototype.checkVisibility = function() { assert.equal(this, parent); if (nativeOutcome === 'throw') throw new Error('unexported native error'); return nativeOutcome; };
 const evaluate = callback => new Function('document', 'NodeFilter', 'location', 'localStorage', 'sessionStorage', 'Element', `return (${callback.toString()});`)(document, { SHOW_TEXT: 4 }, { href }, local, session, Element)(root, { secret, invitation });
 const page = { locator(selector) { assert.equal(selector, '.enrollment-secret, .enrollment-fingerprint, .enrollment-comparison'); return { protectedCount }; } };
 const dialog = { async evaluate(callback, values) { inspected = true; assert.deepEqual(values, { secret, invitation }); if (inspectionError) throw new Error('unexported synthetic diagnostic'); if (returnedFailure !== undefined) return returnedFailure; return evaluate(callback); } };
 const expect = locator => ({ async toHaveCount(count) { assert.equal(count, 0); assert.equal(locator.protectedCount, count); } });
 return { page, dialog, expect, events, evaluate, setText: value => { textNode.textContent = value; }, inspected: () => inspected, run: () => assertPublicSafe(page, dialog, expect, stage => events.push(diagnostic(stage, 0))) };
}
// Exact former boolean predicate, retained solely to prove its acceptance set.
function originalPublicSafetyPredicate(dialog, { secret, invitation }) {
 const identifier = /(?:invite|manager|request|claim|agent)_[a-f0-9]{32}|(?:ab){32}|(?:12ab){8}/;
 const walker = document.createTreeWalker(dialog, NodeFilter.SHOW_TEXT); let node;
 while ((node = walker.nextNode())) {
  const parent = node.parentElement;
  if (!parent || parent.closest('script,style')) continue;
  const range = document.createRange(); range.selectNodeContents(node);
  if ([...range.getClientRects()].some(rect => rect.width > 0 && rect.height > 0) && (node.textContent.includes(secret) || identifier.test(node.textContent))) return false;
 }
 return ![...document.querySelectorAll('input')].some(input => input.value.includes(secret) || identifier.test(input.value)) && !location.href.includes(secret) && !location.href.includes(invitation) && !JSON.stringify({ ...localStorage, ...sessionStorage }).includes(secret);
}
test('public-safety acceptance delta is limited to boxed native-hidden closed-body identifiers; secret matches always reject', async () => {
 let cases = 0, allowedDelta = 0, stricterSecrets = 0;
 for (const text of ['Reviewed instructions', secret, invitation, `manager_${'2'.repeat(32)}`, 'ab'.repeat(32), '12ab'.repeat(8)]) {
  for (const rectangles of [[], [{ width: 0, height: 1 }], [{ width: 1, height: 0 }], [{ width: 1, height: 1 }]]) {
   for (const ancestry of ['ordinary', 'closed-body', 'closed-summary', 'open-body', 'nested-closed-body', 'script', 'style', 'detached']) {
    for (const extra of [{}, { inputs: [secret] }, { inputs: [invitation] }, { href: origin + '/#' + secret }, { href: origin + '/#' + invitation }, { local: { value: secret } }, { session: { value: secret } }]) for (const nativeOutcome of [false, true, 'unavailable', 'throw']) {
     for (const ownRectangles of [[], [{ x: 0, y: 0, width: 0, height: 1 }], [{ x: 0, y: 0, width: Infinity, height: 1 }], [{ x: 0, y: 0, width: 1, height: 1 }]]) {
      const h = publicSafetyHarness({ text, rectangles, ancestry, nativeOutcome, ownRectangles, ...extra });
      const original = h.evaluate(originalPublicSafetyPredicate), isSecret = text === secret, identifier = text !== secret && text !== 'Reviewed instructions';
      const rendered = !['script', 'style', 'detached'].includes(ancestry) && rectangles.some(rect => rect.width > 0 && rect.height > 0);
      const closedBody = ['closed-body', 'nested-closed-body'].includes(ancestry), finiteBox = ownRectangles.some(rect => [rect.x, rect.y, rect.width, rect.height].every(Number.isFinite) && rect.width > 0 && rect.height > 0);
      const expected = !isSecret && Object.keys(extra).length === 0 && (!identifier || !rendered || closedBody && finiteBox && nativeOutcome === false);
      if (expected) await h.run(); else await assert.rejects(() => h.run(), /Unsafe public capture surface/);
      if (expected && !original) { assert(identifier && rendered && closedBody && finiteBox && nativeOutcome === false); allowedDelta++; }
      if (!expected && original) { assert(isSecret); stricterSecrets++; }
      const serialized = JSON.stringify(h.events); assert(!serialized.includes(secret)); assert(!serialized.includes(invitation)); cases++;
     }
    }
   }
  }
 }
 assert.equal(cases, 21504); assert.equal(allowedDelta, 8); assert(stricterSecrets > 0);
});
test('public-safety diagnostics retain strict unsafe branches after narrow identifier repair', async () => {
 const cases = [
  [{ text: invitation }, 'public-safe-text'],
  [{ text: invitation, ancestry: 'closed-body', ownRectangles: [] }, 'public-safe-text-closed-details-native-false'],
  [{ text: secret, ancestry: 'nested-closed-body' }, 'public-safe-text'],
  [{ text: invitation, ancestry: 'closed-summary' }, 'public-safe-text'],
  [{ text: invitation, ancestry: 'open-body' }, 'public-safe-text'],
  [{ inputs: [secret] }, 'public-safe-inputs'],
  [{ href: origin + '/#' + invitation }, 'public-safe-location'],
  [{ local: { value: secret } }, 'public-safe-storage'],
  [{ session: { value: secret } }, 'public-safe-storage'],
 ];
 assert.deepEqual(publicSafeFailures, ['public-safe-text', 'public-safe-text-closed-details-native-true', 'public-safe-text-closed-details-native-false', 'public-safe-text-closed-details-native-unavailable', 'public-safe-text-closed-details-native-error', 'public-safe-inputs', 'public-safe-location', 'public-safe-storage']);
 for (const [options, failure] of cases) {
  const h = publicSafetyHarness(options); await assert.rejects(() => h.run(), /Unsafe public capture surface/);
  assert.deepEqual(h.events.map(row => row.stage), ['public-safe-elements', 'public-safe-inspection', failure]);
 }
 const h = publicSafetyHarness({ text: invitation, ancestry: 'closed-body', rectangles: [] }); await h.run();
 assert.deepEqual(h.events.map(row => row.stage), ['public-safe-elements', 'public-safe-inspection']);
});
test('protected elements, inspection errors and unexpected diagnostic values fail closed with fixed checkpoints', async () => {
 const protectedElement = publicSafetyHarness({ protectedCount: 1 }); await assert.rejects(() => protectedElement.run());
 assert.equal(protectedElement.inspected(), false); assert.deepEqual(protectedElement.events, [diagnostic('public-safe-elements', 0)]);
 const inspection = publicSafetyHarness({ inspectionError: true }); await assert.rejects(() => inspection.run());
 assert.deepEqual(inspection.events, [diagnostic('public-safe-elements', 0), diagnostic('public-safe-inspection', 0)]);
 for (const returnedFailure of [secret, invitation, { text: secret }, false, true, 1, '']) {
  const h = publicSafetyHarness({ returnedFailure }); await assert.rejects(() => h.run(), /Invalid public-safety diagnostic/);
  assert.deepEqual(h.events, [diagnostic('public-safe-elements', 0), diagnostic('public-safe-inspection', 0)]);
 }
});
test('production prerequisites and guarded pre/post inspection precede persistence with unchanged runner redaction', async () => {
 const recipe = await readFile(new URL('./capture-windows-enrollment.mjs', import.meta.url), 'utf8');
 const sequence = ["mark('secret-masked'", "mark('interrupt-clear'", 'await expect(input).toHaveCount(0)', "mark('refresh-restored'", "mark('instructions'", "mark('fonts'", "mark('scroll'", 'await capturePublicPNG(page, dialog, expect, stage => mark(stage, matrixIndex))', 'validateDialogPNG(bytes, width, height)', "await writeFile(path.join(output, row.file), bytes, { flag: 'wx' })"];
 let offset = -1; for (const item of sequence) { const next = recipe.indexOf(item, offset + 1); assert(next > offset, item); offset = next; }
 assert.equal((recipe.match(/\.screenshot\(/g) || []).length, 1);
 const guarded = recipe.slice(recipe.indexOf('export async function capturePublicPNG'), recipe.indexOf('export async function capture({'));
 for (const item of ["mark('capture-guard')", "mark('public-safe')", "mark('capture-guard-pre')", "mark('screenshot')", "mark('public-safe-post')", "mark('capture-guard-post')"]) assert(guarded.includes(item));
 assert.doesNotMatch(guarded, /writeFile|path:/);
 const runner = await readFile(new URL('./run-windows-enrollment-ci.mjs', import.meta.url), 'utf8');
 assert(runner.includes('} catch { failure = tag; }')); assert(runner.includes('JSON.stringify(report.failure)')); assert(runner.includes('raw diagnostics withheld.'));
 assert.doesNotMatch(runner, /console\.(?:error|debug|trace)|error\.message|error\.stack|\.innerText\(|\.textContent\(/);
});

test('native uncertainty and absent own parent boxes never exempt matching closed-disclosure text', async () => {
 for (const [nativeOutcome, suffix] of [[true, 'true'], [false, 'false'], ['unavailable', 'unavailable'], ['throw', 'error'], ['not-a-boolean', 'error']]) {
  const h = publicSafetyHarness({ text: invitation, ancestry: 'closed-body', nativeOutcome, ownRectangles: [] }); await assert.rejects(() => h.run(), /Unsafe public capture surface/);
  assert.equal(h.events.at(-1).stage, `public-safe-text-closed-details-native-${suffix}`);
 }
 const h = publicSafetyHarness({ text: secret, nativeOutcome: false }); await assert.rejects(() => h.run(), /Unsafe public capture surface/); assert.equal(h.events.at(-1).stage, 'public-safe-text');
});

test('summary exceptions and nested closed disclosures follow first-direct-summary semantics', async () => {
 for (const ancestry of ['closed-summary', 'summary-descendant', 'open-body']) {
  const h = publicSafetyHarness({ text: invitation, ancestry }); await assert.rejects(() => h.run()); assert.equal(h.events.at(-1).stage, 'public-safe-text');
 }
 for (const ancestry of ['second-summary', 'outer-body-inner-summary', 'inner-body-outer-summary', 'no-summary']) {
  await publicSafetyHarness({ text: invitation, ancestry }).run();
  await assert.rejects(() => publicSafetyHarness({ text: invitation, ancestry, nativeOutcome: true }).run());
 }
});
test('a hidden identifier never terminates scanning or exempts later secrets identifiers or global surfaces', async () => {
 for (const trailingText of [secret, invitation, `manager_${'2'.repeat(32)}`]) await assert.rejects(() => publicSafetyHarness({ text: invitation, ancestry: 'closed-body', trailingText }).run());
 await publicSafetyHarness({ text: invitation, ancestry: 'closed-body', trailingText: 'Public continuation' }).run();
 for (const extra of [{ inputs: [secret] }, { inputs: [invitation] }, { href: origin + '/#' + invitation }, { local: { key: secret } }, { session: { key: secret } }]) await assert.rejects(() => publicSafetyHarness({ text: invitation, ancestry: 'closed-body', ...extra }).run());
});
test('finite own-box evidence and geometry APIs are mandatory for the only acceptance delta', async () => {
 const valid = { x: 0, y: 0, width: 2, height: 2 };
 for (const ownRectangles of ['unavailable', 'throw', [], ...['x', 'y', 'width', 'height'].flatMap(key => [NaN, Infinity, -Infinity, '2', undefined].map(value => [{ ...valid, [key]: value }]))]) await assert.rejects(() => publicSafetyHarness({ text: invitation, ancestry: 'closed-body', ownRectangles }).run());
 for (const width of [0, -1]) await assert.rejects(() => publicSafetyHarness({ text: invitation, ancestry: 'closed-body', ownRectangles: [{ ...valid, width }] }).run());
});
test('memory-only screenshot orchestration returns bytes only after guarded pre/post checks and cleanup', async () => {
 for (const fault of ['none', 'install', 'pre-secret', 'pre-guard', 'screenshot', 'post-secret', 'post-guard', 'nonboolean-guard', 'cleanup', 'dispose']) {
  const h = publicSafetyHarness(), calls = [], bytes = Buffer.from('synthetic bytes only'); let checks = 0;
  const state = { check() { calls.push('guard-check'); checks++; return fault === 'pre-guard' && checks === 1 || fault === 'post-guard' && checks === 2 ? false : fault === 'nonboolean-guard' ? 'true' : true; }, dispose() { calls.push('guard-cleanup'); if (fault === 'cleanup') throw new Error('unexported cleanup'); } };
  h.dialog.evaluateHandle = async () => { calls.push('install'); if (fault === 'install') throw new Error('unexported install'); return { evaluate: async fn => fn(state), dispose: async () => { calls.push('handle-dispose'); if (fault === 'dispose') throw new Error('unexported dispose'); } }; };
  h.dialog.screenshot = async options => { calls.push('screenshot'); assert.deepEqual(options, { animations: 'allow', caret: 'initial', timeout: 10000 }); if (fault === 'screenshot') throw new Error('unexported screenshot'); if (fault === 'post-secret') h.setText(secret); return bytes; };
  if (fault === 'pre-secret') h.setText(secret);
  const run = () => capturePublicPNG(h.page, h.dialog, h.expect, stage => calls.push(stage));
  if (fault === 'none') { assert.equal(await run(), bytes); assert.deepEqual(calls.filter(name => ['install', 'guard-check', 'guard-cleanup', 'handle-dispose'].includes(name)), ['install', 'guard-check', 'guard-check', 'guard-cleanup', 'handle-dispose']); }
  else await assert.rejects(run);
  if (['install', 'pre-secret', 'pre-guard', 'nonboolean-guard'].includes(fault)) assert(!calls.includes('screenshot'));
  if (fault !== 'install') assert(calls.includes('guard-cleanup') && calls.includes('handle-dispose'));
 }
});
test('static source boundary excludes dynamic stylesheet and Web Animation writers; capture guard is source-bound', async () => {
 // This explicit inspected-source boundary is not an arbitrary-script sandbox.
 // Event/frame observation and snapshots cannot prove atomicity against a
 // stylesheet/animation changed and reverted between every observation.
 for (const input of compiled.sourceInputs.filter(input => /^web\/src\/.*\.[cm]?[jt]sx?$/.test(input.file))) {
  const source = await readFile(new URL('../../' + input.file, import.meta.url), 'utf8');
  assert.doesNotMatch(source, /\b(?:insertRule|deleteRule|replaceSync|adoptedStyleSheets|CSSStyleSheet|KeyframeEffect|AnimationTimeline|startViewTransition)\b|\.animate\s*\(/, input.file);
 }
 for (const file of ['web/scripts/windows-enrollment-capture-guard.mjs', 'web/scripts/windows-enrollment-capture-guard.node.mjs']) assert(compiled.sourceInputs.some(input => input.file === file));
 assert.match(disclosure, /no-CSSOM-mutation/); assert.match(disclosure, /does not provide general atomic screenshots/);
});

test('isolated control route serves only its one known document and never production or external routes', async () => {
 const request = (url = controlURL, method = 'GET', body = null, headers = {}) => ({ url: () => url, method: () => method, postData: () => body, headers: () => headers });
 for (const args of [[origin + '/'], [origin + '/api/session'], [origin + '/api/windows/enrollment/invitations', 'POST', '{}'], ['https://external.invalid/'], [controlURL + '?extra'], [controlURL, 'POST'], [controlURL, 'GET', '{}'], [controlURL, 'GET', null, { cookie: 'invented' }], [controlURL, 'GET', null, { authorization: 'invented' }]]) {
  const state = { documents: 0, blocked: 0 }; let aborted = false;
  await controlRoute(state)({ request: () => request(...args), abort: () => { aborted = true; }, fulfill: () => assert.fail('Unexpected fulfillment') }); assert(aborted); assert.deepEqual(state, { documents: 0, blocked: 1 });
 }
 const state = { documents: 0, blocked: 0 }, route = controlRoute(state); let received, aborted = false;
 await route({ request: () => request(), fulfill: value => { received = value; }, abort: () => assert.fail('Expected fixture') }); assert.equal(received.body, controlHTML); assert.equal(received.contentType, 'text/html');
 await route({ request: () => request(), abort: () => { aborted = true; }, fulfill: () => assert.fail('Duplicate document') }); assert(aborted); assert.deepEqual(state, { documents: 1, blocked: 1 });
 assert.doesNotMatch(controlHTML, /<script|<iframe|<img|<form|https?:|src=/i); assert.match(controlHTML, /<p data-probe style="display:contents">SYNTHETIC_ONLY_NOT_AN_INVITATION_1234567890<\/p>/);
});
function visibilityControlHarness(mode = 'expected', fault = {}) {
 const calls = [], marks = []; let handler, pageError, closed = false, url = fault.setup === 'blank' ? 'unexpected synthetic URL' : 'about:blank';
 const page = {
  url: () => url, on: (event, callback) => { assert.equal(event, 'pageerror'); pageError = callback; },
  async goto(target) { if (fault.setup === 'document') throw new Error('unexported synthetic error'); calls.push(['control-goto', target]); assert.equal(target, controlURL); await handler({ request: () => ({ url: () => target, method: () => 'GET', postData: () => null, headers: () => ({}) }), fulfill: response => assert.equal(response.body, controlHTML), abort: () => assert.fail('Control navigation blocked') }); url = target; if (fault.setup === 'runtime-errors') pageError(); if (fault.setup === 'route-boundary') await handler({ request: () => ({ url: () => origin + '/api/session', method: () => 'GET', postData: () => null, headers: () => ({}) }), abort: () => {}, fulfill: () => assert.fail('Unexpected fulfillment') }); },
  locator(selector) { const name = selector.slice(1); assert(visibilityControlCases.includes(name)); return { name, owner: page, locator: inner => { assert.equal(inner, '[data-probe]'); return { name, owner: page, evaluate: async (callback, primeIdentifierLayout) => { assert.equal(primeIdentifierLayout, ['closed-body', 'second-summary', 'outer-body', 'inner-body', 'closed-then-visible'].includes(name)); assert.match(callback.toString(), /Element\.prototype\.checkVisibility\.call\(element\)/); if (name === fault.caseName && fault.measureError) throw new Error('unexported synthetic error'); if (name === fault.caseName && 'observation' in fault) return fault.observation; return { positiveRange: name !== 'closed-secret' && (name !== 'closed-body' || mode !== 'empty'), positiveBox: name !== 'contents' && name !== 'body-contents', native: mode === 'wrong-native' ? false : !hiddenControlCases.includes(name) && name !== 'contents' }; } }; } }; },
 };
 const context = { route: async (pattern, fn) => { if (fault.setup === 'route') throw new Error('unexported synthetic error'); assert.equal(pattern, '**/*'); handler = fn; calls.push(['control-route']); }, newPage: async () => { if (fault.setup === 'page') throw new Error('unexported synthetic error'); calls.push(['new-control-page']); return page; }, close: async () => { closed = true; calls.push(['close-control-context']); if (fault.setup === 'close') throw new Error('unexported synthetic error'); } };
 const browser = { newContext: async options => { calls.push(['new-control-context', options]); return context; } };
 const expect = probe => ({ toBeHidden: async () => { if (probe.name === fault.caseName && fault.playwrightError) throw new Error('unexported synthetic error'); assert(hiddenControlCases.includes(probe.name) && probe.name !== 'body-contents'); }, toBeVisible: async () => { if (probe.name === fault.caseName && fault.playwrightError) throw new Error('unexported synthetic error'); assert(!hiddenControlCases.includes(probe.name) || probe.name === 'body-contents'); } });
 const inspect = async (givenPage, region, givenExpect, mark) => {
  assert.equal(givenPage, page); assert.equal(region.owner, page); assert.equal(givenExpect, expect); calls.push(['privacy', region.name]);
  if (region.name === fault.caseName && fault.privacyStages) { for (const stage of fault.privacyStages) mark(stage); if (fault.privacyRejected) throw new Error('unexported synthetic error'); return; }
  mark('public-safe-elements'); mark('public-safe-inspection');
  if (mode === 'accept-all' || acceptedControlCases.includes(region.name)) return;
  mark(controlFailure(region.name)); throw new Error('Expected synthetic rejection');
 };
 return { browser, expect, assertPublicSafe: inspect, mark: stage => marks.push(diagnostic(stage)), calls, marks, closed: () => closed };
}
async function withHostedFixture(run) {
 const before = { actions: process.env.GITHUB_ACTIONS, runner: process.env.RUNNER_ENVIRONMENT };
 try { process.env.GITHUB_ACTIONS = 'true'; process.env.RUNNER_ENVIRONMENT = 'github-hosted'; return await run(); }
 finally { if (before.actions === undefined) delete process.env.GITHUB_ACTIONS; else process.env.GITHUB_ACTIONS = before.actions; if (before.runner === undefined) delete process.env.RUNNER_ENVIRONMENT; else process.env.RUNNER_ENVIRONMENT = before.runner; }
}
test('native control driver owns one separate context/page and always closes it; only inert adapters execute here', async () => {
 for (const mode of ['expected', 'empty', 'wrong-native', 'accept-all']) {
  const h = visibilityControlHarness(mode);
  if (mode === 'expected') {
   const result = await withHostedFixture(() => runVisibilityControls(h)); assert.deepEqual(result, { contexts: 1, cases: visibilityControlCases.length, passed: true, closedBodyRange: 'positive', closedBodyBox: 'positive', screenshots: 0, syntheticDocumentRequests: 1, requestsToRealAPI: 0, actualMutationRequests: 0 }); assert.equal(h.calls.filter(row => row[0] === 'privacy').length, visibilityControlCases.length);
  } else await assert.rejects(() => withHostedFixture(() => runVisibilityControls(h)));
  assert(h.closed()); assert.equal(h.calls.filter(row => row[0] === 'new-control-context').length, 1); assert.deepEqual(h.calls[0][1], { viewport: { width: 800, height: 600 }, locale: 'en-US', reducedMotion: 'reduce', serviceWorkers: 'block' }); assert.equal(h.calls.filter(row => row[0] === 'new-control-page').length, 1); assert.deepEqual(h.calls.filter(row => row[0] === 'control-goto'), [['control-goto', controlURL]]); assert(h.calls.findIndex(row => row[0] === 'control-route') < h.calls.findIndex(row => row[0] === 'new-control-page'));
 }
 const source = await readFile(new URL('./windows-enrollment-visibility-controls.mjs', import.meta.url), 'utf8'); assert.doesNotMatch(source, /\.screenshot\(|\.setContent\(|innerHTML\s*=|outerHTML\s*=|\.addStyleTag\(|\.continue\(|routeFixture/);
 const recipe = await readFile(new URL('./capture-windows-enrollment.mjs', import.meta.url), 'utf8'); assert(recipe.indexOf('await runVisibilityControls({ browser, expect, assertPublicSafe, mark })') < recipe.indexOf('for (const [viewIndex,')); assert(compiled.sourceInputs.some(row => row.file === 'web/scripts/windows-enrollment-visibility-controls.mjs'));
});
test('source-enumerated Range expectations require empty geometry only for the closed-secret negative', () => {
 assert(Object.isFrozen(controlRangeExpectations));
 assert.deepEqual(Object.keys(controlRangeExpectations), visibilityControlCases);
 assert.deepEqual(Object.entries(controlRangeExpectations).filter(([, positive]) => positive === false), [['closed-secret', false]]);
 for (const name of visibilityControlCases) assert.equal(controlRangeExpectations[name], name !== 'closed-secret');
});
test('closed-secret empty Range reaches the actual unconditional privacy rejection', async () => {
 const h = visibilityControlHarness(), inspect = h.assertPublicSafe;
 const privacy = publicSafetyHarness({ text: secret, rectangles: [], ancestry: 'closed-body' });
 h.assertPublicSafe = async (page, region, expect, mark) => {
  if (region.name !== 'closed-secret') return inspect(page, region, expect, mark);
  h.calls.push(['privacy', region.name]);
  return assertPublicSafe(privacy.page, privacy.dialog, privacy.expect, mark);
 };
 const result = await withHostedFixture(() => runVisibilityControls(h));
 assert.equal(result.passed, true); assert(h.closed()); assert(privacy.inspected());
 assert.equal(h.calls.filter(row => row[0] === 'privacy').length, visibilityControlCases.length);
 for (const phase of ['box-positive', 'native-false-range-empty', 'range-empty', 'playwright-hidden-range-empty', 'privacy-check-range-empty', 'privacy-check-public-safe-text-range-empty', 'privacy-rejected-last-public-safe-text-range-empty', 'privacy-sequence-last-public-safe-text-range-empty']) {
  assert(h.marks.some(row => row.stage === visibilityControlStage('closed-secret', phase)), phase);
 }
});
test('deliberately accepting the closed-secret empty Range fails the driver privacy assertion', async () => {
 const h = visibilityControlHarness('expected', { caseName: 'closed-secret', privacyStages: ['public-safe-elements', 'public-safe-inspection'], privacyRejected: false });
 await assert.rejects(() => withHostedFixture(() => runVisibilityControls(h)), /Synthetic privacy control mismatch/);
 assert(h.closed()); assert(h.calls.some(row => row[0] === 'privacy' && row[1] === 'closed-secret'));
 assert.equal(h.marks.at(-1).stage, visibilityControlStage('closed-secret', 'privacy-accepted-last-public-safe-inspection-range-empty'));
});
test('identifier-exception controls cannot pass without positive Range and own-box evidence', async () => {
 for (const caseName of ['closed-body', 'second-summary', 'outer-body', 'inner-body', 'closed-then-visible']) {
  for (const [observation, phase] of [[{ positiveRange: false, positiveBox: true, native: false }, 'range-empty'], [{ positiveRange: true, positiveBox: false, native: false }, 'box-empty']]) {
   const h = visibilityControlHarness('expected', { caseName, observation });
   await assert.rejects(() => withHostedFixture(() => runVisibilityControls(h)));
   assert(h.closed()); assert.equal(h.marks.at(-1).stage, visibilityControlStage(caseName, phase));
   assert(!h.calls.some(row => row[0] === 'privacy' && row[1] === caseName));
  }
 }
});
test('every isolated control assertion has a fixed failure phase without exporting observed values', async () => {
 const raw = 'UNTRUSTED_SYNTHETIC_DIAGNOSTIC_MUST_NOT_ESCAPE';
 const check = async (caseName, fault, phase) => {
  const h = visibilityControlHarness('expected', { caseName, ...fault });
  await assert.rejects(() => withHostedFixture(() => runVisibilityControls(h)));
  assert(h.closed()); assert.equal(h.marks.at(-1).stage, visibilityControlStage(caseName, phase));
  assert(!JSON.stringify(h.marks).includes(raw));
  for (const row of h.marks) assert.deepEqual(Object.keys(row), ['stage', 'scene', 'locale', 'width']);
 };
 for (const caseName of visibilityControlCases) {
  const native = !hiddenControlCases.includes(caseName) && caseName !== 'contents', positiveBox = caseName !== 'contents' && caseName !== 'body-contents';
  const positiveRange = caseName !== 'closed-secret', rangeKind = positiveRange ? 'positive' : 'empty';
  const observation = { native, positiveBox, positiveRange };
  await check(caseName, { measureError: true }, 'measure');
  for (const value of [null, {}, { ...observation, extra: raw }]) await check(caseName, { observation: value }, 'observation-shape');
  await check(caseName, { observation: { ...observation, positiveRange: raw } }, 'range-type');
  await check(caseName, { observation: { ...observation, positiveBox: raw } }, 'box-type');
  await check(caseName, { observation: { ...observation, positiveBox: !positiveBox } }, positiveBox ? 'box-empty' : 'box-positive');
  await check(caseName, { observation: { ...observation, native: !native } }, `native-${!native}-range-${rangeKind}`);
  await check(caseName, { observation: { ...observation, native: raw } }, `native-invalid-range-${rangeKind}`);
  await check(caseName, { observation: { ...observation, positiveRange: !positiveRange } }, positiveRange ? 'range-empty' : 'range-positive');
  await check(caseName, { playwrightError: true }, hiddenControlCases.includes(caseName) && caseName !== 'body-contents' ? `playwright-hidden-range-${rangeKind}` : 'playwright-visible');
  const privacyStages = ['public-safe-elements', 'public-safe-inspection'], accepted = acceptedControlCases.includes(caseName);
  await check(caseName, { privacyStages, privacyRejected: accepted }, `privacy-${accepted ? 'rejected' : 'accepted'}-last-public-safe-inspection-range-${rangeKind}`);
  for (const last of ['none', 'public-safe-elements', 'public-safe-inputs', 'invalid']) {
   const faultyStages = last === 'none' ? [] : last === 'public-safe-elements' ? ['public-safe-elements'] : [...privacyStages, last === 'invalid' ? raw : last];
   await check(caseName, { privacyStages: faultyStages, privacyRejected: !accepted }, `privacy-sequence-last-${last}-range-${rangeKind}`);
  }
 }
});
test('isolated control setup, cleanup and final boundaries retain separate fail-closed checkpoints', async () => {
 for (const setup of ['route', 'page', 'blank', 'document', 'runtime-errors', 'route-boundary', 'close']) {
  const h = visibilityControlHarness('expected', { setup }); await assert.rejects(() => withHostedFixture(() => runVisibilityControls(h)));
  assert(h.closed()); assert.equal(h.marks.at(-1).stage, `visibility-control-${setup}`);
 }
});
test('synthetic visibility control diagnostic vocabulary is closed and has no raw-value extension', () => {
 assert.equal(new Set(stages).size, stages.length);
 for (const name of visibilityControlCases) for (const phase of visibilityControlPhases) {
  const stage = visibilityControlStage(name, phase); assert.deepEqual(diagnostic(stage), { stage, scene: null, locale: null, width: null });
 }
 for (const value of ['raw DOM', secret, invitation, {}, null, undefined]) {
  assert.throws(() => visibilityControlStage(value, 'measure'));
  assert.throws(() => visibilityControlStage('closed-body', value));
 }
});
test('success counts explicitly separate one control context from four unchanged capture contexts', () => {
 const report = successfulReport(sourceSha); assert.equal(report.contexts, 5); assert.equal(report.captureContexts, 4); assert.equal(report.controlContexts, 1); assert.equal(report.controlCases, visibilityControlCases.length); assert.equal(report.syntheticCreates, 4); assert.equal(report.screenshots, 8);
 for (const field of ['closedBodyRange', 'closedBodyBox']) for (const value of ['empty', null, false, 'unknown']) { const current = manifest(); current.visibilityControls[field] = value; assert.throws(() => validateMetadata(report, current, sourceSha, compiled)); }
 for (const field of ['contexts', 'cases', 'passed', 'screenshots', 'syntheticDocumentRequests', 'requestsToRealAPI', 'actualMutationRequests']) { const current = manifest(); current.visibilityControls[field] = field === 'passed' ? false : 99; assert.throws(() => validateMetadata(report, current, sourceSha, compiled)); }
});


const independentGateCondition = "${{ !cancelled() && steps.browser_runtime.outcome == 'success' }}";
async function independentGateWorkflow() {
 const workflow = await readFile(new URL('../../.github/workflows/pr-checks.yml', import.meta.url), 'utf8');
 const browser = workflow.split('  browser:\n')[1]?.split('  focused:\n')[0];
 assert(browser, 'Existing browser job must be present');
 const setup = browser.split('      - name: Build whole UI and prepare existing browser runtime\n')[1]?.split('      - name:')[0];
 const gate = browser.split('      - name: Verify synthetic Windows created-stage instructions\n')[1]?.split('      - name:')[0];
 assert(setup && gate, 'Existing setup and Windows gate must be present');
 assert.match(setup, /^        id: browser_runtime\n/);
 assert.equal(browser.match(/^        id: browser_runtime$/gm)?.length, 1);
 assert.equal(gate.match(/^        if: (.+)$/m)?.[1], independentGateCondition);
 assert.equal(gate.split('        run: |\n')[1], '          node web/scripts/capture-windows-enrollment.mjs --check\n          node --test web/scripts/windows-enrollment-capture.node.mjs\n          node web/scripts/run-windows-enrollment-ci.mjs\n');
 assert.doesNotMatch(browser, /continue-on-error|secrets:|environment:|permissions:/);
 assert.match(browser, /TRACEBOLT_SOURCE_SHA: \$\{\{ github\.sha \}\}/);
 assert.match(browser, /      - name: Keep successful focused public-safe screenshots only\n        if: success\(\)\n/);
 assert.match(workflow, /^permissions:\n  contents: read$/m);
 return { workflow, browser, setup, gate };
}

test('independent Windows UI gate retains exact setup, source, commands and success-only artifact boundaries', async () => {
 const { setup, browser } = await independentGateWorkflow();
 assert.match(setup, /npm ci\n          npm run build\n          npx playwright install --with-deps chromium/);
 assert.match(browser, /      - name: Authenticated smoke and affected existing browser flows\n        run: python3 -I -B tests\/security\/pr_checks\.py browser/);
 assert(browser.indexOf('id: browser_runtime') < browser.indexOf('Verify synthetic Windows created-stage instructions'));
});

test('the exact documented gate condition refuses cancellation and every non-success setup outcome', async () => {
 await independentGateWorkflow();
 // This is a finite model of the exact source-bound GitHub expression, not an Actions runtime.
 // cancelled() overrides implicit success(); outcome is the value before continue-on-error.
 for (const cancelled of [false, true]) for (const setup of ['success', 'failure', 'cancelled', 'skipped', '', null, undefined]) for (const previous of ['success', 'failure']) {
  const scheduled = !cancelled && setup === 'success';
  assert.equal(scheduled, cancelled ? false : setup === 'success');
  if (cancelled || setup !== 'success') assert.equal(scheduled, false);
  if (!cancelled && setup === 'success' && previous === 'failure') assert.equal(scheduled, true);
 }
});

test('the real aggregate enforces core checks in PRs and all checks on main pushes', async () => {
 const { workflow } = await independentGateWorkflow();
 const aggregate = workflow.split('  focused:\n')[1];
 assert.match(aggregate, /    if: \$\{\{ always\(\) \}\}\n    needs: \[select, backend, frontend, browser\]/);
 assert.match(aggregate, /EVENT_NAME: \$\{\{ github\.event_name \}\}/);
 assert.doesNotMatch(aggregate, /continue-on-error/);
 const script = aggregate.split("          python3 - <<'PY'\n")[1]?.split('          PY')[0].split('\n').map(line => line.startsWith('          ') ? line.slice(10) : line).join('\n');
 assert(script && script.startsWith('import json, os\n'));
 const core = ['select', 'backend', 'frontend'];
 const success = event => Object.fromEntries([...core, 'browser'].map(name => [name,
  { result: name === 'browser' && event === 'pull_request' ? 'skipped' : 'success' }]));
 const run = (event, results) => spawnSync('python3', ['-I', '-B', '-c', script], { encoding: 'utf8', timeout: 10000, env: { PATH: process.env.PATH, EVENT_NAME: event, RESULTS: JSON.stringify(results) } });
 for (const event of ['pull_request', 'push']) {
  const accepted = run(event, success(event)); assert.equal(accepted.error, undefined); assert.equal(accepted.status, 0); assert.match(accepted.stdout, /^PASS: focused source tier only;/);
  for (const name of [...core, 'browser']) {
   for (const result of ['success', 'failure', 'cancelled', 'skipped', null]) {
    const results = success(event);
    if (results[name].result === result) continue;
    results[name].result = result;
    const rejected = run(event, results); assert.equal(rejected.error, undefined); assert.equal(rejected.status, 1); assert.match(rejected.stderr, /focused prerequisite failed, skipped, cancelled or missing/);
   }
   const missing = success(event); delete missing[name]; assert.equal(run(event, missing).status, 1);
  }
  assert.equal(run(event, { ...success(event), extra: { result: 'success' } }).status, 1);
 }
 assert.equal(run('workflow_dispatch', success('push')).status, 1);
});

// Failure-only synthetic diagnostics. These adapters never launch a browser.
function geometryDiagnosticHarness(fault = {}) {
 const calls = [], contexts = []; let connected = true;
 const observation = { initialElementRange: 'empty', ownBox: 'positive', textNodeRange: 'positive', repeatElementRange: 'positive', native: 'false' };
 const browser = { isConnected: () => connected, async newContext(configuration) {
  const index = contexts.length, name = visibilityControlCases[index]; calls.push(['context', index]);
  if (fault.setup === 'context') throw new Error('PRIVATE RAW ERROR');
  if (fault.lateContext) await fault.lateContext;
  let handler, pageError, url = fault.setup === 'blank' ? 'PRIVATE URL' : 'about:blank';
  const page = { url: () => url, on: (event, callback) => { assert.equal(event, 'pageerror'); pageError = callback; },
   async goto(target, options) {
    calls.push(['goto', index]); assert.equal(target, controlURL); assert(options.timeout > 0 && options.timeout <= 1000);
    if (fault.setup === 'document') throw new Error('PRIVATE RAW ERROR');
    await handler({ request: () => ({ url: () => target, method: () => 'GET', postData: () => null, headers: () => ({}) }), fulfill: response => assert.equal(response.body, controlHTML), abort: () => assert.fail('Unexpected denial') }); url = target;
    if (fault.setup === 'runtime') pageError();
    if (fault.setup === 'route-boundary') await handler({ request: () => ({ url: () => origin + '/', method: () => 'GET', postData: () => null, headers: () => ({}) }), abort: () => {}, fulfill: () => assert.fail('Unexpected response') });
   },
   locator(selector) { assert.equal(selector, `#${name}`); return { name, diagnostic: true, locator(inner) { assert.equal(inner, '[data-probe]'); return { async evaluate(callback) { calls.push(['measure', index]); assert.equal(callback, measureControlGeometry); if (fault.setup === 'measure') throw new Error('PRIVATE RAW ERROR'); return fault.observation ?? { ...observation }; } }; } }; },
  };
  const context = { setDefaultTimeout(value) { assert(value > 0 && value <= 1000); calls.push(['timeout', index]); },
   async route(pattern, callback) { calls.push(['route', index]); assert.equal(pattern, '**/*'); if (fault.setup === 'route') throw new Error('PRIVATE RAW ERROR'); handler = callback; },
   async newPage() { calls.push(['page', index]); if (fault.setup === 'page') throw new Error('PRIVATE RAW ERROR'); return page; },
   async close() { calls.push(['close', index]); if (fault.setup === 'runtime-close') pageError(); if (fault.setup === 'route-close') await handler({ request: () => ({ url: () => origin + '/', method: () => 'GET', postData: () => null, headers: () => ({}) }), abort: () => {}, fulfill: () => assert.fail('Unexpected response') }); if (fault.closePending) await fault.closePending; if (fault.setup === 'cleanup') throw new Error('PRIVATE RAW ERROR'); },
  };
  contexts.push(context); return context;
 } };
 const inspect = async (_page, region, _expect, mark) => {
  assert(region.diagnostic); calls.push(['privacy', region.name]);
  if (fault.privacyStages) { for (const stage of fault.privacyStages) mark(stage); if (fault.privacyThrow) throw new Error('PRIVATE RAW ERROR'); return; }
  mark('public-safe-elements'); mark('public-safe-inspection');
  if (region.name === 'visible' || region.name === 'closed-secret') { mark('public-safe-text'); throw new Error('Expected rejection'); }
 };
 return { browser, expect: () => {}, assertPublicSafe: inspect, calls, contexts, disconnect: () => { connected = false; } };
}
const diagnosticRun = (h, extra = {}) => withHostedFixture(() => collectVisibilityDiagnostic({ ...h, signal: new AbortController().signal, ...extra }));

test('geometry diagnostics require exactly fifteen fresh contexts and source-enumerated rows', async () => {
 const h = geometryDiagnosticHarness(), value = await diagnosticRun(h);
 assert.equal(value.status, 'complete'); assert.equal(value.exceptionPath, 'not-observed');
 assert.deepEqual(value.probes.map(row => row.name), visibilityControlCases); assert.equal(h.contexts.length, 15);
 for (let index = 0; index < 15; index++) {
  assert.deepEqual(h.calls.filter(row => row[1] === index).map(row => row[0]), ['context', 'timeout', 'route', 'page', 'goto', 'measure', 'close']);
  if (index) assert(h.calls.findIndex(row => row[0] === 'close' && row[1] === index - 1) < h.calls.findIndex(row => row[0] === 'context' && row[1] === index));
 }
 assert.equal(h.calls.filter(row => row[0] === 'privacy').length, 15);
 for (const altered of [
  { ...value, raw: secret }, { ...value, probes: value.probes.slice(1) }, { ...value, contexts: 14 }, { ...value, screenshots: 1 },
  { ...value, exceptionPath: 'proven' }, { ...value, probes: [...value.probes, value.probes[0]] },
  { ...value, probes: value.probes.map((row, index) => index ? row : { ...row, name: 'unknown' }) },
  ...['initialElementRange', 'ownBox', 'textNodeRange', 'repeatElementRange', 'native', 'privacy', 'privacyLast'].map(field => ({ ...value, probes: value.probes.map((row, index) => index ? row : { ...row, [field]: secret }) })),
  { ...value, probes: value.probes.map((row, index) => index ? row : { ...row, raw: secret }) },
 ]) assert.throws(() => validateVisibilityDiagnostic(altered));
 for (const altered of [{ schema: value.schema, status: 'unavailable', reason: 'unknown' }, { schema: value.schema, status: 'unavailable', reason: 'setup', probes: [] }]) assert.throws(() => validateVisibilityDiagnostic(altered));
});

test('geometry diagnostics stop on setup runtime route and cleanup uncertainty without partial rows', async () => {
 for (const [setup, reason] of [['context', 'setup'], ['route', 'setup'], ['page', 'setup'], ['blank', 'setup'], ['document', 'setup'], ['measure', 'measurement'], ['runtime', 'runtime'], ['route-boundary', 'route'], ['runtime-close', 'runtime'], ['route-close', 'route'], ['cleanup', 'cleanup']]) {
  const h = geometryDiagnosticHarness({ setup }), value = await diagnosticRun(h);
  assert.deepEqual(value, { schema: 'synthetic-visibility-geometry.v1', status: 'unavailable', reason });
  assert.equal(h.calls.filter(row => row[0] === 'context').length, 1); assert.equal(h.calls.filter(row => row[0] === 'close').length, setup === 'context' ? 0 : 1);
  assert(!JSON.stringify(value).includes('PRIVATE'));
 }
 const h = geometryDiagnosticHarness({ observation: { raw: secret } });
 assert.equal((await diagnosticRun(h)).reason, 'measurement'); assert.equal(h.contexts.length, 1);
});

test('privacy diagnostics contain only normalized stages and never claim an exercised exception', async () => {
 for (const privacyStages of [['UNKNOWN PRIVATE'], ['public-safe-elements'], ['public-safe-elements', 'public-safe-inspection', 'public-safe-text', secret]]) {
  const h = geometryDiagnosticHarness({ privacyStages, privacyThrow: true }), value = await diagnosticRun(h);
  assert.equal(value.status, 'complete'); assert(value.probes.every(row => row.privacy === 'error')); assert.equal(value.exceptionPath, 'not-observed');
  assert(!JSON.stringify(value).includes(secret)); assert(!JSON.stringify(value).includes('PRIVATE'));
 }
});

test('geometry measurement uses the fixed native read order and bounded finite-only categories', () => {
 const rect = { x: 0, y: 0, width: 1, height: 1 };
 for (const result of [[rect], [], [{ ...rect, x: NaN }], [{ ...rect, width: Infinity }], Array(65).fill(rect), 'throw']) {
  const calls = [], text = { nodeType: 3 }, element = { childNodes: [text], firstChild: text };
  const document = { createRange: () => { let target; return { selectNodeContents(value) { target = value; }, getClientRects() { calls.push(target === text ? 'text' : 'element'); if (result === 'throw') throw new Error(secret); return result; } }; } };
  const Element = function() {};
  Element.prototype.getClientRects = function() { assert.equal(this, element); calls.push('box'); return [rect]; };
  Element.prototype.checkVisibility = function() { assert.equal(this, element); calls.push('native'); return false; };
  const measure = new Function('document', 'Element', `return (${measureControlGeometry.toString()});`)(document, Element);
  const value = measure(element); assert.deepEqual(calls, ['element', 'box', 'text', 'element', 'native']);
  const expected = result === 'throw' || result.length > 64 || result.some(row => !Object.values(row).every(Number.isFinite)) ? 'error' : result.length ? 'positive' : 'empty';
  assert.equal(value.initialElementRange, expected); assert.equal(value.textNodeRange, expected); assert.equal(value.repeatElementRange, expected); assert.equal(value.ownBox, 'positive'); assert.equal(value.native, 'false');
  element.childNodes.push(text); assert.equal(measure(element).textNodeRange, 'error');
 }
});

test('diagnostic cancellation closes a late context and cannot route spawn or publish afterward', async () => {
 let resolveContext; const lateContext = new Promise(resolve => { resolveContext = resolve; });
 const h = geometryDiagnosticHarness({ lateContext }), controller = new AbortController();
 const pending = diagnosticRun(h, { signal: controller.signal });
 await new Promise(resolve => setImmediate(resolve)); controller.abort(); assert.equal(await pending, null);
 resolveContext(); await new Promise(resolve => setImmediate(resolve));
 assert.deepEqual(h.calls, [['context', 0], ['close', 0]]);
 const already = geometryDiagnosticHarness(); assert.equal(await diagnosticRun(already, { signal: controller.signal }), null); assert.equal(already.calls.length, 0);
});

test('diagnostic budget expiry after in-flight context creation closes it before further work', async () => {
 let time = 0, resolveContext; const lateContext = new Promise(resolve => { resolveContext = resolve; });
 const h = geometryDiagnosticHarness({ lateContext });
 const pending = diagnosticRun(h, { now: () => time });
 await new Promise(resolve => setImmediate(resolve)); time = geometryDiagnosticBudgetMs; resolveContext();
 assert.deepEqual(await pending, { schema: 'synthetic-visibility-geometry.v1', status: 'unavailable', reason: 'budget' });
 assert.deepEqual(h.calls, [['context', 0], ['close', 0]]);
});

test('cancellation interrupts uncertain diagnostic cleanup without starting another context', async () => {
 let finishClose; const closePending = new Promise(resolve => { finishClose = resolve; });
 const h = geometryDiagnosticHarness({ closePending }), controller = new AbortController();
 const pending = diagnosticRun(h, { signal: controller.signal });
 await new Promise(resolve => setImmediate(resolve)); controller.abort(); assert.equal(await pending, null);
 finishClose(); await new Promise(resolve => setImmediate(resolve));
 assert.equal(h.calls.filter(row => row[0] === 'context').length, 1); assert.equal(h.calls.filter(row => row[0] === 'close').length, 1);
});

test('wrapper preserves the original failure stage and starts diagnostics only after confirmed original close', async () => {
 for (const mode of ['empty', 'expected', 'wrong-native', 'cleanup', 'cancelled', 'unregistered', 'disconnected']) {
  const h = visibilityControlHarness(mode === 'cleanup' || mode === 'cancelled' || mode === 'unregistered' || mode === 'disconnected' ? 'empty' : mode, mode === 'cleanup' ? { setup: 'close' } : {});
  const d = geometryDiagnosticHarness(), createOriginal = h.browser.newContext; let creates = 0;
  h.browser.newContext = async options => { if (creates++ === 0) return createOriginal(options); assert(h.closed()); return d.browser.newContext(options); };
  h.browser.isConnected = () => mode !== 'disconnected';
  const originalPrivacy = h.assertPublicSafe; h.assertPublicSafe = (...args) => args[1].diagnostic ? d.assertPublicSafe(...args) : originalPrivacy(...args);
  const controller = new AbortController(); if (mode === 'cancelled') controller.abort();
  if (mode !== 'unregistered') registerVisibilityDiagnosticSignal(h.browser, controller.signal);
  if (mode === 'expected') assert.equal((await withHostedFixture(() => diagnosticControls(h))).passed, true);
  else await assert.rejects(() => withHostedFixture(() => diagnosticControls(h)));
  if (mode === 'empty') {
   assert.equal(visibilityDiagnosticFor(h.browser).status, 'complete'); assert.equal(creates, 16);
   assert.equal(h.marks.at(-1).stage, 'visibility-control-closed-body-range-empty');
  } else { assert.equal(visibilityDiagnosticFor(h.browser), null); assert.equal(creates, 1); }
 }
});

test('diagnostic wrapper is source-bound while the original control and production capture bodies remain untouched', async () => {
 assert(compiled.sourceInputs.some(row => row.file === 'web/scripts/windows-enrollment-visibility-diagnostics.mjs'));
 const runner = await readFile(new URL('./run-windows-enrollment-ci.mjs', import.meta.url), 'utf8');
 assert.match(runner, /lifecycle\.abort\(\); reject\(new Error\('capture deadline'\)\); }, 120000/);
 assert(runner.indexOf('lifecycle.abort(); clearTimeout(timer)') < runner.indexOf('await browser?.close()'));
 assert(runner.indexOf('raw diagnostics withheld.') < runner.indexOf('Synthetic visibility geometry diagnostic'));
 const source = await readFile(new URL('./windows-enrollment-visibility-diagnostics.mjs', import.meta.url), 'utf8');
 assert.doesNotMatch(source, /\.screenshot\(|\.setContent\(|\.addStyleTag\(|\.continue\(|innerHTML\s*=|outerHTML\s*=|\.open\s*=|\.textContent\s*=/);
});

test('hard diagnostic timer bounds an unresolved context and closes its late result', async t => {
 t.mock.timers.enable({ apis: ['setTimeout'] });
 let resolveContext; const lateContext = new Promise(resolve => { resolveContext = resolve; });
 const h = geometryDiagnosticHarness({ lateContext }), pending = diagnosticRun(h);
 await new Promise(resolve => setImmediate(resolve)); t.mock.timers.tick(geometryDiagnosticBudgetMs);
 assert.deepEqual(await pending, { schema: 'synthetic-visibility-geometry.v1', status: 'unavailable', reason: 'budget' });
 resolveContext(); await new Promise(resolve => setImmediate(resolve));
 assert.deepEqual(h.calls, [['context', 0], ['close', 0]]);
});

test('hard diagnostic timer bounds unresolved cleanup and cannot advance another probe', async t => {
 t.mock.timers.enable({ apis: ['setTimeout'] });
 let finishClose; const closePending = new Promise(resolve => { finishClose = resolve; });
 const h = geometryDiagnosticHarness({ closePending }), pending = diagnosticRun(h);
 await new Promise(resolve => setImmediate(resolve)); t.mock.timers.tick(geometryDiagnosticBudgetMs);
 assert.deepEqual(await pending, { schema: 'synthetic-visibility-geometry.v1', status: 'unavailable', reason: 'budget' });
 finishClose(); await new Promise(resolve => setImmediate(resolve));
 assert.equal(h.calls.filter(row => row[0] === 'context').length, 1); assert.equal(h.calls.filter(row => row[0] === 'close').length, 1);
});

test('positive identifier controls prime synthetic layout before Range; the empty-secret negative stays Range-first', () => {
 for (const prime of [true, false]) {
  const calls = []; let laidOut = false;
  const rect = { x: 0, y: 0, width: 12, height: 8 };
  const element = {};
  const context = {
   Element: { prototype: {
    getClientRects() { calls.push('box'); laidOut = true; return [rect]; },
    checkVisibility() { calls.push('native'); return false; },
   } },
   document: { createRange() { return {
    selectNodeContents(node) { assert.equal(node, element); },
    getClientRects() { calls.push('range'); return laidOut ? [rect] : []; },
   }; } }, element, prime,
  };
  const actual = runInNewContext(`(${measureVisibilityControl.toString()})(element, prime)`, context);
  assert.equal(actual.positiveRange, prime);
  assert.equal(actual.positiveBox, true);
  assert.equal(actual.native, false);
  assert.deepEqual(calls, prime ? ['box', 'range', 'box', 'native'] : ['range', 'box', 'native']);
 }
});

test('static invented capture clock is installed and paused at fixture+100ms before navigation', async () => {
 const calls = [];
 await prepareSyntheticCaptureClock({ clock: {
  install: async ({time}) => calls.push(['install', time.getTime()]),
  pauseAt: async time => calls.push(['pause', time.getTime()]),
 } });
 assert.deepEqual(calls, [['install', Date.parse(now)], ['pause', Date.parse(now) + 100]]);
 const source = await readFile(new URL('./capture-windows-enrollment.mjs', import.meta.url), 'utf8');
 const body = source.slice(source.indexOf('export async function capture({'));
 assert(body.indexOf('await prepareSyntheticCaptureClock(page)') < body.indexOf('await page.goto(origin'));
 assert.match(disclosure, /clock is fixed.*static screenshots only/);
 assert.match(disclosure, /not runtime expiry or timer acceptance/);
 assert.match(disclosure, /optional invitation-token path, not Rust automatic-registration/);
});
