// Exercises Test-UserGuideCharacters.mjs against small HTML pages written for each test. No network
// and no dependencies - node:test only - so it runs on the development machine and, before the check
// of the real guide, in the manual job of build.yml.
//
//   node --test build/Test-UserGuideCharacters.test.mjs
//
// The pages are written with escapes, so that this file holds no character the check rejects.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, 'Test-UserGuideCharacters.mjs');
const list = JSON.parse(readFileSync(join(here, 'user-guide-characters.json'), 'utf8'));

// Writes each page into a directory of its own and runs the check over them, in that order.
function check(t, ...pages) {
    const root = mkdtempSync(join(tmpdir(), 'user-guide-characters-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));

    const paths = pages.map((page, index) => {
        const path = join(root, `page${index + 1}.html`);
        writeFileSync(path, page, 'utf8');
        return path;
    });
    const run = spawnSync(process.execPath, [script, ...paths], { encoding: 'utf8' });
    return { status: run.status, lines: run.stdout.split('\n').filter(Boolean), stderr: run.stderr, paths };
}

// The hit lines, with the page's path shortened to its name.
function hits(result) {
    return result.lines
        .filter((line) => !line.startsWith('Found: '))
        .map((line) => line.replace(/^.*[\\/](page\d+\.html)/, '$1'));
}

function summary(result) {
    return result.lines.find((line) => line.startsWith('Found: '));
}

test('fails on an EN DASH and an ellipsis reference, and names each where it is', (t) => {
    const result = check(t, '<title>User Guide \u{2013} 1.0</title>\n<p>Wait&hellip;</p>\n');

    assert.equal(result.status, 1, result.lines.join('\n'));
    assert.deepEqual(hits(result), [
        'page1.html:1:19: U+2013 EN DASH',
        'page1.html:2:8: U+2026 HORIZONTAL ELLIPSIS',
    ]);
    assert.match(summary(result), /^Found: 2 \(in 1 of 1 pages\)\. /);
});

test('passes umlauts, written or as references, the allowed symbols and ASCII punctuation', (t) => {
    const result = check(t,
        '<!DOCTYPE html>\n<html lang="de">\n<head><title>\u{DC}ber die Pr\u{FC}fung</title></head>\n' +
        '<body><p>&Auml;nderung, &#252;bern&#xE4;chste Stra&szlig;e - &quot;Zertifikat&quot; &amp; &lt;mehr&gt;...</p>\n' +
        '<p>&sect; 4 &copy; 2026 TameMyCerts&reg; &trade; 20&deg; 5 &euro; e\u{301}</p></body>\n</html>\n');

    assert.equal(result.status, 0, result.lines.join('\n'));
    assert.deepEqual(result.lines, ['Found: 0. Every page holds allowed characters only (1 checked).']);
});

test('reads its allowed symbols and names from the list the documentation tests read', (t) => {
    const symbols = Object.keys(list.allowedSymbols).map((key) => String.fromCodePoint(parseInt(key.slice(2), 16)));
    assert.equal(symbols.length, 6);
    assert.equal(check(t, `<p>${symbols.join(' ')}</p>`).status, 0);

    const [key, name] = Object.entries(list.names)[0];
    const result = check(t, `<p>${String.fromCodePoint(parseInt(key.slice(2), 16))}</p>`);
    assert.deepEqual(hits(result), [`page1.html:1:4: ${key} ${name}`]);
});

test('names a character that has no name in the list by its code point alone', (t) => {
    assert.deepEqual(hits(check(t, '<p>\u{2605}</p>')), ['page1.html:1:4: U+2605']);
});

test('counts columns in characters of the page as written, a reference as long as it is written', (t) => {
    const result = check(t, 'one\r\n&amp;\u{1F600}x\u{2014}&#8212;&#x2014;\n');

    assert.deepEqual(hits(result), [
        'page1.html:2:6: U+1F600',
        'page1.html:2:8: U+2014 EM DASH',
        'page1.html:2:9: U+2014 EM DASH',
        'page1.html:2:16: U+2014 EM DASH',
    ]);
});

test('leaves out style and script elements, comments, data: URIs and the markup of tags', (t) => {
    const result = check(t,
        '<style>\nbody::before { content: "\u{2192}"; }\n</style>\n' +
        '<SCRIPT type="module">const a = "\u{2026}";</SCRIPT>\n' +
        '<!-- a comment \u{2013} not text -->\n' +
        '<img src="data:image/svg+xml;utf8,<svg>\u{2022}</svg>" alt="logo">\n' +
        '<p>plain</p>\n');

    assert.equal(result.status, 0, result.lines.join('\n'));
});

test('keeps the values of attributes, which a reader sees as a title or an alt text', (t) => {
    const result = check(t, '<a href="#a" title="Next \u{2192}">x</a>\n<img alt=\'a\u{A0}b\' src="x.png">\n');

    assert.deepEqual(hits(result), [
        'page1.html:1:26: U+2192 RIGHTWARDS ARROW',
        'page1.html:2:12: U+00A0 NO-BREAK SPACE',
    ]);
});

test('reports a reference it does not decode and one that names no character', (t) => {
    const result = check(t, '<p>&rarrw; &#x110000;</p>\n');

    assert.equal(result.status, 1);
    assert.deepEqual(hits(result), [
        'page1.html:1:4: &rarrw; is a reference this check does not decode; write the character or ASCII',
        'page1.html:1:12: &#x110000; names no character',
    ]);
});

test('reports control characters other than tab, line feed and carriage return', (t) => {
    assert.deepEqual(hits(check(t, '<p>a\tb\u{7F}c&#0;</p>')), ['page1.html:1:7: U+007F', 'page1.html:1:9: U+0000']);
});

test('checks every page it is given and counts the pages with hits', (t) => {
    const result = check(t, '<p>\u{201C}quoted\u{201D}</p>', '<p>fine</p>', '<p>&mdash;</p>');

    assert.equal(result.status, 1);
    assert.deepEqual(hits(result), [
        'page1.html:1:4: U+201C LEFT DOUBLE QUOTATION MARK',
        'page1.html:1:11: U+201D RIGHT DOUBLE QUOTATION MARK',
        'page3.html:1:4: U+2014 EM DASH',
    ]);
    assert.match(summary(result), /^Found: 3 \(in 2 of 3 pages\)\. /);
});

test('stops with exit code 2 when given no page or one it cannot read', (t) => {
    const none = spawnSync(process.execPath, [script], { encoding: 'utf8' });
    assert.equal(none.status, 2);
    assert.match(none.stderr, /^Usage: /);

    const missing = spawnSync(process.execPath, [script, join(tmpdir(), 'no-such-user-guide-page.html')], { encoding: 'utf8' });
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /^Cannot read /);
});
