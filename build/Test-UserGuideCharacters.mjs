// Fails when the built User Guide's HTML page holds a character the guide may not hold. The guide's
// sources are held to that rule by the documentation tests (DocumentationTests, the ASCII punctuation
// rule in AGENTS.md); this checks what Pandoc and the shared documentation templates add on top of
// them. Allowed are printable ASCII with tab, line feed and carriage return, the letters and
// combining marks of any script (so that umlauts pass), and the symbols build/user-guide-characters.json
// lists - the same file the documentation tests read, so that both hold the guide to one list.
//
//   node build/Test-UserGuideCharacters.mjs artifacts/manual/TameMyCerts.Acme-UserGuide-<version>.html ...
//
// What it checks is the page's text: <style> and <script> elements, comments, data: URIs and the tags
// themselves are left out, but the values of a tag's attributes are kept, because a title or an alt
// text is read too. Character references are decoded, and a hit is reported where its reference
// starts. The PDF is not checked: its text layer holds Typst's layout characters (break points,
// bullets, check boxes), which are rendering, not text.
//
// Prints one line per character found, path:line:column: U+XXXX NAME (both counted from 1, the column
// in characters of the page as written), then their count, and exits 1; exits 0 when there is none
// and 2 when it cannot read a page. Node only, no packages: the doc tools image the manual job runs in
// has nothing else.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const list = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'user-guide-characters.json'), 'utf8'));
const codePoint = (key) => parseInt(key.slice(2), 16);
const allowedSymbols = new Set(Object.keys(list.allowedSymbols).map(codePoint));
const names = new Map(Object.entries(list.names).map(([key, name]) => [codePoint(key), name]));

// The named references decoded: the markup's own, those of the allowed symbols and the umlauts, and
// the typographic ones a template is most likely to write. Any other is reported as written.
const entities = {
    amp: 0x26, lt: 0x3C, gt: 0x3E, quot: 0x22, apos: 0x27,
    sect: 0xA7, copy: 0xA9, reg: 0xAE, trade: 0x2122, deg: 0xB0, euro: 0x20AC,
    auml: 0xE4, ouml: 0xF6, uuml: 0xFC, Auml: 0xC4, Ouml: 0xD6, Uuml: 0xDC, szlig: 0xDF,
    nbsp: 0xA0, shy: 0xAD, middot: 0xB7, laquo: 0xAB, raquo: 0xBB, times: 0xD7,
    ndash: 0x2013, mdash: 0x2014, lsquo: 0x2018, rsquo: 0x2019, sbquo: 0x201A, ldquo: 0x201C,
    rdquo: 0x201D, bdquo: 0x201E, bull: 0x2022, hellip: 0x2026, rarr: 0x2192, minus: 0x2212,
    thinsp: 0x2009, zwsp: 0x200B, zwnj: 0x200C, zwj: 0x200D,
};

function allowed(code) {
    if (code < 0x80) {
        return (code >= 0x20 && code < 0x7F) || code === 0x09 || code === 0x0A || code === 0x0D;
    }
    return allowedSymbols.has(code) || /^[\p{L}\p{M}]$/u.test(String.fromCodePoint(code));
}

function label(code) {
    const hex = 'U+' + code.toString(16).toUpperCase().padStart(4, '0');
    return names.has(code) ? `${hex} ${names.get(code)}` : hex;
}

// Every character of a stretch replaced by a space, line feeds kept, so that what follows it keeps
// its line and column. One space per character, not per UTF-16 unit.
const blank = (text) => text.replace(/[^\n]/gu, ' ');

// The page with everything that is not its text blanked: comments, script and style elements, data:
// URIs in attribute values, and the tags, of which only the attribute values stay.
function text(page) {
    return page
        .replace(/<!--[\s\S]*?-->/g, blank)
        .replace(/<script\b[\s\S]*?<\/script\s*>/gi, blank)
        .replace(/<style\b[\s\S]*?<\/style\s*>/gi, blank)
        .replace(/<[!?/]?[A-Za-z][^"'>]*(?:(?:"[^"]*"|'[^']*')[^"'>]*)*>/g,
            (tag) => tag.replace(/"([^"]*)"|'([^']*)'|[^\n]/gu,
                (match, double, single) => {
                    const value = double ?? single;
                    if (value === undefined) return ' ';
                    return /^\s*data:/i.test(value) ? ` ${blank(value)} ` : ` ${value} `;
                }));
}

// The hits in a page: a character, or a character reference, the guide may not hold.
function check(path, page) {
    const hits = [];
    text(page).split('\n').forEach((line, index) => {
        // The column a token starts at, in characters of the line as written: a reference is one
        // token but as many columns as it has characters.
        let column = 1;
        for (const token of line.matchAll(/&(#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);|[\s\S]/gu)) {
            const reference = token[1];
            const where = `${path}:${index + 1}:${column}`;
            column += reference === undefined ? 1 : token[0].length;
            let code;
            if (reference === undefined) {
                code = token[0].codePointAt(0);
            } else if (reference[0] === '#') {
                code = reference[1] === 'x' || reference[1] === 'X'
                    ? parseInt(reference.slice(2), 16) : parseInt(reference.slice(1), 10);
                if (code > 0x10FFFF) {
                    hits.push(`${where}: ${token[0]} names no character`);
                    continue;
                }
            } else if (Object.hasOwn(entities, reference)) {
                code = entities[reference];
            } else {
                hits.push(`${where}: ${token[0]} is a reference this check does not decode; write the character or ASCII`);
                continue;
            }
            if (!allowed(code)) hits.push(`${where}: ${label(code)}`);
        }
    });
    return hits;
}

function main(paths) {
    if (paths.length === 0) {
        console.error('Usage: node build/Test-UserGuideCharacters.mjs <page.html> ...');
        return 2;
    }

    let found = 0;
    let files = 0;
    for (const path of paths) {
        let page;
        try {
            page = readFileSync(path, 'utf8');
        } catch (error) {
            console.error(`Cannot read ${path}: ${error.message}`);
            return 2;
        }
        const hits = check(path, page);
        for (const hit of hits) console.log(hit);
        found += hits.length;
        files += hits.length > 0 ? 1 : 0;
    }

    if (found > 0) {
        console.log(`Found: ${found} (in ${files} of ${paths.length} pages). The User Guide holds ASCII punctuation only. ` +
            'Find the template, filter or source that writes these and write ASCII instead: \' - \' for a dash, ' +
            '\'"\' and "\'" for quotation marks, \'...\' for an ellipsis. Letters with their accents and the ' +
            'symbols in build/user-guide-characters.json are allowed.');
        return 1;
    }

    console.log(`Found: 0. Every page holds allowed characters only (${paths.length} checked).`);
    return 0;
}

process.exitCode = main(process.argv.slice(2));
