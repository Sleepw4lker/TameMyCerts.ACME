// Exercises Test-ShippedMigrations.mjs against throwaway git repositories, each with a migrations
// directory shaped like the real one and, where a test needs it, a release tag. No network and no
// dependencies - node:test and git only - so it runs on the development machine and in build.yml.
//
//   node --test build/Test-ShippedMigrations.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const script = join(dirname(fileURLToPath(import.meta.url)), 'Test-ShippedMigrations.mjs');
const migrations = 'src/TameMyCerts.Acme.Persistence/Schema/Migrations';
const initial = `${migrations}/20261026085858_InitialSchema.cs`;
const initialDesigner = `${migrations}/20261026085858_InitialSchema.Designer.cs`;
const snapshot = `${migrations}/AcmeDbContextModelSnapshot.cs`;

// A repository whose first commit holds the initial migration, its Designer file and the
// snapshot. Local configuration only, so the developer's own git settings (signing, hooks,
// line endings) change nothing.
function repository(t) {
    const root = mkdtempSync(join(tmpdir(), 'shipped-migrations-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));

    const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    git('init', '--quiet');
    for (const [name, value] of [['user.name', 'Test'], ['user.email', 'test@example.invalid'], ['commit.gpgsign', 'false'],
        ['tag.gpgsign', 'false'], ['core.autocrlf', 'false'], ['core.hooksPath', join(root, '.git', 'no-hooks')]]) {
        git('config', name, value);
    }

    const repo = {
        root,
        git,
        write(path, content) {
            mkdirSync(join(root, dirname(path)), { recursive: true });
            writeFileSync(join(root, path), content);
            return repo;
        },
        remove(path) { rmSync(join(root, path)); return repo; },
        move(from, to) { renameSync(join(root, from), join(root, to)); return repo; },
        commit(message) { git('add', '--all'); git('commit', '--quiet', '--allow-empty', '-m', message); return repo; },
        tag(name) { git('tag', '--annotate', name, '-m', name); return repo; },
        // Points origin/main at a revision, as a clone's fetch of main would.
        main(revision = 'HEAD') { git('update-ref', 'refs/remotes/origin/main', revision); return repo; },
        check(cwd = root) {
            const run = spawnSync(process.execPath, [script], { cwd, encoding: 'utf8' });
            return { status: run.status, output: run.stdout + run.stderr };
        },
    };

    return repo
        .write(initial, 'public partial class InitialSchema : Migration { }\n')
        .write(initialDesigner, '[Migration("20261026085858_InitialSchema")] partial class InitialSchema { }\n')
        .write(snapshot, 'partial class AcmeDbContextModelSnapshot { }\n')
        .write('README.md', 'A repository.\n')
        .commit('The initial schema');
}

function released(t) {
    return repository(t).tag('v1.0.0');
}

function assertPasses(result) {
    assert.equal(result.status, 0, result.output);
    return result.output;
}

function assertFails(result, ...expected) {
    assert.equal(result.status, 1, result.output);
    for (const each of expected) assert.match(result.output, each);
    assert.match(result.output, /dotnet ef migrations add/);
    assert.match(result.output, /docs\/contributing\.md/);
    return result.output;
}

test('passes and says no release is tagged when there is no tag', (t) => {
    const output = assertPasses(repository(t).main().write(initial, 'edited\n').commit('Regenerated').check());
    assert.match(output, /no release has been tagged \(no v<major>\.<minor>\.<patch> tag is reachable from HEAD or origin\/main\)/);
    assert.doesNotMatch(output, /not available/);
});

test('says so when origin/main is not there, and checks against the tag HEAD reaches', (t) => {
    const output = assertFails(released(t).write(initial, 'edited\n').commit('Edited').check(), /changed since v1\.0\.0/);
    assert.match(output, /origin\/main is not available here, so only the release tags reachable from HEAD are considered/);
});

test('ignores a hyphenated tag, so a release candidate alone is no release', (t) => {
    const output = assertPasses(repository(t).tag('v1.0.0-rc.1').write(initial, 'edited\n').commit('Regenerated').check());
    assert.match(output, /no release has been tagged/);
});

test('ignores a tag that is not reachable from HEAD', (t) => {
    const repo = repository(t);
    repo.git('checkout', '--quiet', '-b', 'release');
    repo.commit('Released elsewhere').tag('v1.0.0');
    repo.git('checkout', '--quiet', '-');
    const output = assertPasses(repo.write(initial, 'edited\n').commit('Regenerated').check());
    assert.match(output, /no release has been tagged/);
});

test('passes when the shipped migrations are left alone', (t) => {
    const output = assertPasses(released(t).write('README.md', 'Changed.\n').commit('Something else').check());
    assert.match(output, /the 2 migration files v1\.0\.0 shipped are unchanged/);
});

test('passes on the tagged commit itself', (t) => {
    assertPasses(released(t).check());
});

test('passes when it is run from a subdirectory', (t) => {
    const repo = released(t);
    assertPasses(repo.check(join(repo.root, migrations)));
});

test('fails when a shipped migration is changed', (t) => {
    const output = assertFails(released(t).write(initial, 'edited\n').commit('Edited').check(),
        /20261026085858_InitialSchema\.cs: changed since v1\.0\.0/);
    assert.match(output, /1 problem\(s\)/);
});

test("fails when a shipped migration's Designer file is changed", (t) => {
    assertFails(released(t).write(initialDesigner, 'edited\n').commit('Edited').check(),
        /20261026085858_InitialSchema\.Designer\.cs: changed since v1\.0\.0/);
});

test('fails when a shipped migration is deleted', (t) => {
    assertFails(released(t).remove(initial).remove(initialDesigner).commit('Deleted').check(),
        /20261026085858_InitialSchema\.cs: deleted/,
        /20261026085858_InitialSchema\.Designer\.cs: deleted/);
});

test('fails when a shipped migration is renamed', (t) => {
    const renamed = `${migrations}/20261026085858_FirstSchema.cs`;
    const output = assertFails(released(t).move(initial, renamed).commit('Renamed').check(),
        /20261026085858_InitialSchema\.cs: renamed to .*20261026085858_FirstSchema\.cs since v1\.0\.0/);
    assert.doesNotMatch(output, /FirstSchema\.cs: added/);
});

test('fails when a shipped migration is moved and regenerated under a new timestamp', (t) => {
    assertFails(released(t)
        .remove(initial).remove(initialDesigner)
        .write(`${migrations}/20270101000000_InitialSchema.cs`, 'regenerated\n')
        .write(`${migrations}/20270101000000_InitialSchema.Designer.cs`, 'regenerated\n')
        .commit('Regenerated').check(),
    /20261026085858_InitialSchema\.cs: deleted/);
});

test('fails when a migration added since the tag is stamped before the newest shipped one', (t) => {
    assertFails(released(t)
        .write(`${migrations}/20261001000000_AddOrders.cs`, 'older\n')
        .write(`${migrations}/20261001000000_AddOrders.Designer.cs`, 'older\n')
        .commit('Added an older migration').check(),
    /20261001000000_AddOrders\.cs: added since v1\.0\.0 with the timestamp 20261001000000, which is not after 20261026085858/,
    /20261001000000_AddOrders\.Designer\.cs: added since v1\.0\.0/);
});

test('fails when a migration added since the tag carries the same timestamp as the newest shipped one', (t) => {
    assertFails(released(t).write(`${migrations}/20261026085858_AddOrders.cs`, 'same\n').commit('Added').check(),
        /20261026085858_AddOrders\.cs: added since v1\.0\.0 with the timestamp 20261026085858/);
});

test('passes when a newer migration is added with the snapshot', (t) => {
    const output = assertPasses(released(t)
        .write(`${migrations}/20261201000000_AddOrders.cs`, 'newer\n')
        .write(`${migrations}/20261201000000_AddOrders.Designer.cs`, 'newer\n')
        .write(snapshot, 'partial class AcmeDbContextModelSnapshot { /* orders */ }\n')
        .commit('Added a migration').check());
    assert.match(output, /sorts after 20261026085858/);
});

test('passes when only the snapshot changes', (t) => {
    assertPasses(released(t).write(snapshot, 'partial class AcmeDbContextModelSnapshot { /* changed */ }\n').commit('Snapshot').check());
});

test('passes when the snapshot is deleted', (t) => {
    assertPasses(released(t).remove(snapshot).commit('Snapshot gone').check());
});

test('checks against the newest release tag, so a later release freezes the migrations it added', (t) => {
    const added = `${migrations}/20261201000000_AddOrders.cs`;
    const repo = released(t).write(added, 'newer\n').commit('Added a migration').tag('v1.1.0');

    assertPasses(repo.write('README.md', 'Changed.\n').commit('Something else').check());
    assertFails(repo.write(added, 'edited\n').commit('Edited').check(),
        /20261201000000_AddOrders\.cs: changed since v1\.1\.0/);
});

test('reads a lightweight release tag as a release too, as the version does', (t) => {
    const repo = repository(t);
    repo.git('tag', 'v1.0.0');
    assertFails(repo.write(initial, 'edited\n').commit('Edited').check(), /changed since v1\.0\.0/);
});

test('refuses a shallow clone instead of passing for want of a tag', (t) => {
    const repo = released(t).write('README.md', 'Changed.\n').commit('Something else');
    const clone = join(repo.root, 'shallow');
    execFileSync('git', ['clone', '--quiet', '--depth', '1', `file://${repo.root.replaceAll('\\', '/')}`, clone], { stdio: 'ignore' });

    const result = repo.check(clone);
    assert.equal(result.status, 2, result.output);
    assert.match(result.output, /shallow clone/);
});

// main has moved on to v1.1.0, which shipped AddOrders; the branch was cut at v1.0.0 and has not
// merged main since, as a pull request's checkout of its head has not.
function branchBehindRelease(t) {
    const repo = released(t);
    repo.git('branch', 'feature');
    repo.write(`${migrations}/20261201000000_AddOrders.cs`, 'orders\n')
        .write(`${migrations}/20261201000000_AddOrders.Designer.cs`, 'orders\n')
        .commit('Added a migration').tag('v1.1.0').main();
    repo.git('checkout', '--quiet', 'feature');
    return repo;
}

test('checks a branch cut before the newest release against the release on origin/main', (t) => {
    const output = assertFails(branchBehindRelease(t)
        .write(`${migrations}/20261115000000_AddInvoices.cs`, 'invoices\n')
        .write(`${migrations}/20261115000000_AddInvoices.Designer.cs`, 'invoices\n')
        .commit('Added a migration older than the release').check(),
    /20261115000000_AddInvoices\.cs: added since v1\.1\.0 with the timestamp 20261115000000, which is not after 20261201000000/);
    assert.match(output, /2 problem\(s\) against v1\.1\.0/);
    assert.doesNotMatch(output, /not available/);
});

test('does not count a migration the newer release added as deleted by a branch that never had it', (t) => {
    const output = assertPasses(branchBehindRelease(t)
        .write(`${migrations}/20261215000000_AddInvoices.cs`, 'invoices\n')
        .commit('Added a newer migration').check());
    assert.match(output, /v1\.1\.0 shipped are unchanged, and every migration added since sorts after 20261201000000/);
});

test('fails when a branch cut before the newest release changes a migration that release shipped', (t) => {
    assertFails(branchBehindRelease(t).write(initial, 'edited\n').commit('Edited').check(),
        /20261026085858_InitialSchema\.cs: changed since v1\.1\.0/);
});

test('fails when a branch cut before the newest release deletes a migration that release shipped', (t) => {
    assertFails(branchBehindRelease(t).remove(initial).commit('Deleted').check(),
        /20261026085858_InitialSchema\.cs: deleted .*since v1\.1\.0/);
});

test('fails when a branch cut before the newest release renames a migration that release shipped', (t) => {
    assertFails(branchBehindRelease(t).move(initial, `${migrations}/20261026085858_FirstSchema.cs`).commit('Renamed').check(),
        /20261026085858_InitialSchema\.cs: renamed to .*20261026085858_FirstSchema\.cs since v1\.1\.0/);
});

test('takes the tag HEAD reaches when it is newer than the one origin/main reaches', (t) => {
    const added = `${migrations}/20261201000000_AddOrders.cs`;
    const repo = released(t).main().write(added, 'orders\n').commit('Added a migration').tag('v1.1.0');
    assertFails(repo.write(added, 'edited\n').commit('Edited').check(), /AddOrders\.cs: changed since v1\.1\.0/);
});

test('orders release tags by version, not by name', (t) => {
    const repo = released(t).tag('v1.9.0');
    repo.git('branch', 'feature');
    repo.write(`${migrations}/20261201000000_AddOrders.cs`, 'orders\n').commit('Added a migration').tag('v1.10.0').main();
    repo.git('checkout', '--quiet', 'feature');
    assertFails(repo.write(`${migrations}/20261115000000_AddInvoices.cs`, 'invoices\n').commit('Added').check(),
        /added since v1\.10\.0/);
});

test('refuses a directory that is not a git repository', (t) => {
    const outside = mkdtempSync(join(tmpdir(), 'shipped-migrations-outside-'));
    t.after(() => rmSync(outside, { recursive: true, force: true }));

    const run = spawnSync(process.execPath, [script], { cwd: outside, encoding: 'utf8', env: { ...process.env, GIT_CEILING_DIRECTORIES: dirname(outside) } });
    assert.equal(run.status, 2, run.stdout + run.stderr);
    assert.match(run.stdout, /not a git repository/);
});
