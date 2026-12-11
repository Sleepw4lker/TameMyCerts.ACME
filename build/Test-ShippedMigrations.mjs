// Fails when a migration that the newest release tag contains has been changed, deleted or
// renamed since, or when a migration added since that tag sorts at or before the newest one it
// contains. An installed ACME Server's database records the migrations applied to it by name, and
// EF Core applies the rest in the order of their timestamps: an edited shipped migration never
// runs again on a database that has it, and an older-stamped new one runs out of order or not at
// all. The model snapshot (AcmeDbContextModelSnapshot.cs) is not shipped as a migration and may
// change.
//
//   node build/Test-ShippedMigrations.mjs
//
// Run from anywhere inside the repository. It compares the committed HEAD with the newest release
// tag, a tag matching v<major>.<minor>.<patch>, the same match as ComputeVersionFromGit in
// Directory.Build.props (a hyphenated tag such as v1.0.0-rc.1 is not a release). That is the
// newer of the newest one reachable from HEAD and the newest one reachable from origin/main: a
// pull request's run checks out the branch head, not a merge, and a branch cut before the latest
// release would otherwise be checked against an older one and only fail on main after the merge.
// Against a tag HEAD does not reach, it counts only what the branch did since it left that tag's
// history (the merge base): a migration the branch never had is not one it deleted. Without
// origin/main (a clone with no such remote branch) it says so and uses HEAD's tag alone. With no
// release tag nothing has shipped, and it passes saying so. It needs the full history and the
// tags, so a shallow clone fails rather than passing for want of a tag.
//
// Exit codes: 0 passes, 1 a shipped migration was touched or overtaken, 2 it could not check.
//
// Node and git only, nothing to install. Its own tests: node --test build/Test-ShippedMigrations.test.mjs

import { execFileSync } from 'node:child_process';

const migrationsDirectory = 'src/TameMyCerts.Acme.Persistence/Schema/Migrations';
const migrationFile = /^(\d{14})_\w+?(\.Designer)?\.cs$/;
const addMigration = 'dotnet ef migrations add <PascalCaseName> --project src/TameMyCerts.Acme.Persistence --output-dir Schema/Migrations';

class CannotCheck extends Error {}

function git(cwd, args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function repositoryRoot() {
    try {
        return git(process.cwd(), ['rev-parse', '--show-toplevel']).trim();
    } catch (error) {
        throw new CannotCheck(`this is not a git repository: ${error.stderr || error.message}`.trim());
    }
}

const mainBranch = 'origin/main';

function describe(root, revision) {
    try {
        return git(root, ['describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*.[0-9]*.[0-9]*', '--exclude', '*-*', revision]).trim();
    } catch {
        return null;
    }
}

function hasRevision(root, revision) {
    try {
        git(root, ['rev-parse', '--verify', '--quiet', `${revision}^{commit}`]);
        return true;
    } catch {
        return false;
    }
}

// Orders release tags by their version numbers, field by field.
function compareVersions(left, right) {
    const fields = (tag) => (tag.match(/\d+/g) ?? []).map(Number);
    const [a, b] = [fields(left), fields(right)];
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
        const difference = (a[i] ?? 0) - (b[i] ?? 0);
        if (difference !== 0) return difference;
    }
    return 0;
}

// The newest release tag reachable from HEAD or from origin/main, or null when there is none, and
// whether origin/main was there to look at. describe fails both when no tag matches and on a real
// error, so a real error has to be ruled out first.
function newestReleaseTag(root) {
    git(root, ['rev-parse', '--verify', 'HEAD^{commit}']);
    if (git(root, ['rev-parse', '--is-shallow-repository']).trim() === 'true') {
        throw new CannotCheck('this is a shallow clone, which carries no tags; check out with the full history (fetch-depth: 0).');
    }

    const mainAvailable = hasRevision(root, `refs/remotes/${mainBranch}`);
    const candidates = [describe(root, 'HEAD'), mainAvailable ? describe(root, mainBranch) : null].filter(Boolean);
    const tag = candidates.sort(compareVersions).at(-1) ?? null;
    return { tag, mainAvailable };
}

// Every file under the migrations directory at a revision, path -> blob id. Blob ids only, so a
// blob-filtered clone needs nothing fetched.
function filesAt(root, revision) {
    const files = new Map();
    for (const entry of git(root, ['ls-tree', '-r', '-z', revision, '--', `${migrationsDirectory}/`]).split('\0')) {
        const match = /^\d+ blob ([0-9a-f]+)\t(.+)$/.exec(entry);
        if (match) files.set(match[2], match[1]);
    }
    return files;
}

function migrationTimestamp(path) {
    const match = migrationFile.exec(path.slice(path.lastIndexOf('/') + 1));
    return match ? match[1] : null;
}

// What HEAD did to the migrations a tag contains: a list of offences, each naming its file and the
// rule it broke. base is what HEAD's history held where it left the tag's (the tag itself when
// HEAD reaches it): a file HEAD still has as it was there, or never had, is not HEAD's doing.
function offences(shipped, head, tag, base) {
    const found = [];
    const renameTargets = new Set();

    const shippedMigrations = [...shipped].filter(([path]) => migrationTimestamp(path));
    for (const [path, blob] of shippedMigrations) {
        if (head.get(path) === blob) continue;
        if (!base.has(path) && !head.has(path)) continue;
        if (base.has(path) && base.get(path) === head.get(path)) continue;

        if (head.has(path)) {
            found.push(`${path}: changed since ${tag}, which shipped it.`);
            continue;
        }

        const target = [...head].find(([other, otherBlob]) => otherBlob === blob && !shipped.has(other));
        if (target) {
            renameTargets.add(target[0]);
            found.push(`${path}: renamed to ${target[0]} since ${tag}, which shipped it.`);
        } else {
            found.push(`${path}: deleted (or renamed and changed) since ${tag}, which shipped it.`);
        }
    }

    const newestShipped = shippedMigrations.map(([path]) => migrationTimestamp(path)).sort().at(-1);
    if (newestShipped) {
        for (const path of [...head.keys()].sort()) {
            const timestamp = migrationTimestamp(path);
            if (!timestamp || shipped.has(path) || renameTargets.has(path)) continue;
            if (timestamp <= newestShipped) {
                found.push(`${path}: added since ${tag} with the timestamp ${timestamp}, which is not after ${newestShipped}, the newest migration ${tag} shipped. EF Core applies migrations in timestamp order, so an upgraded database would skip it or apply it out of order.`);
            }
        }
    }

    return { found, shippedCount: shippedMigrations.length, newestShipped };
}

function main() {
    const root = repositoryRoot();
    const { tag, mainAvailable } = newestReleaseTag(root);
    if (!mainAvailable) {
        console.log(`Shipped migrations: ${mainBranch} is not available here, so only the release tags reachable from HEAD are considered; a newer release on main would be missed. Fetch it (git fetch origin main) to check against it too.`);
    }
    if (!tag) {
        console.log(`Shipped migrations: no release has been tagged (no v<major>.<minor>.<patch> tag is reachable from HEAD${mainAvailable ? ` or ${mainBranch}` : ''}), so no migration is frozen yet.`);
        return 0;
    }

    const base = git(root, ['merge-base', 'HEAD', tag]).trim();
    const { found, shippedCount, newestShipped } = offences(filesAt(root, tag), filesAt(root, 'HEAD'), tag, filesAt(root, base));
    if (found.length === 0) {
        console.log(`Shipped migrations: the ${shippedCount} migration files ${tag} shipped are unchanged, and every migration added since sorts after ${newestShipped ?? 'them'}.`);
        return 0;
    }

    console.log(`Shipped migrations: ${found.length} problem(s) against ${tag}:`);
    for (const offence of found) console.log(`  ${offence}`);
    console.log('');
    console.log('A migration a release contains is installed on databases that will only ever run the migrations');
    console.log('they have not applied yet. Never change, delete or rename one: put the change back, and make the');
    console.log('schema change as a new migration, committed with its Designer file and the updated snapshot');
    console.log(`(docs/contributing.md):\n\n  ${addMigration}`);
    return 1;
}

try {
    process.exitCode = main();
} catch (error) {
    const reason = error instanceof CannotCheck ? error.message : `${error.stderr || error.message}`.trim();
    console.log(`Shipped migrations: could not check: ${reason}`);
    process.exitCode = 2;
}
