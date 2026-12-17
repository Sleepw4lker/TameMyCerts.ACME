# changelog.d

A pull request with a user-visible change records it here, as a file of its own, and does not edit
`CHANGELOG.md`. Before a release, `build/Collect-Changelog.ps1` moves every file of this folder into
the `## [Unreleased]` section of `CHANGELOG.md` and deletes it. This README is not one of them.

The file name is `<issue>-<words>.<section>.md`: the issue the change answers, a few lowercase words
joined by dashes, and the Keep a Changelog section the entry belongs in, one of `added`, `changed`,
`deprecated`, `removed`, `fixed` or `security`, as in 1898-template-autoenroll.fixed.md.

The file holds one or more entries written as `CHANGELOG.md` writes them: each starts with `- ` in
the first column, its continuation lines are indented by two spaces, lines are wrapped as the file
wraps them, and no blank line separates the entries. Write for the people running the ACME Server,
not as a copy of the commit message. `CHANGELOG.md` is part of the User Guide, so a fragment holds
ASCII punctuation only, as the guide does.

`./build/Collect-Changelog.ps1 -WhatIf` checks every fragment and shows where it would go, changing
nothing. CI runs the same check on every pull request, and a release tag fails while a fragment is
left in this folder.
