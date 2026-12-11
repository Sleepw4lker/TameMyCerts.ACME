#!/bin/sh

# Builds the User Guide - one HTML page and one PDF - from docs/operations and docs/clients with
# Pandoc and Typst (ADR 0034, ADR 0040). Runs the same locally (Git Bash, with pandoc and typst on
# PATH) and in CI (the `manual` job of .forgejo/workflows/build.yml).
#
# The templates, fonts, logo and filters are the TameMyCerts documentation templates, a submodule
# at build/doc-templates; `git submodule update --init` fetches them. The guide's own texts are in
# build/user-guide.yaml.
#
#   sh build/Build-Manual.sh [major.minor]
#
# Without an argument the version is the newest release tag's major.minor, as ComputeVersionFromGit
# in Directory.Build.props finds it, or the seed there when no tag is reachable. The guide applies
# to a minor version; the build number is the installer's business.
#
# Writes artifacts/manual/TameMyCerts.Acme-UserGuide-<version>.html and .pdf.

set -e

cd "$(dirname "$0")/.."

VERSION="$1"

if [ -z "$VERSION" ]; then
    VERSION=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' 2>/dev/null \
        | sed -E 's/^v([0-9]+\.[0-9]+)\..*$/\1/') || true
fi

if [ -z "$VERSION" ]; then
    MAJOR=$(sed -nE 's|.*<VersionSeedMajor>([0-9]+)</VersionSeedMajor>.*|\1|p' Directory.Build.props)
    MINOR=$(sed -nE 's|.*<VersionSeedMinor>([0-9]+)</VersionSeedMinor>.*|\1|p' Directory.Build.props)
    VERSION="$MAJOR.$MINOR"
fi

if ! echo "$VERSION" | grep -qE '^[0-9]+\.[0-9]+$'; then
    echo "The guide's version must be major.minor, not '$VERSION'." >&2
    exit 1
fi

if [ ! -d docs/operations ] || [ ! -d docs/clients ]; then
    echo "The User Guide sources are not part of this distribution (docs/operations and docs/clients" >&2
    echo "are missing). The guide is published as HTML at https://docs.tamemycerts.com (ADR 0040)." >&2
    exit 1
fi

T=build/doc-templates

if [ ! -f "$T/site-template.html" ]; then
    echo "The documentation templates are missing from $T. Run: git submodule update --init" >&2
    exit 1
fi

echo "Building the User Guide for version $VERSION..."

OUT=artifacts/manual
NAME="TameMyCerts.Acme-UserGuide-$VERSION"
BUILD_DATE=$(date +%Y-%m-%d)

# Emptied rather than removed: on Windows a directory that a viewer or a shell has open cannot be
# removed, while its files can.
mkdir -p "$OUT"
rm -rf "${OUT:?}"/*

# The chapters, in the order of README's documentation table: what the ACME Server is, how it
# proves control of a name and how it tells clients when to renew; the order of a deployment; the
# network it needs; the CA, because a deployment with no Servable Published Template serves nothing;
# installing, configuring and securing it; onboarding clients, and how a client lands on a Certificate
# Template; running it; and last, troubleshooting, the reasoning behind the implementation, what is
# known of how AD CS and the clients behave, and how it conforms to the standards. The appendix closes
# the guide with the
# glossary, the software and cryptographic bills of materials, the changelog and, always last, the licensing of the
# software and of the guide itself.
# chapters.lua gives each chapter its file's basename as anchor, and a README its directory's name.
FILES="
docs/operations/introduction.md
docs/operations/quick-start.md
docs/operations/challenges.md
docs/operations/renewal-information.md
docs/operations/deployment-overview.md
docs/operations/preparing-the-environment.md
docs/operations/certification-authority.md
docs/operations/installation.md
docs/operations/configuration.md
docs/operations/security.md
docs/operations/data-protection.md
docs/clients/README.md
docs/clients/certbot.md
docs/clients/posh-acme.md
docs/clients/simple-acme.md
docs/clients/lego.md
docs/clients/acme-sh.md
docs/clients/dehydrated.md
docs/clients/caddy.md
docs/clients/mod-md.md
docs/clients/traefik.md
docs/clients/cert-manager.md
docs/clients/ansible.md
docs/operations/template-selection.md
docs/operations/audit-events.md
docs/operations/audit-channel.md
docs/operations/admin-events.md
docs/operations/diagnostic-log.md
docs/operations/health.md
docs/operations/database-sizing.md
docs/operations/backup.md
docs/operations/troubleshooting.md
docs/operations/technical-reference.md
docs/operations/standards-conformance.md
docs/operations/appendix.md
docs/operations/glossary.md
docs/operations/settings-reference.md
docs/operations/software-bill-of-materials.md
docs/operations/cryptographic-bill-of-materials.md
CHANGELOG.md
docs/operations/licensing.md
"

# The client pages are sections of the onboarding chapter, and the pages after the appendix's own
# are sections of the appendix, rather than chapters of their own: chapters.lua moves their
# headings down one level.
SUBCHAPTERS=""
IN_APPENDIX=""
for FILE in $FILES; do
    if [ -n "$IN_APPENDIX" ]; then
        SUBCHAPTERS="$SUBCHAPTERS --metadata=subchapters:$FILE"
        continue
    fi
    case "$FILE" in
        docs/operations/appendix.md) IN_APPENDIX=1 ;;
        docs/clients/README.md) ;;
        docs/clients/*) SUBCHAPTERS="$SUBCHAPTERS --metadata=subchapters:$FILE" ;;
    esac
done

# The guide is published and the ADRs are not, so citing one would send a reader somewhere they
# cannot follow. The reasoning a reader needs is in the pages, and the rest in
# technical-reference.md; a citation that creeps back in fails the build here.
# shellcheck disable=SC2086
if grep -nE 'ADR[ -]?[0-9]{4}|docs/adr|\bADRs?\b' $FILES >&2; then
    echo "The lines above cite ADRs, which the published User Guide does not include." >&2
    exit 1
fi

# The sources hold ASCII punctuation only (the documentation tests enforce it), and Pandoc's
# markdown reader would otherwise add typographic characters of its own: its smart extension turns
# straight quotation marks into curly ones, three dots into an ellipsis and -- or --- into dashes.
# Both calls below read with it turned off, so the guide prints what its sources say.

echo "Generating the HTML page..."

# shellcheck disable=SC2086
pandoc \
    -f markdown-smart+rebase_relative_paths \
    -t html \
    --fail-if-warnings \
    --lua-filter=$T/chapters.lua \
    --lua-filter=$T/tables.lua \
    $SUBCHAPTERS \
    --template=$T/site-template.html \
    --toc \
    --toc-depth 2 \
    --number-sections \
    --syntax-highlighting=pygments \
    --embed-resources \
    --standalone \
    --metadata-file=build/user-guide.yaml \
    --metadata pagetitle="TameMyCerts ACME Server User Guide $VERSION" \
    --metadata version="$VERSION" \
    --metadata date="$BUILD_DATE" \
    -o "$OUT/$NAME.html" \
    $FILES

# The fonts are spliced in after pandoc, from a file rather than through argv: their base64 is far
# longer than a command line may be on Windows.
sh $T/embed-fonts.sh "$OUT/$NAME.html"

echo "Generating the PDF..."

# Typst rather than LaTeX: one static binary, and a template language that is easy to change.
# The template numbers the headings itself, so --number-sections is not needed here. --font-path
# points Typst at the vendored fonts rather than whatever the host has installed.
# shellcheck disable=SC2086
pandoc \
    -f markdown-smart+rebase_relative_paths \
    -t pdf \
    --fail-if-warnings \
    --lua-filter=$T/chapters.lua \
    --lua-filter=$T/tables.lua \
    $SUBCHAPTERS \
    --pdf-engine=typst \
    --pdf-engine-opt=--font-path=$T/fonts \
    --template=$T/typst-template.typ \
    --syntax-highlighting=pygments \
    --metadata-file=build/user-guide.yaml \
    --metadata version="$VERSION" \
    --metadata date="$BUILD_DATE" \
    -o "$OUT/$NAME.pdf" \
    $FILES

echo "Done: $OUT/$NAME.html, $OUT/$NAME.pdf"
