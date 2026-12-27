#!/bin/sh
# Plants one bug at a time in a copy of the tree and requires the named test to
# fail. A test that passes with the bug in place proves nothing.
set -u
GO=${GO:-go}
src=$(git rev-parse --show-toplevel) || exit 1
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT INT TERM
(cd "$src" && git ls-files -co --exclude-standard | tar -cf - -T -) | tar -xf - -C "$tmp" || exit 1
cd "$tmp" || exit 1
survived=0

# check NAME PACKAGE TEST FILE OLD NEW: OLD is literal text in FILE; an empty
# OLD appends NEW to the file.
check() {
	name=$1 pkg=$2 test=$3 file=$4
	if ! "$GO" test -count=1 -run "^$test\$" "$pkg" >log 2>&1; then
		echo "FAIL  $name: $test does not pass before the change"
		survived=1
		return
	fi
	cp "$file" original
	if [ -z "$5" ]; then
		printf '\n%s\n' "$6" >>"$file"
	elif ! OLD=$5 NEW=$6 perl -0pi -e '$n += s/\Q$ENV{OLD}\E/$ENV{NEW}/; END { $? = 1 unless $n }' "$file"; then
		echo "FAIL  $name: the text to change is not in $file"
		survived=1
		return
	fi
	if ! "$GO" test -count=1 -run '^$' "$pkg" >log 2>&1; then
		echo "FAIL  $name: the changed code does not build"
		cat log
		survived=1
	elif "$GO" test -count=1 -run "^$test\$" "$pkg" >log 2>&1; then
		echo "FAIL  $name: $test still passes"
		survived=1
	else
		echo "ok    $name: $test failed"
	fi
	cp original "$file"
}

check "redaction skips one token shape" ./internal/redact TestShapeVectors \
	internal/redact/textual.go 'range e.shapes {' 'range e.shapes[1:] {'

check "redaction keeps a value that only starts with a placeholder" ./cmd/muster TestNoWorldSecretAnywhere \
	internal/redact/structural.go 'if wholePlaceholder.MatchString(v.Value) {' \
	'if strings.HasPrefix(v.Value, PlaceholderPrefix) || wholePlaceholder.MatchString(v.Value) {'

check "HTML escaping returns its input" ./internal/report TestHostileEvidenceNeutralised \
	internal/safeout/web.go 'return html.EscapeString(Term(t)) }' 'return t.Raw() }'

check "the walker follows links" ./internal/walk TestWalkNeverFollowsLinks \
	internal/walk/walk.go 'fi fs.FileInfo) Entry {' 'fi fs.FileInfo) Entry {
	if s, err := w.root.Stat(filepath.FromSlash(rel)); err == nil {
		fi = s
	}'

check "the record hash includes last_seen" ./internal/census TestDiffIdentity \
	internal/model/codec.go '"first_seen", "last_seen",' '"first_seen",'

check "the trifecta ignores the sandbox" ./cmd/muster TestEvalThresholds \
	internal/analysis/legs.go 'netOpen := !sandboxNoNetwork' 'netOpen := true || !sandboxNoNetwork'

check "acceptances ignore expires" ./internal/census TestAcceptanceExpiresReopens \
	internal/census/accepted.go 'if today.After(expires) {' 'if false && today.After(expires) {'

check "a renderer calls Text.Raw" ./internal/archtest TestNoRawInRenderers \
	internal/report/snapshot.go '' 'func mutated(t model.Text) string { return t.Raw() }'

check "a shape uses a class the scripts cannot run" ./internal/redact TestShapesPortableSubset \
	internal/catalog/data/redaction.json 'glpat-[A-Za-z0-9_-]' 'glpat-[A-Za-z0-9_\\s-]'

check "the tenant path joins an unchecked slug" ./internal/tenant TestTenantPathEscapeRefused \
	internal/tenant/tenant.go 'if !model.ValidSlug(slug) {' 'if false && !model.ValidSlug(slug) {'

exit "$survived"
