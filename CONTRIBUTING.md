# Contributing

## Build and test

Go 1.27 or later. There are two parser dependencies and nothing else.

```
go build ./cmd/muster
go vet ./...
go test -short ./...
```

`make check` runs everything a release needs: vet, all the tests, the safety
tests, the fuzz targets, module verification, the format check and the
repository audit. The tests that compare the collection scripts with the Go
redaction take about 20 minutes. There is no hosted CI; run it on your own
machine. [docs/architecture/testing.md](docs/architecture/testing.md) says what
each test proves and what `-short` leaves out.

## Rules that a change must keep

- Every file Muster reads is hostile input. Collectors are pure functions of
  the bytes they are given.
- Nothing executes, and nothing opens a network connection or a port.
- No secret value is written anywhere. Test vectors are built when the test
  runs, from a prefix and filler; no token-shaped string is committed.
- Text taken from a file reaches any output only through `internal/safeout`.
- A new package goes into the layer table in `internal/archtest/rules_test.go`.
- Write the test first, and see it fail.
- A change to redaction changes the Go code and both scripts together.
- A change to the scripts changes the digests in `CHANGELOG.md`.

## Commits

Sign commits (`git commit -S`). Write the subject in the imperative, saying
what changes for a user or a reader, such as "Record hooks in plugin files".

## Adding support for a tool

Start from a real install of the tool. Write fixtures with made-up values under
`testdata/fixtures/<collector>/<tool-version>/` with a `SOURCE.md` saying what
was confirmed and what comes from documentation only, and add the paths to
`internal/catalog/data/allowlist.json`. [docs/collect.md](docs/collect.md)
lists the fixtures there are.
