# Releases: checking, SBOM and provenance

Every release archive has a software bill of materials (SBOM), and every release
has a build provenance statement. A person who has the release and the source can
rebuild it and see that nothing in it was changed.

## What a release holds

| File | What it is |
|---|---|
| `muster-<version>-<os>-<arch>.tar.gz` | the archive: the program, the documents, the examples |
| `muster-<version>-<os>-<arch>.cdx.json` | the SBOM of that archive, in CycloneDX 1.5 JSON |
| `muster-<version>.intoto.json` | the provenance statement, in the in-toto Statement v1 format with a SLSA provenance v1 predicate |
| `SHA256SUMS` | the SHA-256 digest of every archive |
| `SCRIPT-DIGESTS` | the digests of the two collection scripts |

`make dist VERSION=v1.2.3 TAG=v1.2.3` writes all of them into `dist/`. The same
commit, version and `SOURCE_DATE_EPOCH` give the same bytes. The SBOMs and the
provenance carry no wall-clock time: their time is the commit time. `make dist`
writes the SBOMs and the provenance only from a clean checkout, because they name
the commit. `TAG` is empty for a build from a commit that has no tag.

## The SBOM

One SBOM per archive. It lists:

- the program, with the SHA-256 of the binary that is in the archive;
- the Go release it was built with (`stdlib`);
- every Go module in the binary, with its version, from the binary's own build
  information, and the `go.sum` sum of each (`go:h1`). A module whose sum is not
  in `go.sum`, or a module replaced by a local path, stops the build of the SBOM;
- every file compiled into the binary with `go:embed` (the catalogue data and the
  collection scripts), with its SHA-256;
- the archive itself, with its SHA-256, as the subject of the document.

The build settings of the binary are properties of the program. A binary that was
not built with `-trimpath` and `CGO_ENABLED=0`, that carries version control data,
or that was built for another system than its archive's name says, is refused.

## The provenance

The statement names each archive and each SBOM by SHA-256. It records the
repository, the tag (when there is one), the commit, the version, the source date
epoch, the Go release, the build settings common to every binary, the platforms,
and the digests of `go.mod` and `go.sum`. The build type is `make dist`.

The provenance and the SBOMs are checked for two things before they are written:
no folder of the build machine (`/Users/...`, `/home/...`, a temporary folder, a
Windows user path) and nothing shaped like a secret. A build that carries one is
refused, and the message says which rule matched and where, not the text.

## Checking a release

You need `git`, `make`, `sh`, the Go release the provenance names, and the Go
modules in your module cache. The check opens no network connection (it sets
`GOPROXY=off`).

```
make verify-release REF=v1.2.3 RELEASE=path/to/the/release/files
```

`REF` is the tag. For a release built from a commit with no tag, use the commit.
The rebuild runs the Makefile and the Go build of that checkout, so check only a
tag of a repository you trust.
The check does not use the `muster` program. It:

1. clones the repository into a temporary folder and checks out `REF`;
2. requires the provenance to name that commit and that tag;
3. runs `make dist` there, from an empty build cache, with the version and the
   epoch the provenance names;
4. makes the SBOMs and the provenance again from the release's archives and the
   checkout, and requires the files in `RELEASE` to be those, byte for byte;
5. compares the archives, `SHA256SUMS`, `SCRIPT-DIGESTS`, the SBOMs and the
   provenance of the rebuild with the release, byte for byte.

It exits with a status other than 0 on any difference, and says which files
differ. Altering one archive, one SBOM or the provenance, removing an SBOM, or
changing the digests to agree with a changed archive, is each caught: the last
one by the rebuild. A different Go release gives different archives, so a
mismatch with another Go release is expected; the check warns when it sees one.
Set `VERIFY_GOCACHE` to a folder to reuse a build cache and run faster.

## Signing and publishing

`.github/workflows/release.yml` builds a pushed tag, runs the check above, signs
the provenance and each SBOM as GitHub artifact attestations, and leaves a draft
release for the owner. After a release is published, check a file with:

```
gh attestation verify muster-v1.2.3-linux-arm64.tar.gz --repo Vasant18/Muster \
    --predicate-type https://slsa.dev/provenance/v1
```

## What is checked and what is not

Checked by tests on a machine: the SBOM and the provenance are the same bytes
every time; they match golden files; an altered archive, SBOM or provenance fails;
no machine path or secret-shaped text reaches them; and `make verify-release`
rebuilds a release from a commit and fails on each alteration.

Not done until the owner or CI acts:

- The workflow has never run. The repository's Actions are blocked by the
  account's billing lock, so no signature exists yet.
- The signing identity is the workflow's. Who may push a release tag, and any
  stronger signature (for example an organisation's own key or certificate), are
  the owner's decisions. The signed macOS and Windows binaries are a separate part.
- A check from a real tag has not been made; it needs a tag pushed by the owner and
  the draft release downloaded.
- The SBOM lists the Go modules, the Go release and the embedded data files. It
  does not list the documents and examples in the archive, which are not code.
