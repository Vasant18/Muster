# Redaction

The worst failure Muster can have is to carry a secret off a customer's
machine. Redaction happens **on the customer's machine, before a byte is
written into a bundle**, in two passes (why: [decisions.md](decisions.md)).

| Pass | Where | What |
|---|---|---|
| textual | binary and both scripts (the **twins**), identical output | token shapes anywhere; `key: value` forms; private-key blocks; URL credentials; secret query parameters |
| structural | binary at collection; analyst side at ingest of a script bundle | parse the redacted text; any string under a secret-like key or matching a token shape that survived is replaced too, map keys included |

Credential files (`auth.json`, `.credentials.json`, `oauth_creds.json`,
`hosts.json`, `*.env` outside projects) are **never copied**: only metadata
and top-level key names (see [formats.md](formats.md)).

## The placeholder

```
MUSTER-REDACTED-<len>-<fp>
```

| Part | Values |
|---|---|
| `<len>` | `l8` (≤ 8 bytes), `l16`, `l32`, `l64`, `l128`, `lx` (> 128) of the secret part |
| `<fp>` | 12 lowercase hex of `HMAC-SHA256(collection key, "muster-fp-v1\0" ‖ secret part)`; `b` + 11 hex when keyed with a throwaway bundle salt; `none` when no SHA-256 tool was available |

Only `A–Z a–z 0–9 -`: valid unquoted in JSON5, YAML, TOML and `.env`, and
inside quotes in JSON. Tests: `TestPlaceholderMatchesNoShape` (a placeholder
never matches a token shape or a key-value rule, so passes are idempotent),
`TestRedactionIdempotent` (running the pass twice changes nothing more). A
placeholder can still complete a new match with the text beside it (its last
hex digit followed by `//…` looks like a Google refresh token), so the pass
repeats until the text stops changing; a file still changing after four rounds
is not copied.

## Rule kinds

Every rule extracts a **match**, then a **secret part** from it, then replaces
the match with a **template**:

| Kind | Secret part | Template |
|---|---|---|
| `whole` | the whole match | `{PH}` |
| `after-eq` | text after the first `=` | text through the first `=`, then `{PH}` |
| `after-space` | text after the first space | text through the first space, then `{PH}` |
| `userinfo` | text between the `:` after `://` and the `@` | `://` + user + `:` + `{PH}` + `@` |
| `kv` | the value (after the separator and an optional opening quote) | everything before the value, then `{PH}` (a closing quote, if any, stays) |
| `pem` | the first base64 line of the block | every line of the block becomes `{PH}` |

## Token shapes

Patterns use the portable subset ([decisions.md](decisions.md)): positive
ASCII bracket classes only (a negated class matches a newline in Go and .NET
but not in `grep`), interval bounds of at most 255, `(a|b)` only between
alternatives that cannot both match at one position.

| Name | Pattern | Kind | Test vector (built at test time; never stored as a literal) |
|---|---|---|---|
| anthropic | `sk-ant-[A-Za-z0-9_-]{20,}` | whole | `"sk-ant-api03-" + "A"×40` |
| openrouter | `sk-or-v1-[a-f0-9]{64}` | whole | `"sk-or-v1-" + "a"×64` |
| openai-project | `sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}` | whole | `"sk-proj-" + "B"×48` |
| openai-legacy | `sk-[A-Za-z0-9]{32,}` | whole | `"sk-" + "C"×48` |
| github-classic | `gh[pousr]_[A-Za-z0-9]{36,}` | whole | `"ghp_" + "D"×36` |
| github-fine | `github_pat_[A-Za-z0-9_]{22,}` | whole | `"github_pat_" + "E"×60` |
| gitlab | `glpat-[A-Za-z0-9_-]{20,}` | whole | `"glpat-" + "F"×20` |
| aws-key-id | `(AKIA|ASIA)[A-Z0-9]{16}` | whole | `"AKIA" + "G"×16` |
| google-api | `AIza[A-Za-z0-9_-]{35}` | whole | `"AIza" + "H"×35` |
| google-access | `ya29[.][A-Za-z0-9_-]{20,}` | whole | `"ya29." + "I"×40` |
| google-refresh | `1//[A-Za-z0-9_-]{30,}` | whole | `"1//" + "J"×40` |
| slack-token | `xox[abposr]-[A-Za-z0-9-]{10,}` | whole | `"xoxb-" + "1"×12 + "-" + "K"×24` |
| slack-webhook | `https://hooks[.]slack[.]com/services/[A-Za-z0-9/]{20,}` | whole | `"https://hooks.slack.com/services/" + "T"×9 + "/" + "L"×24` |
| stripe | `(sk|rk)_(live|test)_[A-Za-z0-9]{16,}` | whole | `"sk_test_" + "M"×24` |
| huggingface | `hf_[A-Za-z0-9]{30,}` | whole | `"hf_" + "N"×34` |
| npm | `npm_[A-Za-z0-9]{36}` | whole | `"npm_" + "O"×36` |
| groq | `gsk_[A-Za-z0-9]{40,}` | whole | `"gsk_" + "P"×52` |
| xai | `xai-[A-Za-z0-9]{40,}` | whole | `"xai-" + "Q"×80` |
| jwt | `eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}` | whole | `"eyJ" + "R"×20 + "." + "S"×20 + "." + "U"×20` |
| bearer | `[Bb]earer [A-Za-z0-9._~+/=-]{16,}` | after-space | `"Bearer " + "V"×32` |
| url-userinfo | `://[A-Za-z0-9._~%!$&*+;=-]{1,64}:[A-Za-z0-9._~%!$&*+;=-]{1,255}@` | userinfo | `"https://bob:" + "W"×16 + "@db.example.com"` |
| query-secret | `[?&]([Kk][Ee][Yy]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy]|[Aa][Cc][Cc][Ee][Ss][Ss]_[Tt][Oo][Kk][Ee][Nn]|[Ss][Ii][Gg]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd])=[A-Za-z0-9._~%+/=-]{4,}` | after-eq | `"?api_key=" + "X"×20` |
| pem | from a line containing `-----BEGIN ` and `PRIVATE KEY-----` to the next line containing `-----END ` | pem | a block of 3 base64 lines of `"Y"×64` |

The order above is the order of application. Earlier matches become
placeholders, so later patterns never see them (`sk-ant-…` is taken before
`sk-…`). A match whose secret part is already a placeholder is left alone
(`Bearer MUSTER-REDACTED-…`). Within one pattern, longer matches are replaced
first, so a shorter token that is a prefix of a longer one never splits it.

Tests: `TestShapesPortableSubset` (each pattern parses under a strict checker
of the subset), `TestShapesSameUnderPOSIX` (Go `Compile` and `CompilePOSIX`
find the same matches on the vectors and on 10,000 fuzzed lines),
`TestShapeVectors` (each vector is caught, and the vector with one character
fewer than the minimum is not).

## Secret-like key names

A key is normalised before matching: lowercased, `-` and `.` turned into `_`.
It is secret-like when it is in the **exact** list, or ends with a **suffix**,
and is not in the **never** list.

| List | Entries |
|---|---|
| exact | `apikey`, `api_key`, `auth`, `key`, `key_id`, `secret`, `client_secret`, `token`, `access_token`, `refresh_token`, `auth_token`, `id_token`, `bearer`, `password`, `passwd`, `pwd`, `passphrase`, `private_key`, `authorization`, `x_api_key`, `cookie`, `session`, `credentials`, `connection_string`, `dsn`, `webhook`, `webhook_url` |
| suffix | `_key`, `_token`, `_secret`, `_password`, `_passwd`, `_pat`, `_apikey`, `_credential`, `_credentials`, `_dsn`, `_webhook` |
| never | `key_id` is still redacted (AWS key IDs are sensitive); `public_key`, `keybindings`, `sort_key`, `primary_key`, `foreign_key`, `max_tokens`, `token_limit`, `tokens_per_minute`, `keychain`, `keys` (a container, not a value) |

The script patterns for keys are generated from these lists by
`go generate ./scripts` (case is expanded into bracket classes).

## The key-value rule

For each line, in this order, the first matching form wins:

```
(^|[ \t"'{,?&;])  KEY  ["']?  [ \t]*  (:|=)  [ \t]*  ["']?  VALUE
```

- `KEY` is the generated alternation of the exact names and
  `[A-Za-z0-9_.-]*(suffixes)`, case-expanded. `?`, `&` and `;` count as
  boundaries so query strings and connection strings are covered; `(:|=)` is
  an alternation because `[:` opens a class name to GNU `grep`.
- `^` is the start of a line; a byte order mark at the start of the file is
  looked past.
- `VALUE` is `[!#$%&()*+./0-9:;<=>?@A-Z^_a-z|~-]{4,}` (printable ASCII
  without space, quotes, comma, braces, brackets, backslash and backtick).
- **Kept, not redacted**: values that are references (start with `${`, `$`
  followed by a letter, `env:`, `{env:`, `{{`, `op://`, `keychain:`,
  `vault:`), placeholders, `true`, `false`, `null`, `none`, values made only
  of `*` or `x`, and values shorter than 4 bytes. A scheme word on its own
  (`Bearer`, `Basic`, `Token`) is kept too, and the structural pass keeps a
  scheme word followed by one variable or one placeholder and nothing else, as
  in `Bearer ${TOKEN}`. The placeholder then carries the fingerprint of the
  token itself, so it matches the same token written elsewhere.

Known gaps, written in the report's limits: a secret that contains a space or
a quote is cut at that character (the rest is then caught only by the
structural pass, which redacts the whole value when it sits under a secret-like
key and anything follows the placeholder; a bundle made by the collect scripts
keeps the rest until it is imported); a value on the next line (a YAML block scalar) is left
to the structural pass; a secret under an unrecognised key and not matching a
shape passes. Bundles are therefore treated as sensitive regardless.

## The structural pass

The binary parses the textually redacted file by the format its allowlist
entry names (`json`, `json5`, `toml`, `yaml`, `env`, `front-matter`, `plist`,
`systemd`; a `text` file has the textual pass only) and replaces, wherever it
is written:

- a value under a secret-like key, and any string or key holding a token, a
  `key = value` pair or a key block, also when escaped or in base64;
- the word after a secret-like flag (`--api-key VALUE`): in any list of
  arguments, and in a command line under `command`, `cmd`, `args`,
  `entrypoint` or `Program`, including a command quoted inside it;
- in a unit file, the value of each `Environment=` variable with a secret-like
  name, the same flags on `Exec*=` lines, and `SetCredential=`;
- in a property list, the value beside a secret-like `<key>`;
- in a process list (`process-list`), each line alone: a JSON record as a tree,
  with its map keys, and any other line as the words of a command line, so that a
  flag names the word after it and `NAME=value` names its value
  ([collectors.md](collectors.md#process-list)).

A quoted value keeps its quotes around the placeholder, so the stored file
still parses (`TestRedactedFileStillParses`). A secret that cannot be found as
written drops the file. So does a property list that cannot be read, because
nothing else sees the names in it. Script bundles carry only the textual pass,
so import is where these are caught.

## The twins

```
redact_file(bytes, key):
  if not valid UTF-8 or contains NUL: return SKIP("not text")
  text = bytes                               # LC_ALL=C in sh; byte-exact
  repeat up to 4 times, until a round changes nothing (else SKIP):
  text = apply_pem(text)                     # line state machine
  for shape in SHAPES (table order):         # matches found line by line
      for m in unique(matches(shape, text)), longest first, then first seen:
          if secret_part is a placeholder: continue
          part = secret_part(shape.kind, m)
          ph   = placeholder(len(part), hmac(key, "muster-fp-v1\0" ‖ part))
          text = replace_all_literal(text, m, template(shape.kind, m, ph))
  for m in unique(matches(KV, text)), longest first, then first seen:
          part = value_of(m)
          if keep(part): continue
          text = replace_all_literal(text, m, prefix_of(m) + placeholder(...))
  return text
```

| Step | Go | POSIX `sh` | PowerShell |
|---|---|---|---|
| matches | `regexp.FindAll` on `[]byte` | `grep -oE` per pattern | `[regex]::Matches` |
| unique, longest first | slice + set, stable sort | `awk '!seen[$0]++'`, `sort -k1,1nr -k2,2n` on length and line number | hash set, sort on length and sequence |
| secret part | string ops | parameter expansion (`${m#*=}`, `${m%%@*}`) | string methods |
| HMAC | `crypto/hmac` | SHA-256 tool + pads built with `$(( ))`, `printf` octal; value through `printf '%s'` builtin | `HMACSHA256` |
| literal replace | `bytes.ReplaceAll` | `awk` `index`/`substr`, match and replacement passed through `ENVIRON` (no escape processing) | `.Replace()` (ordinal) |
| UTF-8 check | `utf8.Valid` | `grep -v` against a byte-range regex of valid UTF-8 (iconv on macOS accepts code points above U+10FFFF) | strict `UTF8Encoding` decode |
| UTF-8 and line endings | bytes, untouched | `LC_ALL=C`, bytes, untouched | `ReadAllBytes` and `UTF8Encoding($false)` round trip; BOM and CRLF preserved |

**Differential test** (`TestTwinsAgree`, in `scripts/twin_test.go`): runs the
binary's textual pass, `sh scripts/collect-unix.sh --redact-only FILE` and
(when `pwsh` is installed) the PowerShell twin on the whole fixture corpus
plus 2,000 generated hostile files (secrets in odd places, CRLF, BOM, long
lines, near-miss shapes, references next to literals), with a fixed test key,
and requires byte-identical output. When `pwsh` is missing, the test says so
and the CI matrix runs it on a Windows runner. A twin that disagrees fails the
build.

**Secret-safety gate** (`TestNoWorldSecretAnywhere`, see
[security.md](security.md)): every planted secret value in every simulator
world is searched for, as bytes, base64, hex and percent-encoded, in every
bundle, snapshot, report, export and terminal message produced by a full run.
The one exception is a secret a world splits in two to show a known gap: each
half is allowed as a whole value inside a bundle. One hit fails the test.
