# dmarc-monitor (Rust)

A local, file-based DMARC aggregate (RUA) report monitor. It fetches report
mails over IMAP, parses the aggregate XML, classifies every sending source,
writes a dark self-contained HTML report (plus Markdown and CSV), and emails an
alert only when something is seriously wrong. No database; everything is plain
files on disk.

Protocol work is delegated to mature crates — in particular the `imap` crate
handles SEARCH/FETCH encoding, so there is no hand-rolled IMAP quoting.

## What it does

1. **Fetch** candidate mails over IMAPS. With no folder flags it **auto-scans**
   INBOX plus any folder whose name contains "dmarc"/"report" (reports are
   commonly auto-filed by a mail rule), using SEARCH `ALL` so already-read
   reports are still found. Narrow with `--folder` / `[imap].folders`, or widen
   with `--all-folders`.
2. **Detect** report mails robustly across reporters: a mail counts when an
   attachment actually parses as a DMARC report; the stable RFC 7489 subject
   token `Report Domain:` is a secondary hint — never one exact phrase. `-v`
   prints, per message, the folder, subject, from, date, each part's name +
   content-type, and exactly why it was/wasn't a report (`--redact` masks PII).
3. **Parse** the aggregate XML — raw `.xml`, `.gz`, or `.zip`, namespace tolerant.
4. **Classify** each source IP and score severity 0–100.
5. **Persist** raw + parsed + state on disk, idempotently, and **prune** old
   files by a configurable retention window.
6. **Report** summary-first ("who is abusing the domain" + "what to be prepared
   for") as HTML + Markdown + CSV.
7. **Alert** by SMTP (implicit TLS) only when max severity ≥ 70.
8. **Move** processed mail to **Trash** (recoverable), gated behind `--dry-run`
   / `--enable-cleanup`.

## Classification

| Category              | When                                                   | Severity | Alerts? |
|-----------------------|--------------------------------------------------------|----------|---------|
| `authorized-legit`    | DMARC passes (aligned DKIM or SPF)                    | 0        | no      |
| `misconfigured-legit` | DMARC fails, but raw DKIM **or** SPF passed           | 40–55    | no      |
| `unauthenticated`     | DMARC fails, no raw pass, no explicit hard-fail        | 50–69    | no      |
| `likely-spoofing`     | DMARC fails, no raw pass, explicit SPF/DKIM hard-fail  | 72–100   | **yes** |
| `trusted-forwarder`   | matches the allowlist (IP / domain / PTR)             | 0        | no      |

Severity grows with volume. Only `likely-spoofing` crosses the alert threshold.

## Trusted-forwarder allowlist

Known relays/forwarders that legitimately send your mail will fail DMARC and
otherwise look like spoofing. Allowlist them so they become `trusted-forwarder`
(severity 0, never alerted, not counted as spoofing). Match by any of: source
IP (exact or IPv4 CIDR), transport/SPF/DKIM domain (or subdomain), or reverse-DNS
PTR (or subdomain). The shipped default is **empty** — add entries in your own
`config.toml` (see `config.example.toml` for a synthetic example). PTR matching
does a best-effort reverse-DNS lookup only when an entry sets `ptr`.

## Retention (anti-bloat)

Each run prunes aged files: rendered reports after `[retention].reports_days`
(default 180), raw archive after `raw_days` (default 730, since raw reports are
sub-1 KB), parsed JSON after `parsed_days` (default 730). `0` disables a window.
A dry run counts but deletes nothing; `-v` prints a prune + disk-usage summary.

## Layout on disk (`data_dir`)

```
raw/<domain>/<YYYY>/<MM>/<report_id>.<ext>      original report bytes
parsed/<domain>/<YYYY>/<MM>/<report_id>.json    parsed report (serde)
reports/<domain>/<end-date>_dmarc.{html,md,csv}
state.json                                      idempotency + last run
```

Re-processing is idempotent (keyed on `report_id`): a report already seen is not
re-archived, so there are never duplicate files. Writes are temp-file + rename.

## Build, test, gates

Requires a stable Rust toolchain (built/tested against 1.96).

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo check
cargo test
cargo build --release        # binary at target/release/dmarc-monitor
```

All four gates are green; the parser/classifier/retention/allowlist/detection
logic is unit-tested (30 tests) with synthetic fixtures only.

## Running it (on macOS)

The live path needs your real credentials and the macOS Keychain. Replace the
placeholders in `~/.config/dmarc-monitor/config.toml` first.

```sh
cargo build --release
dmarc-monitor init-config                    # writes ~/.config/dmarc-monitor/config.toml
# edit that file: imap/smtp host, username, etc.

# Optional: clone SMTP settings + password from another app's keychain + config.
dmarc-monitor clone-credential

# Safe first run with diagnostics — auto-scans, MOVES/SENDS NOTHING:
dmarc-monitor run --dry-run --verbose
#   add --redact for logs without subjects/addresses; --all-folders to widen.

# Go live — move processed mail to Trash this run:
dmarc-monitor run --enable-cleanup
```

Offline (no credentials), handy for testing a downloaded report:

```sh
dmarc-monitor parse path/to/report.zip --out ./out
```

## Schedule it (daily 07:30)

One-line installer — fills the template plist with absolute paths from this repo
and your home directory, then loads the agent. Run it from the repo root:

```sh
cargo build --release && mkdir -p ~/Library/Logs && \
  sed -e "s#__BINARY__#$PWD/target/release/dmarc-monitor#" \
      -e "s#__LOG__#$HOME/Library/Logs/dmarc-monitor.log#" \
      launchd/dmarc-monitor.plist > ~/Library/LaunchAgents/dmarc-monitor.plist && \
  launchctl unload ~/Library/LaunchAgents/dmarc-monitor.plist 2>/dev/null; \
  launchctl load ~/Library/LaunchAgents/dmarc-monitor.plist && echo "scheduled daily 07:30"
```

The first scheduled run after a rebuild may raise a one-time Keychain prompt —
click **Always Allow**.

## Credential model

* The SMTP password lives **only** in the macOS Keychain, never in config.
* Keychain access uses the Security framework API (password passed as bytes,
  never on the command line) so it is not exposed in `ps`.
* `clone-credential` optionally copies the password + non-secret SMTP settings
  from another app's per-tenant config (`<source_dir>/<tenant>/seller.toml`) and
  Keychain item (`<source_service_prefix>.<tenant>` / `source_account`), then the
  tool runs standalone. All of these are configurable.

## Security notes

* IMAP SEARCH strings are validated (printable ASCII, no CR/LF) before use.
* `--redact` masks subjects, addresses, and filenames in verbose output.
* The default allowlist and all fixtures are synthetic — no real third-party or
  personal data is committed.
