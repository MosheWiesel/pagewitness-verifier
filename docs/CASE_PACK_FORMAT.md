# Sentinel Case Pack 1.7

A Case Pack is the signed ZIP produced for one captured event. `manifest.json` is
authoritative: every evidence item lists its evidence type, source URL, declared and
detected MIME types, SHA-256, byte size, capture time, WORM object version, sanitized
capture metadata and (since 1.2) its exact `export_path` inside the archive.

## Verifying who signed

The signature is checked against a trusted key. Without `--public-key` the key inside the
package is all there is, so anyone could have made it: the result is `SIGNER UNKNOWN`, exit 6.
`--allow-unpinned-key` accepts that for a test. Take the issuer key from the issuer's `/verify`
page, not from the package.

The verifier also compares each file with the hash the audit log recorded at capture, warns
when a claimed time is more than 48 hours before its external timestamp or has none, and
fails when it claims a time after that timestamp. The external time is the earliest date a
package can prove.

## Chain of custody

`custody_report.pdf` is written for each Case Pack, in the language of its report, and the
signature covers it. It states what was captured, who captured it and with which system, the
audit chain in plain words, the signing key, the timestamps, the storage lock and every file
with its full SHA-256. `manifest.json` stays authoritative: if they ever differ, the manifest
and the audit chain are the record.

`source_type` is `SINGLE_URL` for a one-off capture and the source type (`RSS`,
`TELEGRAM_PUBLIC`) otherwise.

With `DECLARATION_TEMPLATES_ENABLED` on, the pack also holds `declarations/declaration_en.txt`
and `declarations/tazhir_he.txt`: drafts filled in with this pack's identifiers. The setting
stays off until a lawyer has reviewed the wording. Each file holds two drafts, separated by a
line of `=`: the capture declaration of the person who asked for the capture, then a draft
affidavit on section 36 of the Evidence Ordinance (institutional record) for the operator of
PageWitness. The second draft is in the same two files so that every 1.5 verifier still knows
every file in the pack; no format version changes.

## Provenance block, schema 2 (no version change)

From this release the manifest's `provenance` block is `"format": "sentinel-provenance/2"` with
`"schema_version": 2`. It keeps every schema-1 field as it was (`capture_method`, `basis`,
`capture_record_evidence_id`, `same_page_load`, `browser_page_loads`) and adds, in the same signed
block (LE readiness item 6, built by `src/services/export/provenance.py`):

| Part | What it states | Read from |
|---|---|---|
| `urls` | `original_url` (asked for), `captured_url`, `final_url` (after redirects), `redirect_chain`, and when recorded the final address of the plain request and of the browser | the page's own HTTP requests and the capture record; they must equal the manifest's top-level `captured_url`, `final_url` and `redirect_chain` |
| `recipe` | `capture_mode`, `kind` (page or file), the capture's limits, the plain request's user agent and language, the browser's renderer, headless mode, viewport, user agent shown, locale, time zone and automation flag, the consent policy and what it did (dialogs found, answered, still shown), and whether advertising and feed hosts were loaded | the capture record (`capture_method.recipe`), written when the capture ran |
| `build` | `capture`: the app name, version and commit, the browser (Chromium) and its version, and the versions of Python, Playwright, httpx, warcio, trafilatura and ntplib that ran it; `pack`: the app version and commit that made the pack | the capture record, and the exporting build (`SENTINEL_VERSION`, `SENTINEL_COMMIT`) |
| `clock` | `state` (`SYNCED`, `UNSYNCED` or `UNKNOWN`), `offset_ms`, `checked_at_utc`, `server`, `threshold_ms`, `beyond_threshold`, `stale` (a check over an hour old), `basis` and a `statement` in words | the server's last NTP check when the capture ran (`capture_method.clock_check`); for older captures the evidence rows' `time_sync_state` and `ntp_offset_ms` |
| `egress` | `fetched_by` (`server`, `investigator_browser` or `not_recorded`), the `network` in words, `region` (`CAPTURE_EGRESS_REGION`, or null), `server_address_disclosed: false` and a `statement` | the capture method and the deployment's setting |
| `time_convention` | every time in the manifest is UTC with `+00:00`; reports show a local time only next to its offset | fixed |

A part a capture did not record says so (`"recipe": {"recorded": false, ...}`,
`"build": {"capture": {"recorded": false, ...}}`, `"clock": {"basis": "not_recorded", "state":
"UNKNOWN"}`); nothing is filled in from defaults.

**The clock.** With `CLOCK_CHECK_ENABLED` the worker asks NTP every `CLOCK_CHECK_INTERVAL_SECONDS`
(300) how far its clock is off; it never corrects the clock. An offset beyond
`CLOCK_SKEW_THRESHOLD_MS` (1000) either way is `beyond_threshold: true`: the report labels the row
"Server clock at capture (FLAGGED)" and the verifier warns. When the clock was not checked (the
setting off, NTP unreachable, or a capture made before this release), the pack says so: the
capture's own times are then the server clock's alone, and only the external RFC 3161 time stamps,
which do not depend on it, bound when the files existed.

**Egress, decided.** The pack says the page was fetched by the PageWitness server from its own
network (a cloud server), through the capture's egress proxy, not from the requester's computer,
and that sites may show other content to other networks, regions or visitors. It names the
region when the deployment sets `CAPTURE_EGRESS_REGION`. It never states the server's own public
address: the address can change, a published address lets a site single out or block the
captures, and nothing a reader checks depends on it. The address of the *site* the server
connected to, and the names it resolved to, stay in the capture record as before.

The verifier's **Provenance Record** check (`docs/VERIFIER.md`) reads packs with no block, with
schema 1 and with schema 2; a schema-2 block that contradicts the manifest fails
(`PROVENANCE_INVALID`). The package format version stays 1.7: a 1.7 verifier reads these packs
(the block is signed data it does not check).

## What changed from 1.6 (1.7)

1.7 states how every evidence item was captured. Each item in `evidence_items` has
`capture_method`, the method of the capture it belongs to: `server`, `extension`,
`shared_screen`, or `not_recorded` when the capture record does not say (a capture made before
PageWitness recorded it, a failed capture, an event from a feed that was never captured; nothing
is guessed). For a server capture each item also has
`same_page_load`:

- `true`: the item's own capture metadata says it came from the browser's page load, and the
  capture recorded one page load for every browser artifact;
- `false`: the item is not recorded as part of that load (the plain request made before the
  browser, files downloaded on their own, the capture record, extracted text), or the capture
  recorded more than one load;
- `null`: the capture has no page-load record (no browser, or a capture made before the record).

The manifest's `provenance` block says where this comes from:

```json
"provenance": {
  "format": "sentinel-provenance/1",
  "capture_method": "server",
  "basis": "capture_record",
  "capture_record_evidence_id": "<the EXTRACTION_META item>",
  "same_page_load": true,
  "browser_page_loads": 1
}
```

`basis` is `capture_record` (the capture record's `capture_method`, see
`src/services/forensics/capture_method.py`), `capture_outcome` (the capture outcome names a capture
sent by the investigator's browser or shared screen) or `not_recorded`. The export reads only what
the capture stored; it adds no observation. Derived files (1.6) may appear in a 1.7 pack, so a
pack is 1.7 with or without them.

The verifier's **Capture Provenance** check warns (exit 0) when a 1.7 pack leaves any of this out,
and fails (exit 2) when the pack contradicts its own capture record. Packs older than 1.7 pass as
before. A 1.6 verifier reads a 1.7 pack: the new fields are signed data it does not check.

## What changed from 1.5 (1.6)

1.6 adds derived files under `derived/` (content review, post records), declared in the
manifest's `derived_files` apart from the evidence and never counted as evidence.

## What changed from 1.4

1.5 adds `custody_report.pdf`, the optional `declarations/` files and `SINGLE_URL` as a source
type. A verifier older than 1.5 reports these files as undeclared, so take the verifier from the
issuer's `/verify` page. The 1.5 verifier still reads every older pack.

## Older posts of a feed (no version change)

A capture of a public Telegram channel can ask for older posts back to a chosen day. Each page
of the channel's public preview it fetched (`https://t.me/s/<channel>?before=<n>`) is evidence:
its response body as received (`RAW_HTTP_RESPONSE`) and its decoded HTML (`HTML_SNAPSHOT`),
both with `capture_metadata.history_page` (1 is the newest page after the submitted one),
`history_feed`, `history_before` and `final_url`, under `evidence/history/`. These items have
no `crawl_depth`: they are never the capture's own page. `crawl-map.json` gains an optional
`history` object (below), and every post record read from such a page names that page's
evidence id and SHA-256, as all post records do. Packs without older posts are unchanged, and an
older verifier reads a pack with them (it does not check the `history` object).

## Videos played to load them (no version change)

Some pages load a video only when play is pressed. With "open hidden content" on (the default;
an API capture may also send `play_media: false`), the capture plays such players **after** the
copies and page images are taken: muted, until the file or stream starts to load, then paused.
The media it loaded is then downloaded like any other media of the page. Nothing earlier in the
pack shows this step: `rendered.html`, the MHTML, the PDF and the whole-page image still show
the page after hidden content was opened (`page_state: expanded`), and the viewport image the
page as loaded (`as_loaded`).

- Each played player may have a `SCREENSHOT` with `variant: player`, `page_state: after_play`
  and `play_order`, under `evidence/page/played/<nn>-<id>.png` (in play order).
- `media-index.json` gains an optional `playback` object (format below), and each item the play
  led to carries `loaded_by_play: true` and `play_order` (a file a player loaded has `relation:
  browser:play-loaded` unless the page already named it). `summary.loaded_by_play` counts them.
- A player that attached DRM when played is listed in `protected_media` with
  `reason: drm_seen_when_played` (or the `<video>`'s own record gains `play_order`); what it
  loaded is never downloaded or decrypted.
- `extraction.json`'s `full_capture.browser.playback` holds the same record, and
  `limits.play_*` the limits that applied.

Packs without this step are unchanged; older packs still verify, and an older verifier reads a
pack with it (the new fields are additions; every new file is an ordinary `export_path` item).

## Public comments of posts (no version change)

A capture of a Telegram post (`t.me/<channel>/<post>`), or of a channel page, can ask for the
posts' public comments. Each page of a post's comments widget it kept
(`https://t.me/<channel>/<post>?embed=1&discussion=1&comments_limit=100`, and for older comments
the same with `comment=<id>`) is evidence: its response body as received (`RAW_HTTP_RESPONSE`)
and its decoded HTML (`HTML_SNAPSHOT`), both with `capture_metadata.comments_page` (1 is the
first page fetched), `comments_feed`, `comments_role` (`comments`, or `post_list` for the
channel's preview fetched to learn its posts), `comments_post`, `comments_anchor` and
`final_url`, under `evidence/comments/`. They have no `crawl_depth`. `crawl-map.json` gains an
optional `comments` object (below).

In `derived/post_records.json` (format still `sentinel-derived-post-records/1`) every record
gains two fields, `thread_post_id` and `parent_post_id`, null for posts and profiles. A comment
is a record with `kind: "comment"`; its `post_id` is `<channel>/<post>?comment=<n>`, its
`thread_post_id` the `post_id` of the post whose thread it is in, and its `parent_post_id` the
`post_id` of the comment it answers, or the post itself. Its author is the name the page showed
(`author_name`) and, only when the page linked one, the username (`author_handle`). The fields
are additive: packs without comments differ only by the two null fields, and an older verifier
reads every pack (it ignores the `comments` object and the new fields).

## Machine-made media text (no version change)

With media transcription or image text turned on, a pack may carry `derived/media_text.json`
(format `sentinel-derived-media-text/1`, declared in `derived_files` with kind `media_text`,
`derived: true`, `evidence: false`). Each entry is a machine transcript of a VIDEO or AUDIO
file's sound (`kind: "transcript"`) or the text a machine read in an IMAGE (`kind:
"image_text"`), labelled as not the original words. It names the evidence file it was made from
(`evidence_item_id`, `evidence_export_path`, `media_type`, `media_sha256`), the `provider` and
`model`, `created_at_utc`, the detected `language`, a `confidence` (the machine's own estimate,
explained in `confidence_note`), the `text` and its `text_sha256`, and for transcripts the timed
`paragraphs` (seconds and character offsets into `text`). An entry with `status` other than `ok`
holds no text and says why (`reason`: too large, no sound track, unreadable).

In `derived/ai_assessments.json` a segment cut from such a text has `derived_source:
"media_text"`, its `media_text_id` and `media_text_path`; its `evidence_item_id` is the media
file and its `source_sha256` is the entry's `text_sha256` (its offsets point into that derived
text). The assessment log record of such a segment carries a `derived_source` object saying so.

The verifier lists the file as derived and checks, for information only, that every entry names
a media file of the pack with the same SHA-256 (and, when the pack holds evidence files, that the
file still has it), that each text matches its `text_sha256`, and that the segments and quotes
cut from it match it. A problem is a warning; it never changes the evidence result. Packs without
media text are unchanged, and an older verifier lists the file as a derived file it does not read.

## Bitcoin proofs

`audit_chain.json` can carry `bitcoin_proofs`, the OpenTimestamps proof of each public checkpoint
in `public_checkpoints`, by sequence. A proof covers the SHA-256 of the checkpoint as published:
`json.dumps(record, indent=2, sort_keys=True) + "\n"`. The chain from a file to Bitcoin is: file
hash, audit entry, anchor batch, public checkpoint, proof, block.

A checkpoint is published once a day and a proof completes hours later, so a pack exported soon
after a capture has no proof. Export it again a day or two later to include one. The verifier
fails a proof that covers anything else. It works offline, so it prints each block and merkle root
for comparison with any Bitcoin explorer.

## What changed from 1.3

1.4 adds `capture_outcome` to the manifest: what this capture really preserved.

    "capture_outcome": {"status": "DEGRADED", "reasons": ["browser_failed"]}

`CAPTURED`: the page or file and everything planned for it are stored. `DEGRADED`: the
page or file is stored, `reasons` says which part is missing. `FAILED`: the target itself
was not preserved, `reasons` gives the fetch failure (`http_503`, `timeout`...). A URL
that points directly at a file (PDF, image, video) is preserved as evidence of the type
its bytes show, with no page artifacts. `HTML_SNAPSHOT` is therefore not required.

The verifier fails closed (exit 2) when the outcome contradicts the evidence: `CAPTURED`
or `DEGRADED` with nothing preserved or with a fetch failure record, `CAPTURED` with
reasons, `DEGRADED` without them. Packs older than 1.4 do not declare an outcome.

The outcome may also carry `info` (no version change): what the capture left out on purpose or
found outside the page's content, never a gap and never a reason to be `DEGRADED`.

    "capture_outcome": {"status": "CAPTURED", "reasons": [], "info": ["ads_and_feeds_excluded"]}

`ads_and_feeds_excluded`: advertisements, trackers and recommended-content feeds were not loaded
(the default); `ads_and_feeds_included`: the capture asked for them (`include_ads`);
`ads_included_site_required`: the capture left them out, the site showed its "ad blocker" page,
and the page was rendered again with them and kept that way (`full_capture.browser.attempts` in
the capture's EXTRACTION_META says which render was kept and why);
`feed_below_content`: the article and its comments were kept to their end, and the feed of other
articles below them was not followed. A verifier that does not know `info` ignores it.

The reason `investigator_browser` marks a capture submitted from the investigator's own
browser: its HTML and screenshots come from that browser, not from the capture server, so
the pack proves who submitted these bytes and when, not that the site served them. Such a
capture is always `DEGRADED` and holds no raw response, WARC or HAR.

From extension 1.1.0 such a capture also holds, with no new evidence type and no change to this
format or the verifier, two more `EXTRACTION_META` files at `evidence/other/<id>.json`, kept byte
for byte as the extension sent them (the verifier checks their hashes like any file):

- `capture_metadata.variant` `browser_capture_record` — the extension's capture record
  (`pagewitness-browser-capture-record/1`): the task id and challenge of the one capture request
  the server issued for it; the extension's id and version; the user agent, platform, language and
  time zone the browser reported; the window and viewport size, device pixel ratio, page height
  before and after, and the address; the device clock's start and end; every action in order
  (`page_size_read`, `scroll`, `screenshot`, `scroll_restore`, `dom_read`, `skip`) with the
  device's time and a monotonic offset; each screen's time, scroll position, SHA-256 and size; when
  the DOM was read (`after_screens`) and how many DOM changes were seen during the screens; what was
  skipped and why (the 25-screen cap, frames, shadow DOM); and the secret filter's policy
  (`pagewitness-dom-filter/1`) with **how many** items it removed per category, never their values.
- `capture_metadata.variant` `browser_upload_manifest` — `pagewitness-browser-upload-manifest/1`:
  the SHA-256 and size of the exact bytes sent (the HTML, each PNG, the record), computed in the
  browser with WebCrypto. The server recomputes each one and refuses the upload on any difference.

The HTML of such a capture is a **locally filtered copy** (`capture_metadata.html_copy`
`locally_filtered_copy` on the `RENDERED_DOM`), not the page as the browser held it: the extension
removed password and sensitive field values, token-like hidden inputs, `csrf` meta tags, secret keys
and known token patterns in inline scripts and handlers, `data-*` attributes and comments, and
signature or token query values in addresses and styles, also inside `<template>`, `<noscript>` and a
frame's `srcdoc`, before hashing. The server's own record (`evidence/metadata/extraction.json`) repeats the
checked summary under `browser_capture`.

The reason `investigator_screen` marks a capture from a tab the investigator shared with the
site: screenshots and, if the investigator kept it, a silent WebM recording (`VIDEO` evidence with
the variant `screen_recording`), always `DEGRADED`, with no HTML at all. In `evidence/metadata/extraction.json`
`address_source` is `typed_by_the_investigator`, because a shared tab does not tell the site its
address; for `investigator_browser` it is `reported_by_the_browser`. The list `screen_times` gives
the moment the browser reported for each screen.

## What changed from 1.2

1.3 keeps the `evidence-tree/1` layout and adds five evidence types for complete page
preservation. A 1.2 verifier still hash-checks these files (they are ordinary
`export_path` items); the 1.3 verifier additionally checks their structure.

| Type | Path | Content |
| --- | --- | --- |
| `WARC_ARCHIVE` | `evidence/network/archive.warc.gz` | WARC 1.1, one gzip member per record: every request/response of the isolated browser |
| `HAR_ARCHIVE` | `evidence/network/archive.har` | sanitized HAR 1.2 (headers, timings; bodies are in the WARC) |
| `MHTML_SNAPSHOT` | `evidence/page/snapshot.mhtml` | single-file page copy (`Page.captureSnapshot`, `format=mhtml`) |
| `PAGE_PDF` | `evidence/page/print.pdf` | A4 print of the rendered page, backgrounds on, print media |
| `PAGE_METADATA` | `evidence/metadata/page-metadata.json` | structured page facts (`sentinel-page-metadata/1`) |

`media-index.json` entries may now also carry `preferred_url` (smaller srcset versions that
were listed, not downloaded), `loaded_by_browser` and `network_archive`
(`captured`/`truncated`: the browser's own copy of that URL is in the WARC), and the summary
adds `skipped_smaller_versions` and `in_network_archive`.

## What changed from 1.1

| 1.1 | 1.2 |
| --- | --- |
| evidence files under `media/<evidence-id>.<ext>` | evidence files under the `evidence/` tree at the manifest's `export_path` |
| no layout field | `manifest.evidence_layout = "evidence-tree/1"` (mirrored in `package_metadata.json`) |
| page HTML, extracted text, extraction metadata | + raw HTTP response, rendered DOM, screenshots, media, media index, crawl map, network log |

Packs from 1.0/1.1 (and 1.2 packs that use the old `media/` layout) are still verified
with the legacy rules; 1.2 packs (no page archives) pass the 1.3 archive check trivially.

## Archive layout

```text
manifest.json              signed manifest (signature block excluded from the payload hash)
package_metadata.json      format/version/layout, evidence_files_included
audit_chain.json           hash-chained audit entries + RFC 3161 proofs (batch anchors, legacy per-entry tokens)
worm_proof.json            per-object bucket, key, version id, retention mode/until, etag, size
report.pdf                 human-readable summary (not authoritative)
timestamps.json            RFC 3161 token index (added after signing)
timestamp_tokens/          payload-hash and audit-chain tokens (DER)
evidence/
  page/
    source.html            HTML_SNAPSHOT: response body decoded per Content-Encoding
    rendered.html          RENDERED_DOM: DOM serialized after isolated-browser rendering
    extracted.txt          TEXT_EXTRACT: main text (trafilatura), when extractable
    screenshot-viewport.png  SCREENSHOT variant=viewport (1440x900)
    screenshot-full.png      SCREENSHOT variant=full_page (height-capped, see limits)
    played/<nn>-<id>.png   SCREENSHOT variant=player: a player after it was played and paused
    snapshot.mhtml         MHTML_SNAPSHOT: single-file page copy (1.3)
    print.pdf              PAGE_PDF: A4 print of the rendered page (1.3)
    copies/<id>.<ext>      further MHTML/PDF items
  media/
    images/<id>.<ext>      IMAGE
    video/<id>.<ext>       VIDEO (incl. HLS segments within limits)
    audio/<id>.<ext>       AUDIO
  documents/<id>.<ext>     DOCUMENT (PDF/Office/ODF/CSV/TXT/ZIP, subtitle tracks, HLS/DASH playlists)
  network/
    transactions.json      HTTP_TRANSACTION_JSON: complete network trail of the capture
    raw-responses/<id>.bin RAW_HTTP_RESPONSE: page body exactly as received on the wire
    archive.warc.gz        WARC_ARCHIVE: browser network archive (1.3)
    archive.har            HAR_ARCHIVE: sanitized HAR (1.3)
    archives/<id>.<ext>    further WARC/HAR items
  metadata/
    extraction.json        EXTRACTION_META: fetch/extraction summary incl. full_capture block
    media-index.json       MEDIA_INDEX: every detected media item and its outcome
    crawl-map.json         CRAWL_MAP: root page + same-origin linked pages
    page-metadata.json     PAGE_METADATA: structured page facts (1.3)
    failures/<id>.json     FETCH_FAILURE records
  crawl/<id>.<ext>         raw response / source HTML / text of crawled linked pages
  history/<nnnn>-<id>.<ext> raw response / source HTML of each older-posts page, newest first
  comments/<nnnn>-<id>.<ext> raw response / source HTML of each comments page, in fetch order
  ingest/<id>.txt          text recorded at ingest (feed summary or capture request), not page text
  other/<id>.<ext>         any other evidence type
```

Fixed names are used for the first item of each root-page type; further items of the same
type (or crawled pages, `capture_metadata.crawl_depth >= 1`) use their evidence UUID, so
paths never collide. Paths are built only from fixed directory names, the evidence UUID
and a whitelisted extension; they are part of the signed manifest.

## Index formats

`media-index.json` (`format: sentinel-media-index/1`):

```json
{
  "page_url": "...", "final_url": "...",
  "summary": {"detected": 31, "captured": 18, "failed": 2, "skipped": 11, "captured_bytes": 1234567},
  "items": [
    {"url": "...", "relation": "img:src", "source_page_url": "...", "expected_kind": "IMAGE",
     "status": "captured", "evidence_id": "<uuid>", "evidence_type": "IMAGE",
     "sha256": "<hex>", "size": 12345, "mime_declared": "image/jpeg", "mime_detected": "image/jpeg",
     "http_status": 200, "final_url": "..."},
    {"url": "...", "status": "skipped", "reason": "asset_count_limit"},
    {"url": "...", "status": "failed", "reason": "not_media_content"}
  ]
}
```

Statuses: `captured` (preserved, has `evidence_id` + `sha256`), `failed` (download or
validation failed: `http_404`, `asset_too_large`, `mime_mismatch`, `not_media_content`,
`blocked_by_egress_policy`, `timeout`, ...), `skipped` (a limit was reached:
`asset_count_limit`, `total_size_limit`, `capture_time_limit`, `hls_segment_limit`,
`hls_variant_not_selected`, `encrypted_stream_not_decrypted`, `live_stream_not_recorded`;
or a policy applied: `cross_site_document_link`, `srcset_smaller_candidate` and
`srcset_larger_candidate_preferred` - a larger version of the same image, named in
`preferred_url`, was preserved instead).
HLS entries carry `stream_role` (`playlist`, `variant_playlist`, `segment`),
`playlist_url` and `sequence`.

`playback` (when players were played): `enabled`, `performed`, `limits` (`max_players`,
`max_seconds`, `max_seconds_per_player`, `max_bytes`), `rules`, `players_found`, `played`,
`stopped_by` (`no_more_players`, `player_limit`, `time_limit`, `byte_limit`, `navigation`,
`bot_check`, `no_time_budget`, `disabled_for_this_capture`, `error`), `not_played` (count per
reason: `already_playing`, `already_loaded`, `advertisement`, `too_small`, `not_visible`,
`navigates_away`, `opens_window`, `excluded_area`, `excluded_words`, `cross_origin_frame`,
`protected_media`, `no_source_and_no_play_control`, `player_limit`, ...), `frames_not_played`,
`bytes_during_play`, `elapsed_seconds`, `summary` (`played`, `complete`, `partial`,
`protected`, `failed`) and `players[]` in play order: `order`, `frame`, `kind`
(`video`/`audio`/`player`), `library`, `selector`, `control`, `methods` (`media.play()`,
`element.click()`, `trusted_click`), `loaded[]` (`url`, `kind` `file`/`manifest`, status,
content type), `segments_seen`, `media_after`, `live`, `protected`, `outcome` (`loaded`,
`login_required`, `bot_check`, `no_media_loaded`, `ad_only`, `protected_media`,
`media_error:<code>`, `play_refused:<name>`, `navigation_cancelled`, `byte_limit`, ...),
`windows_blocked` / `navigations_cancelled`, `seconds`, `bytes_during`, `screenshot`, and what
its media became: `saved` (`complete`, `partial`, `protected`, `failed`) with `saved_reason`
(`file_saved`, `stream_complete`, `stream_partial`, `live_stream_seconds_in_network_archive`,
`<reason>:browser_copy_in_network_archive`, `drm_recorded_not_decrypted`, ...).

`crawl-map.json` (`format: sentinel-crawl-map/1`): `root_url`, `final_url`,
`same_origin_only`, `max_depth`, `max_pages`, `robots_policy`, `status`
(`disabled`, `completed`, `page_limit_reached`, `capture_time_limit`, `total_size_limit`)
and `pages[]` with `url`, `depth`, `parent_url`, `status`
(`captured`/`blocked`/`failed`/`skipped`), `reason` and `evidence_ids`.

When older posts were asked for, `crawl-map.json` also holds `history`
(`format: sentinel-feed-history/1`): `feed`, `channel`, the chosen day `since`, the
investigator's `utc_offset_minutes` and `time_zone`, `cutoff_utc` (the start of that day there,
in UTC), the `rule`, the `limits`, `stop_reason` (`reached_date`, `channel_start`,
`no_public_posts`, `not_a_preview_page`, `no_more_posts`, `no_progress`, `rate_limited`,
`bot_check`, `fetch_failed`, `robots_txt`, `page_limit`, `post_limit`, `byte_limit`,
`time_limit`, `total_size_limit`, `capture_time_limit`, `temp_space_limit`,
`unexpected_error`), `status` (`complete` only for the first two), counts (`pages_fetched`,
`posts_seen`, `posts_in_range`, `posts_before_cutoff`, `service_messages`, `album_items`,
`id_gaps`), `first_id`/`last_id`, `oldest_post_utc`/`newest_post_utc`, and `pages[]` with
`page`, `url`, `before`, `status` (`captured`, or `failed`/`not_kept`/`blocked` with a
`reason`), the post numbers and times on it, `raw_sha256`/`html_sha256` and `files[]`
(`evidence_id`, `type`, `sha256`). A post is in range when the UTC time Telegram states for it
is at or after `cutoff_utc`; paging stops at the first page whose oldest post is older, and that
page is kept whole.

When comments were asked for, `crawl-map.json` also holds `comments`
(`format: sentinel-feed-comments/1`): `feed`, `channel`, `requested` (`post` or `channel`),
`post`, the `source` and `rule`, the `limits`, `stop_reason` (`done` when every chosen post was
checked, else `no_public_posts`, `rate_limited`, `bot_check`, `fetch_failed`, `robots_txt`,
`page_limit`, `post_limit`, `comment_limit`, `byte_limit`, `time_limit`, `total_size_limit`,
`capture_time_limit`, `temp_space_limit`, `unexpected_error`), `status` and `complete` (true only
when the run was `done` and every thread is complete), counts (`posts_on_page`, `posts_chosen`,
`posts_not_chosen`, `posts_checked`, `threads_with_comments`,
`threads_without_public_discussion`, `threads_partial`, `comments_seen`, `comments_stated`,
`pages_fetched`, `bytes`, `seconds`), `threads[]` (one per chosen post: `post`, `post_id`,
`status` `complete`/`partial`/`not_checked`, `stop_reason` `thread_complete`, `thread_start`,
`no_comments`, `no_public_discussion`, `comments_per_post_limit`, `anchor_lost`, `no_progress`,
`not_a_widget_page`, `fetch_failed` or the run's reason, `comments_seen`, `comments_stated` as
the widget's header gave it, `discussion_group_id`, `thread_root_message_id`, the times of the
oldest and newest comment and the `pages` holding it), and `pages[]` (`role`, `url`, `post`,
`anchor`, `status` `captured` or `failed`/`not_kept`/`blocked` with a `reason`, the comment
numbers on it, `raw_sha256`/`html_sha256` and `files[]` with `evidence_id`, `type`, `sha256`). A
page that shows no comments, or only comments already kept, is listed with its `html_sha256`
and not kept.

`transactions.json` (`format: sentinel-network-log/1`): `page_fetch` (request/response
headers, redirects, body SHA-256), `asset_downloads[]` (one per preserved media item, with
`evidence_id` and `response_body_sha256`), `browser.requests[]` (every response/failure the
isolated browser observed), `browser.blocked_by_interception[]`, and `egress` — the
connection log of both egress proxies (destination, resolved and connected address,
allowed/blocked decision and reason, bytes). Cookies, authorization and other
credential-bearing headers are never recorded.

`archive.warc.gz` (WARC 1.1): record 1 is `warcinfo` (`software`, `format`, `conformsTo`,
`isPartOf`, `sentinel-capture-id` = event id, page URL, browser version, body representation,
removed headers, limits). Then, per HTTP(S) exchange, a `response` record followed by a
`request` record whose `WARC-Concurrent-To` names the response. Every record has
`WARC-Record-ID`, `WARC-Date` (request start, microseconds, UTC), `WARC-Block-Digest`;
request/response records have `WARC-Target-URI`, `WARC-Payload-Digest` (both
`sha256:<base32>`), `WARC-Protocol` (`http/1.1`, `h2`, ...), `WARC-IP-Address` when known
and `WARC-Sentinel-Resource-Type` (document, stylesheet, script, image, font, fetch, media,
...). A body cut by a limit carries `WARC-Truncated: length`. Bodies are the payload the
browser decoded; the response's original `Content-Encoding`/`Transfer-Encoding`/
`Content-Length` are kept as `X-Archive-Orig-*` and `Content-Length` is the stored length.
`Cookie`, `Authorization`, `Proxy-Authorization` and `Set-Cookie` headers are removed
(`WARC-Sentinel-Removed-Headers` lists them on affected records). Failed requests (no
response) and refusal pages generated by Sentinel's egress proxy (`X-Sentinel-Egress-Block`)
have no records - a refusal is not the site's response; both are listed in the network log
summary (`failed_samples`, `egress_blocked_samples`).

`archive.har`: Playwright's HAR with `cookies` emptied, the same headers removed and response
bodies dropped; each entry's `_sentinel` block gives `warc_record_id`, `payload_sha256`,
`archived_bytes`, `body_size`, `truncated` (or `archived: false` and a reason).

`page-metadata.json` (`format: sentinel-page-metadata/1`): `extracted_from` (live rendered
DOM, serialized DOM or source HTML), `final_url`, `title`, `language` (lang/dir/charset),
`meta` (description, author, keywords, robots, generator), all `meta_tags`, `canonical_url`,
`alternates`, `feeds` (RSS/Atom/JSON feed links), `opengraph`, `twitter_card`, `jsonld` (each
block parsed or with its error; size-capped), `dates` and `authors` (every candidate with the
exact source it came from; ISO-8601 normalization only when the value states a timezone),
`links` (href, text, rel, internal/external/non_http), `social_links` (telegram, x/twitter,
facebook, instagram, tiktok, youtube, linkedin, whatsapp; with `sources`, `occurrences` and
`is_share_link` for share buttons), `social_handles` (twitter:site/creator), `iframes`,
`forms` (action and method only), `media` (images with largest srcset candidate and the
browser's `current_src`, picture sources, video/audio sources, posters, subtitle tracks),
`counts` (found vs collected, list caps) and a `summary`. It records what the page states;
it does not attribute identity or verify dates.

## Audit timestamp proofs (`audit_chain.json`)

Audit entries are written without a network call. The worker anchors new entries in
batches (default every 5 minutes): it builds a `sentinel-merkle-v1` tree over their entry
hashes and obtains one RFC 3161 token over the root.

* leaf = SHA-256(`0x00` || entry_hash bytes); node = SHA-256(`0x01` || left || right);
  an unpaired node at the end of a level is promoted unchanged.
* `timestamp_anchors.<batch_id>` = `{tree_alg, merkle_root, leaf_count, token_base64}`.
* `entries[].timestamp_proof` = `{batch_id, leaf_index, path: [{position: "left"|"right", hash}]}`.
  Folding the entry hash up the path must give `merkle_root`, and the token's message
  imprint must equal `merkle_root`.

Only sibling hashes leave the server, never other entries' content. Entries written before
batching keep `timestamp_token_base64` (imprint = entry hash). Entries the worker had not yet
anchored when the pack was built carry no proof; the package-level token
(`casepack_payload_hash`) still covers them.

## Case packages (`sentinel-case-bundle/2.0`)

A case export wraps one complete event Case Pack per capture; nothing is re-encoded.

```text
manifest.json              package_format=sentinel-case-bundle, package_scope=case, case summary,
                           events[]: {event_id, path, sha256, size, payload_hash_hex, degraded, ...},
                           signature (Ed25519 over the case payload hash, same scheme as event packs)
package_metadata.json      format / version / scope / case_id (must match the manifest)
timeline.json              case timeline (captures, evidence, audit, timestamps, exports)
report.pdf                 page 1 in plain words (each capture: title, address, Israel time + UTC,
                           who captured it, its screenshot, complete or with which gaps; the formal
                           marking; how to check), then the technical tables (not authoritative)
events/<event_id>.zip      the event's own Case Pack, signed and timestamped by itself
timestamps.json, timestamp_tokens/payload_timestamp.der   RFC 3161 token over the case payload hash
```

`sentinel_verify.py` detects `package_scope: "case"` and checks, in order: the case manifest
(format, metadata, every declared `events/<id>.zip` present with the recorded SHA-256 and size,
no undeclared files), the case signature (pinned with `--public-key`), the case payload
timestamp, and then the full event verification of every nested pack. Each nested pack must
carry the event id and signed payload hash the case manifest records and be signed by the same
key. The export fails closed: if any event cannot be packaged, no case package is produced.

A pack marked formal carries `formal` in its signed manifest: the approval request, who asked
(`requested_by`), who approved (`approved_by`, `approved_at_utc`) and the reasons. When nobody
else in the organization could approve (no other active owner, admin or investigator) and the
person asking chose to approve it themselves, `formal` also carries `"independent": false` and
`"self_approved": true`; both verifiers then print it as information ("not independently
approved"), page 1 of `report.pdf` says it, and it never changes the result of a check. In an
organization with a second such member, a formal pack still needs that second person.

`POST /api/v1/cases/{id}/exports` only queues the job (202, `job_id`); the worker builds it -
each event package in its own transaction - and the client polls `/api/v1/exports/{job_id}`.
A second request while a case job is pending returns the same job.

## Verification

```bash
python scripts/sentinel_verify.py casepack.zip \
    --public-key <issuer Ed25519 key, hex> \
    --trust-anchors scripts/trust_anchors/tsa-roots.pem
```

For 1.2 (`evidence-tree/1`) packs the verifier additionally fails closed when:

- an `export_path` is not a plain relative path below `evidence/` (absolute, `..`, `.`,
  empty segments, backslashes, drive letters, NUL) or resolves outside the extraction
  directory (links are rejected during extraction and again here);
- a stored item has no `export_path`, two items declare the same path, or a file inside the
  archive is not declared in the manifest;
- `media-index.json`, `crawl-map.json` or `transactions.json` is malformed, references an
  evidence id that is not in the manifest, or records a SHA-256 that differs from the
  manifest; a captured media item is missing from the media index;
- an older-posts page in `crawl-map.json` (`history.pages[]`, status `captured`) or a comments
  page (`comments.pages[]`) names no evidence file, or names one that is not in the manifest or
  has another SHA-256;
- a screenshot is not a PNG or its dimensions differ from its capture metadata.

For 1.3 page archives it also fails closed (exit 2) when:

- `archive.warc.gz` is not a sequence of gzip members each holding one WARC/1.x record, the
  first record is not `warcinfo`, a record lacks `WARC-Record-ID`/`WARC-Date`/`WARC-Type` (or
  `WARC-Target-URI` for requests/responses), a block length differs from `Content-Length`, a
  recomputed `WARC-Block-Digest` or `WARC-Payload-Digest` differs, a response has no payload
  digest, or the record count differs from the item's `capture_metadata.records`;
- `archive.har` has no `log.entries` list or its entry count differs from `capture_metadata.entries`;
- `snapshot.mhtml` has no `MIME-Version` / `multipart/related` header;
- `print.pdf` does not start with `%PDF-` or lacks `%%EOF`;
- `page-metadata.json` is not a `sentinel-page-metadata/1` JSON object.

The WARC check is self-contained (no warcio needed) and decompression is bounded per record.

All existing checks (manifest hashes, pinned Ed25519 signer, RFC 3161 tokens bound to the
signed payload, audit chain, WORM proof covering every stored item) still apply.

Audit timestamp proofs are checked by the RFC 3161 step: every `timestamp_proof` and every
legacy `timestamp_token_base64` that is present must verify (Merkle path, CMS signature,
timeStamping EKU, chain to `--trust-anchors`), otherwise the pack fails with exit 4 - even
with `--allow-no-timestamps`, which only tolerates a missing package-level token. The report
states how many entries carry a verified proof.
