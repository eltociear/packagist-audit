# Recall on real malicious Composer packages (wave 5)

The canaries in `tests/fixtures` were written by us, shaped like the incidents. This file measures
the scanner on the **real artifacts**. Everything was read statically: nothing was installed,
autoloaded or executed, and no malware is stored in this repository. `recall/manifest.json` lists
every artifact (package, commit, a sha256 over its files, report, severity before and after).

Scan date: 2026-11-27.

## Where the artifacts came from

Packagist serves dists straight from the source repository, and removes or repoints a package once
it is reported. OSV has a single Packagist `MAL-` entry. What survives:

| Artifact | Source | Used as |
| --- | --- | --- |
| `intercom/intercom-php` 5.0.2, both malicious commits the tag was repointed to (`e8a812c5`, `e69bf4b3`, 2026-04-30, Mini Shai-Hulud / TeamPCP) | GitHub API tarball: the commits are dangling but still fetchable | tuning |
| `laravel-lang/lang` malicious commit `3290c205` (2026-05-22 tag rewrite) | GitHub API tarball (dangling commit, linked from a public write-up) | **held-out** |
| 14 PHP malware files (webshells, a WordPress backdoor, Godzilla, log cleaners) | `chainguard-sandbox/malcontent-samples` `php/` | non-package stratum (single files) |

Not obtainable: `nhattuanbl/lara-helper` / `simple-queue` (2024 RAT; the repos are deleted and
Software Heritage only holds a pre-malware snapshot), the other ~700 rewritten Laravel-Lang
tags (only one commit SHA is public), and `hautelook/phpass` 2022 (the hijacked commits are not
archived anywhere we could find).

## Results

"HIGH+" means the package is flagged (exit code 2). 0.1.0 is the engine as published before this
work, blind to all of these artifacts.

| Artifact | 0.1.0 | frozen 0.2.0 (`36379de`) | 0.2.0 final |
| --- | --- | --- | --- |
| intercom-php `e8a812c5` (tune) | SAFE (miss) | CRITICAL | CRITICAL |
| intercom-php `e69bf4b3` (tune) | SAFE (miss) | CRITICAL | CRITICAL |
| **laravel-lang/lang `3290c205` (held-out)** | MEDIUM | **MEDIUM (miss at HIGH+)** | CRITICAL (post-held-out fix) |
| non-package stratum, 14 files: HIGH+ | 5 / 14 | - | 10 / 14 |

**Real packages: 0 / 3 HIGH+ for 0.1.0. Held-out recall at frozen rules: 0 / 1.** The fix that
catches the held-out commit came after it was scanned, so the commit counts as a miss. Three
real packages cannot support a rate. The table says what the scanner did on each one.

## What the real artifacts taught

| Miss | Real shape | Rule change |
| --- | --- | --- |
| intercom-php 5.0.2 | the package turns itself into a `composer-plugin` whose `post-install-cmd` handler `passthru('bash ' . $script)` runs a **shipped shell script**. The script downloads Bun from GitHub releases, `chmod 755`, then `exec`s an 11.7 MB **javascript-obfuscator** file. None of it is PHP, so the 0.1.0 PHP-only rules saw a plugin that spawns a process (INFO) | shipped scripts named by plugin / autoload / boot code inherit its run context and are scanned; a shell `dropper` rule (download, `chmod +x`, run by variable); `.js` heads are kept and an obfuscated JS run by an install-time script is CRITICAL `obfuscated_js_payload` |
| laravel-lang (held-out) | `autoload.files` helper; the C2 host is `implode('', array_map('chr', [102,108,...]))`; the payload is fetched into a temp `.php` and run with `exec("php \"$f\" &")` (or a `.vbs` through `cscript`); no `chmod`, so the dropper rule never fired | `array_map('chr', [..])` decoding; an interpreter dropper (written file run with php / cscript / node / bun / python / sh) |
| webshells (non-package) | `$cmd = $_POST['cmd']; shell_exec($cmd)` in two lines. Godzilla builds `base64_decode` as `$f("z", "", "zbazsze64"."_zdzeczodze")`. The WordPress backdoor assembles `wp_create_user` from `strrev` fragments | request input traced through one variable to a sink; junk-padding and `strrev` name builders decoded |

## Precision did not regress

Re-fetched benign sample: every composer-plugin in the original calibration set (86) plus the most
popular non-plugin packages, 520 in all (same `scripts/bulk_scan.py run` method as FINDINGS.md,
latest stable dists fetched 2026-11-27). Both engines read the same cached zips.

| | 0.1.0 | 0.2.0 |
| --- | --- | --- |
| scanned (fetch errors retried) | 520 | 520 |
| HIGH+ | 1 | **1** (the same package) |
| MEDIUM | 0 | 0 |

No verdict changed. The one HIGH+ in both columns is a popular composer-plugin that, from its
plugin class at install time, runs a `curl -sL <url> | sh -s -- -b ...` installer for a third-party
binary. That is exactly the shape the rule exists for. It isn't malicious, and we leave it flagged
rather than allowlist it. It was already flagged before this work.

## Weaknesses this does not fix

- Only three real malicious packages could be obtained, from two campaigns. Recall on Packagist
  malware in general is unmeasured.
- Payloads in languages the scanner doesn't parse (the 11.7 MB JS) are judged by shape and
  obfuscation, not by behaviour.
- Tag-rewrite attacks are only caught when the rewritten commit is scanned. Pin `composer.lock`
  and scan the locked dist references (`--lockfile`).
