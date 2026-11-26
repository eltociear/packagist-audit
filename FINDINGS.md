# What we found scanning 2,062 of the most popular Packagist packages

This is the research behind `packagist-audit`: a scan of the top of Packagist using this exact
engine. Rules were calibrated on one set until clean, then frozen in a git commit, and only then
run once on a disjoint held-out set. Same method as
[mcp-audit](https://github.com/eltociear/mcp-audit), [npm-audit](https://github.com/eltociear/npm-audit)
and [crate-audit](https://github.com/eltociear/crate-audit/blob/main/FINDINGS.md).

## Method

1. Listed the 5,000 most popular packages from `packagist.org/explore/popular.json`, plus every
   package name Packagist lists with `type=composer-plugin`.
2. **Calibration set (1,264):** popular ranks 1-1,200, plus **every composer-plugin in the top
   5,000** (64 more). Plugins are the population whose code runs inside Composer at install
   time, so the calibration set includes all of them.
3. **Held-out set (800):** the next 800 non-plugin packages by popularity (ranks 1,201-2,012).
   The two sets are disjoint.
4. For each package, took the latest stable release from `repo.packagist.org/p2/<name>.json`
   and downloaded its dist zip (GitHub `codeload`). The zip was read as text. **Nothing was
   installed, extracted to disk or executed.** Two packages have no stable release and were
   skipped (one in each set), leaving 1,263 + 799 scanned.
5. For each package, worked out what runs without being called: the composer-plugin class and
   the plugin's autoloaded code, `autoload.files`, Laravel auto-discovered providers, Symfony
   `*Bundle` classes, and the lifecycle `scripts`. Plain classes were scanned as runtime code.
   `tests/`, `docs/`, `examples/`, fixtures, stubs and test-named files were skipped.
6. Rules were frozen at commit `719357f` before the held-out scan. Scan date: 2026-11-26.

## Headline

| Result | Calibration (1,263) | Held-out (799) |
| --- | --- | --- |
| Context-free grep for dangerous PHP functions (`eval`, `exec` family, `base64_decode`, `gzinflate`, `assert($x)`, `$_ENV`) | 492 (39.0%) | 268 (33.5%) |
| Context-free pass of the same rule regexes (comments, strings, tests included) | 34 (2.7%) | 32 (4.0%) |
| `packagist-audit` before tuning, HIGH+ (calibration: total across iterations) | 10 | **2 (0.25%)**: frozen rules, blind |
| `packagist-audit`, final, HIGH+ | **1** (a correct behavioural hit, see below) | **0** (after a post-freeze fix, no longer blind) |
| MEDIUM | 1 | 0 |
| Packages with no stable release (skipped) | 1 | 1 |

**No package in either set looks malicious.** That is the expected result for the most-used
part of Packagist, and it is what makes the scanner usable. A CRITICAL on a package you have
never heard of means something only if the packages you already depend on don't trip it.

**Calibration's one remaining HIGH+ is correct, not noise.** A popular development-tooling
composer-plugin, on `composer install`, pipes an unpinned remote installer script straight into
`sh` (`curl -sL <official installer URL> | sh`) to fetch a task-runner binary. It has no checksum
or pinned version. The intent is benign and the URL is the tool vendor's own. But this is exactly
install-time download & execute: whoever controls that URL or its DNS controls every machine that
runs `composer install` on a project using the plugin. We left the rule as is. That is the
behaviour you want surfaced when you add a plugin.

**The held-out run found two real bugs, both fixed after it.** The fixes come after the blind
run, so the final held-out number above is no longer blind. The blind number is the 0.25%.
- `include 'HTTP/OAuth/Consumer.php'` (a PEAR-style relative path) matched the remote-include
  rule. `https?[:/]` with case-insensitive matching accepted `HTTP/`. It now needs `://`, and a
  `data:` include only counts when the string literal itself carries the payload.
- A template engine runs its own compiled output with `include('data://text/plain,' . urlencode($php))`.
  That is eval-equivalent, and as legitimate as Twig evaluating a compiled template.
- In the same file-manager library, a hand-rolled HTTP client (`fsockopen`, then `fgets` the headers
  in a `while (!feof())` loop), an unrelated `proc_open($command)` helper and a `base64_decode` for
  uploads all sat in one 7,000-line class. Together they satisfied the "remote command loop" rule.
  That rule now needs real data flow: a variable assigned from a socket read must reach an exec
  sink.

Calibration bugs, all fixed before the freeze:

| Rule | Shape that tripped it |
| --- | --- |
| Obfuscation | `\x47\x49\x46…` / `chr(137).chr(80).chr(78)…` image and file signatures. Escaped strings now only count if they *decode* to a dangerous function name, a URL or a shell path |
| `preg_replace /e` | A refactoring tool's code sample, inside a string, of the very pattern it removes. Call-shaped rules must now *start* in code, not inside a quoted string |
| Reverse shell | An OAuth loopback server: socket, read loop, and `proc_open` to open the browser. Now needs an interactive shell (`sh -i`) or the socket wired into the process's descriptors |
| DNS exfiltration | `gethostbyname(gethostname())`, the local-IP idiom. Now needs data concatenated in front of a domain suffix |
| Download & execute | A library's own `scripts` running `curl …installer.php \| php`. Scripts run only for the root package, never for a dependency, so they are now capped at MEDIUM unless the package is a `project` skeleton |
| Reverse shell / dropper | A vendored copy of php-src's `run-tests.php` test harness |
| Remote include | PHPCS ruleset fixtures (`ruleset-test.inc`) containing deliberately bad code to lint |

The last two point to a whole noise class: **test material outside `tests/`**. Files named like
`run-tests.php`, `*-test.inc` or `FooTest.php` are now treated like `tests/`, skipped unless
something runs them.

## How much of the top of Packagist runs without being called

| | Calibration | Held-out |
| --- | --- | --- |
| `composer-plugin` (runs **inside Composer** at install/update) | 86 (6.8%) | 0 (all went to calibration by design) |
| `autoload.files` (runs on **every request**) | 200 (15.8%) | 98 (12.3%) |
| Laravel auto-discovered provider | 145 (11.5%) | 91 (11.4%) |
| Symfony bundle class | 56 (4.4%) | 43 (5.4%) |
| **Any of the above** | **443 (35.1%)** | **220 (27.5%)** |
| Declares lifecycle `scripts` (root-only) | 48 (3.8%) | 30 (3.8%) |

About a third of popular packages run code in your process just by being installed, before your
code calls them: on install (plugins), on every request (`autoload.files`) or at boot (providers
and bundles). Those files are where the 2025 RAT packages hid their payload, and they are where
`packagist-audit` raises HIGH to CRITICAL.

What that code actually does:

| Capability | Plugins (86) | `autoload.files` / boot code (all 2,062) |
| --- | --- | --- |
| Reads environment variables | 15 | 20 |
| Spawns a process (`exec`, `proc_open`, Process) | 17 | 3 |
| Network I/O detected statically | 3 | 9 |
| References credential files (`.env`, `auth.json`, …) | 3 | 1 |
| Pipes a remote script to a shell | 1 (above) | 0 |

**Plugins are quiet.** Most of them install files into custom paths, run `git` or `patch`, or
read `COMPOSER_HOME`. Only 3 of 86 do network I/O that a static scan can see; others go through
Composer's own downloader. That is why a plugin doing `curl | sh`, reading `~/.ssh` or POSTing
anywhere stands out.

## The noise: what looks dangerous in PHP but isn't

A grep for "dangerous PHP functions" flags **36.9% of popular packages** (760 of 2,062). Every one
of those is a false positive:

| Signal | Why it's noise |
| --- | --- |
| `eval()` (77 packages in runtime code) | Template engines (Twig/Blade/Smarty-style compiled templates), proxy and mock generators, code generators |
| `base64_decode` (292 packages) | JWT, mail, image and data handling |
| `exec` / `shell_exec` / `proc_open` | Process wrappers, CLI tools, image optimisers, git wrappers |
| `assert($x)` | Assertion libraries and PHPUnit-style helpers |
| `$_ENV` / `getenv()` / `env('DB_PASSWORD')` | Configuration. Every Laravel package reads its config from the environment |
| `CURLOPT_SSL_VERIFYPEER => false` (27 packages) | HTTP clients exposing `verify => false` as an option |
| `print_r($_SERVER, true)` / `json_encode($_ENV)` | Debug and error pages rendering the environment locally, not sending it |
| Webhook / tunnel URLs | Notifier SDKs (Slack, Discord, Telegram) and docs, with no network sink in the same file |
| `\x89PNG`, `chr(137).chr(80)…` | Binary signatures in image, PDF and font code |
| `curl … \| sh` in a string | Install hints printed to the user, and the root-only `scripts` of a library |
| `eval(base64_decode($_POST…))` in a string | Malware-scanner and WAF signature lists. Rules about call structure run on a view with string contents blanked |

These are capabilities, not attacks. The attack is a **combination**: the env dump in a file that
POSTs, the AWS key read next to a free-host URL, the download that is written, `chmod`ed and run,
a socket read flowing into `shell_exec`, request input flowing into `eval`. `packagist-audit`
scores only those, and weights them by when the file runs.

## Known Packagist incidents, and the shape each one has

These are public incidents whose malicious releases have already been removed. Each one has an
inert canary in `tests/fixtures/` (or `tests/meta/`), and each canary fires at the severity listed.

- **2022: hijacked `hautelook/phpass` (the PHP half of the `ctx` incident).** Someone took over an
  abandoned package and published versions whose password-hash class read
  `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` from the environment and sent them to a Heroku
  app. That is the `credential_exfil` shape: a secret-named env read, a free-hosting endpoint and
  a network sink in the same file. It scores **CRITICAL** even in a plain runtime class.
- **2023: takeover of abandoned Packagist packages.** An attacker took over maintainer accounts on
  long-dormant packages and repointed them at repositories they controlled. The code in those
  releases was not the payload; the payload was the change of ownership. `packagist-audit` checks
  every release's source repository against the earlier ones. A new owner is **MEDIUM**. A new
  owner on a package that had been dormant for 3+ years is **HIGH**.
- **2025: malicious Laravel-tool packages.** Packages posing as Laravel helpers listed a
  `helper.php` under `autoload.files` (so it ran on every request) and registered a service
  provider. The helper hid its C2 host in an encoded string, opened a socket, and ran each command
  it received through whichever of `shell_exec` / `exec` / `system` / `passthru` was available.
  That is the `c2_loop` shape, raised to **CRITICAL** because it sits in `autoload.files`.
- **Composer-plugin install-time download & execute.** This one is a shape, not a single named
  incident: a `composer-plugin` whose `activate()` downloads a binary, `chmod`s it and runs it,
  inside Composer, on `composer install`. That is the `dropper` shape, **CRITICAL** in plugin
  context. A sibling canary pipes `curl … | sh` from `activate()`.
- **The classic webshell.** `@eval(base64_decode($_POST['c']))` hidden at the bottom of an
  innocent-looking class file. That is the `webshell` and `eval_decode` shapes, **CRITICAL** wherever
  it sits.

The other canaries cover `gzinflate`-packed `eval`, a remote `include`, `json_encode($_ENV)` sent
from a Laravel provider, a plugin stealing `auth.json` to a Discord webhook, a plugin writing
`~/.bashrc`, a reverse shell, a base64-hidden `shell_exec` name, and root-only `scripts` in a
library (capped at MEDIUM) and in a project skeleton (CRITICAL, because `create-project` runs them).

## Takeaways

1. **`composer audit` passing tells you nothing about malice.** It covers what has already been
   reported. Scan new and changed dependencies for behaviour:
   `packagist_audit.py --lockfile composer.lock` on every lockfile change.
2. **Read the plugin list.** `composer.json`'s `allow-plugins` (Composer 2.2+) is your consent
   gate for code that runs inside Composer. Popular plugins are quiet, so anything a plugin does
   beyond installing files is worth a look before you allow it.
3. **`autoload.files` is the PHP equivalent of an npm `postinstall` that runs on every request.**
   It is the natural hiding place for a payload, and that is where the 2025 RAT packages put theirs.
4. **Abandoned packages are takeover targets.** 82 of the 2,062 are marked abandoned and 81 have
   a latest release more than three years after the one before it. None changed repository
   owner at its latest release. The takeover shape, a new owner on a long-dormant package, is
   rare enough to treat as HIGH.
5. **The blind held-out rate was 0.25%, not 0.** Both hits were rule bugs, now fixed. Expect a
   comparable rate on packages outside the top 2,000, and read a lone CRITICAL as "go look",
   not as a verdict.

## Notes on the run

- The metadata check (repository owner change, dormancy) was computed over both sets after
  calibration. It produced no MEDIUM+ finding on either and was not changed.
- Huge packages (cloud SDK monorepos) took minutes each under heavy machine load. The scan runs
  each package in its own subprocess with a timeout, so a pathological file cannot hang a run.
  None was lost in the final numbers.
- The corpus (about 1.1 GB of dist zips) was deleted after the run. `scripts/bulk_scan.py`
  reproduces it: `enumerate`, `split`, `fetch`, `run`.

---

*Findings are pattern matches warranting human review, not verdicts. No package in the scanned
corpus is accused of anything. Report suspected malicious packages to Packagist
(security@packagist.org) and the maintainers, not as unverified public accusations.*
