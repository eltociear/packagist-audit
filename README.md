# packagist-audit

**Scan PHP Composer packages for malicious code before `composer install` runs it.** Zero dependencies, one file, MIT.

```bash
python3 packagist_audit.py monolog/monolog              # latest stable from Packagist
python3 packagist_audit.py symfony/flex@v2.12.0
python3 packagist_audit.py --lockfile composer.lock     # every locked package, at its locked dist reference
python3 packagist_audit.py ./my-project                 # every package in vendor/ (reads vendor/composer/installed.json)
python3 packagist_audit.py ./some-package               # a local package / composer.json / dist .zip / .php file
python3 packagist_audit.py --text '<?php @eval(base64_decode($_POST["c"]));'
# 🔴 <text>  [CRITICAL]  score=50  (2 findings, 2 info)
#     CRITICAL Webshell (request input executed)  <text>:1
#     CRITICAL Eval of Decoded Payload  <text>:1
```

## Use it from your coding agent

```
/plugin install packagist-audit --marketplace eltociear/supply-chain-audit     # Claude Code
npx skills add eltociear/packagist-audit                                       # Codex, Cursor and others
```

Then ask, for example, *"Are these Composer packages safe to install?"* The agent runs the scanner, reads the flagged code and explains
what it found. For all 24 ecosystems at once, install
[supply-chain-audit](https://github.com/eltociear/supply-chain-audit) instead.

## Why this exists

Composer runs third-party PHP in more places than most people assume, and each place has a
different blast radius:

| Where the code sits | When it runs | How `packagist-audit` weighs it |
| --- | --- | --- |
| `"type": "composer-plugin"`, its `extra.class` and the rest of its autoloaded code | **Inside Composer, on `composer install` / `update`**, as your user, with `auth.json`, your environment and CI secrets | HIGH → **CRITICAL** |
| `autoload.files` | **On every request / CLI run** of your app (`vendor/autoload.php` requires them) | HIGH → **CRITICAL** |
| Laravel `extra.laravel.providers`, Symfony `*Bundle` classes | At framework boot | HIGH → **CRITICAL** |
| `scripts` in composer.json | **Only for the root package**: your own project, or `composer create-project` of a skeleton. Never for a dependency | demoted one tier for libraries; escalated for `"type": "project"` |
| Everything else (plain classes) | Only when your code calls it | as found |
| `tests/`, `docs/`, `examples/`, fixtures, stubs | Never loaded by dependents | skipped |

| Tool | Answers |
| --- | --- |
| `composer audit` | Does this version have a **known** advisory (FriendsOfPHP / GitHub)? |
| `roave/security-advisories` | Same, enforced as a conflict list |
| **`packagist-audit`** | Does the code that will run **behave** like malware, right now, and when does it run? |

Nothing is installed or executed: the dist zip (usually GitHub codeload) is read into memory as
text. Comments and inline HTML are blanked, and rules about call structure run on a view where
string contents are blanked too, so a malware scanner's signature list or a docblock example
does not look like a webshell.

## What it flags

| Pattern | Severity |
| --- | --- |
| Webshell: request input (`$_GET/$_POST/$_REQUEST/$_COOKIE`) into `eval/assert/system/exec/...`, or called as a function | CRITICAL |
| `eval()` / `assert()` of `base64_decode` / `gzinflate` / `str_rot13` / `hex2bin` output | CRITICAL |
| `include` of an `http://`, `data:` or `php://input` stream; `eval(file_get_contents('http…'))` | CRITICAL |
| Download & execute (`curl … \| sh`, `iex (iwr …)`) passed to an exec sink, or in a script | CRITICAL |
| Environment dump (`json_encode($_ENV)`, `http_build_query(getenv())`) **+ a network sink** | CRITICAL |
| Secret read (AWS keys / `*_TOKEN` / `.env` / `auth.json` / `~/.ssh`) **+ a webhook, free-host or raw-IP endpoint** (phpass/ctx shape) | CRITICAL |
| Composer plugin reading `~/.ssh` / `~/.aws` / `.env` / `auth.json` and talking to the network | CRITICAL |
| Reverse shell (`/dev/tcp`, socket wired into `proc_open('/bin/sh -i')`) | CRITICAL |
| Dropper: download / blob / decode → write → `chmod +x` → exec (CRITICAL in a plugin / autoload file) | HIGH / CRITICAL |
| Remote command loop: socket read → exec in a `while` loop, with an encoded or hard-coded C2 (RAT shape) | HIGH |
| Obfuscation: base64 / rot13 / reversed / split / `\x`-escaped / `chr()`-built dangerous function names, called dynamically | HIGH |
| Exfiltration hosts (Discord/Telegram/Slack webhooks, paste sites, tunnels, OAST) **+ network** | HIGH |
| Persistence from install / boot code (`.bashrc`, `authorized_keys`, crontab, `auto_prepend_file`) | HIGH |
| `preg_replace` with `/e`, known webshell-kit markers (with an exec/eval sink), DNS exfiltration, wallet theft | HIGH |
| Source repository changed owner in the latest release (2023 account-takeover shape); **HIGH** if it also revives a package dormant 3+ years | MEDIUM / HIGH |
| Raw public-IP URLs (beside a secret read / socket / in exec context), TLS verification off in install / boot code | MEDIUM |

**Anything HIGH in a file that runs without being called (plugin, autoload.files, provider, bundle) is raised to CRITICAL.**

INFO (`--verbose`, never scored): network, process spawning, `getenv`, `eval()`, decoders,
`create_function`, credential-file references, bundled `.phar`s, abandoned / long-dormant packages.

## Calibrated, not noisy

Popular PHP packages call `eval()` (Twig, Blade, Smarty, proxy generators), `proc_open`
(symfony/process), `curl_exec` (Guzzle and every SDK), `base64_decode` (everywhere), read
`getenv('DB_PASSWORD')`, ship `CURLOPT_SSL_VERIFYPEER => false` as an option, render
`$_SERVER` on debug pages, embed images as `\x89PNG` / `chr(137)` strings, and Composer plugins
download recipes over the network. A scanner that scores those flags the dependencies everyone
already has. Those are **capabilities**; risk comes from **combinations** and specific sinks.

Measured on **2,062 popular Packagist packages**: a calibration set of 1,263 (the top 1,200
plus every composer-plugin in the top 5,000) and a disjoint held-out set of 799, scanned once
with frozen rules.

| | Calibration (1,263) | Held-out (799) |
| --- | --- | --- |
| Context-free "dangerous PHP function" grep | 39.0% | 33.5% |
| `packagist-audit` HIGH+ | 1 (a plugin that really pipes `curl … \| sh` at install time) | **2 (0.25%) blind**, 0 after a post-freeze fix |

No package in either set looks malicious. 14 inert canaries modelled on real Packagist incidents
(the phpass/ctx key theft, the 2023 account takeovers, the 2025 Laravel RAT-in-`autoload.files`
packages, a plugin dropper, the classic `eval(base64_decode($_POST…))` webshell) all fire at the
right severity.

**Recall on real malicious packages ([RECALL.md](RECALL.md)):** 3 real compromised commits
(intercom-php 5.0.2 Mini Shai-Hulud x2, Laravel-Lang tag rewrite). 0.1.0 flagged none of them. 0.2.0
flags all three, but the held-out one only after a post-held-out fix, so held-out recall is 0 / 1.
Benign HIGH+ on a re-fetched 520 (all 86 plugins included): 1 before, 1 after (unchanged).

**Full results: [FINDINGS.md](FINDINGS.md).**

## Usage

```bash
python3 packagist_audit.py <vendor/pkg>[@version|:version] [...]
python3 packagist_audit.py --lockfile composer.lock     # packages + packages-dev, at the locked dist refs
python3 packagist_audit.py <project-dir>                # vendor/composer/installed.json → each package
python3 packagist_audit.py <dir|composer.json|x.zip|file.php>
python3 packagist_audit.py --exec-only ...              # only code that runs without being called
python3 packagist_audit.py --json ...                   # machine-readable
python3 packagist_audit.py --verbose ...                # include INFO context
```

Exit code **2** if any target is HIGH or CRITICAL, so it drops straight into CI:

```yaml
- run: curl -sSLO https://raw.githubusercontent.com/eltociear/packagist-audit/main/packagist_audit.py
- run: python3 packagist_audit.py --lockfile composer.lock
```

Environment: `PACKAGIST_AUDIT_REPO` (default `https://repo.packagist.org`, for a Private
Packagist / Satis mirror with the same `p2/` layout), `PACKAGIST_AUDIT_IPV4=1` to force IPv4.
GitHub `api.github.com/.../zipball` dists are fetched from `codeload.github.com` (same archive,
no anonymous API rate limit). Runs on Python 3.9+ with only the standard library.

Tests: `python3 -m unittest` (17 malicious canaries, 13 benign controls, the 2023 takeover
metadata canary, and unit checks for the lexer, context resolution and every calibration fix).

## Limitations

- Static and pattern-based. A determined author can hide behaviour from any regex; this raises the
  cost of the lazy, copy-pasted payloads that real incidents used.
- `.phar` archives inside a dist are reported but not unpacked; ionCube / Zend Guard encoded files
  are opaque.
- JavaScript / CSS assets shipped in a PHP package are not scanned (use
  [npm-audit](https://github.com/eltociear/npm-audit) on them).
- A composer-plugin's whole autoloaded code base is treated as install-time code; class-level
  reachability from `activate()` is not computed.
- The repository-change check compares owners across releases; an honest transfer to a new
  organisation will show up (MEDIUM) and needs a human look.
- Test-named files outside `tests/` (`run-tests.php`, `*-test.inc`, `FooTest.php`) are skipped
  unless something runs them (plugin, autoload.files, provider, script).

## Related

- [mcp-audit](https://github.com/eltociear/mcp-audit): the same engine for MCP servers and AI-agent skills
- [npm-audit](https://github.com/eltociear/npm-audit): npm packages and install scripts
- [crate-audit](https://github.com/eltociear/crate-audit): Rust crates, build scripts and proc-macros

*Findings are pattern matches that warrant human review, not verdicts. Report suspected malicious
packages to Packagist (security@packagist.org) and the maintainers, not as unverified public accusations.*

MIT licensed.
