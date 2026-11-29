# `tests/` — the automated test suite

Owner: **Shaurya Jain**

```bash
./stratus.sh test
```

511 tests in 28 files. A fresh full run on Ubuntu: 510 pass, 1 is skipped with a stated
reason, 0 fail. They must all pass before anything is committed.

| File | Tests | Covers |
|---|---|---|
| `test_audit_fixes.py` | 11 | This laptop's own server appears in Nearby, older builds are labelled, a reused process id is not taken for the server, members never receive the host's paths or command. |
| `test_access.py` | 15 | Choosing a network, public and private servers, join codes and join approval. |
| `test_box_fallback.py` | 12 | Projects still run when Ubuntu blocks the full systemd box; the real reason is kept. |
| `test_collab_live.py` | 7 | Chat, friends and Drive end to end: a real control server and three people talking through it. |
| `test_control_integration.py` | 5 | A real server on a real socket: connection reuse, bad tokens, drive listings carrying no ciphertext, conversation privacy. |
| `test_dependencies.py` | 18 | Dependencies are found and fetched as soon as a project is sent; unsupported languages are refused at once. |
| `test_desktop.py` | 14 | Opening terminal windows across Linux desktops: the argv built for each emulator, without launching anything. |
| `test_discovery.py` | 42 | Finding a server on the local network: broadcast on every interface, subnet scan, announcements. |
| `test_e2ee.py` | 10 | Encryption round trips, only named recipients can decrypt, the wrong conversation cannot open a message, private keys never enter a public identity. |
| `test_friends_and_privacy.py` | 19 | Friends, sharing with chosen people, laptop-sized presets, project zips, and a check that reads what the server really stores. |
| `test_host_requests.py` | 18 | Members' project requests reach the host's Apps and dashboard, ufw is detected without root, join timeouts explain the firewall, Drive uploads go to the open space. |
| `test_host_flow.py` | 7 | After Create: My Servers with the server running, plus the network list and hotspot. |
| `test_install_script.py` | 18 | install.sh exercised as a real shell script (first-run setup, broken venvs, git checkouts). |
| `test_linux_fixes.py` | 8 | Regressions found running every showcase project on Ubuntu: sandbox probe, portable Node/JDK runtimes, `src/` layouts. |
| `test_live_fixes.py` | 39 | Discovery by server id with 8 s expiry and goodbye on stop, one-click join, no duplicate chat messages, live updates on every change, per-interface isolation. |
| `test_manifest.py` | 2 | Manifest parsing and rejection of invalid ones. |
| `test_my_servers.py` | 13 | My Servers and network management: live edits, moving network, warnings. |
| `test_outage.py` | 5 | The server's network goes down: it stops cleanly, says why, and starts again elsewhere. |
| `test_pipeline.py` | 38 | Upload a folder: detected, built, started, health-checked, linked; errors in plain words. |
| `test_project_access.py` | 23 | Private, chosen friends and groups, or Public: enforced on the server and by the access proxy with one-time tickets. |
| `test_redesign.py` | 20 | Detection, storage limits, membership, policy and demos against the real database and control server. |
| `test_registry_and_range.py` | 37 | Several servers, drive rediscovery, and join-range rules that never lock the host out. |
| `test_resilience.py` | 16 | Network dropouts, retries, offline builds and the Wi-Fi picker. |
| `test_security_hardening.py` | 16 | Regressions for weaknesses found by reading the code; each fails against the old code. |
| `test_security_review.py` | 20 | Regressions for the issues found in the security review. |
| `test_shell.py` | 16 | Every shell script parses, uses strict mode, has a shebang, has Linux line endings, answers `--help`, returns the right exit codes; plus the library's own functions. |
| `test_storage_discovery.py` | 22 | Finding the drives a server can live on, including a stale mount left behind after a drive reconnects. |
| `test_tui.py` | 40 | Screens mount and work: chat encrypts before sending, drive decrypts filenames. |

## What is worth noticing

**The shell tests treat Bash as a real deliverable.** They caught two genuine
bugs during development: `human_size` truncating fractions because bash
arithmetic is integer-only, and two scripts not answering `--help` like the
rest.

**Several tests assert an absence.** That plaintext is *not* in the database,
that a private key is *not* in an outbound identity, that a device outside a
conversation gets an *empty* list. Those are the tests that would catch a
security regression, and they are the reason the encryption claims in the
documentation can be made without hedging.

## Running a subset

```bash
python -m unittest tests.test_shell -v          # just the shell layer
python -m unittest tests.test_e2ee -v           # just the cryptography
python -m unittest discover -s tests            # everything
```

A few tests skip themselves with a stated reason when the machine lacks what they
need (for example running as root, which install.sh refuses by design), so a
minimal machine still gets a meaningful run rather than a wall of errors.
