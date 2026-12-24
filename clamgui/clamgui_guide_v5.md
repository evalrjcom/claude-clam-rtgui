# ClamGUI v5 — Feature Release Guide

Files: `clamgui_v5.cpp` (program, one file), `clamgui_v5_unit_test.cpp`, `e2e_clamgui_v5_test.sh`. New code is marked `v5`.

## 1. What is new
| Area | Change |
|---|---|
| Speed | Folder-scan detections are confirmed by a running clamd when there is one; anything it does not confirm is re-checked by clamscan |
| Speed | Unchanged clean files are skipped in recent and download scans (on by default) and, if you switch it on, in folder scans |
| Speed | The download watcher lists the folder on change events (inotify / Windows notifications), with a slow fallback poll |
| Explain | Button and `--explain`: signature name, file type, entropy, SHA-256, double extension, location |
| False positives | Allow list by SHA-256, permanent or with expiry; can be switched off or locked by policy |
| Audit | Hash-chained, keyed log of scans, detections, quarantine actions, settings, allow list, rule packs and canaries |
| Ransomware | Canary files with an alert on change, rename or removal (GUI and background service) |
| Rules | YARA rule packs, installed only with a valid Ed25519 signature from your publisher key |
| Interface | Protection and Trust & audit pages, 14-day detection chart, pages scroll on small windows (minimum 960×620) |
| Fixed | Reports and schedule status showed line breaks as `?` (since v3) |
| Fixed | A list scan now acts only on files that were on the list |
| Fixed | The end-to-end test needed a hand-placed clamrt binary, so it could not have passed in CI |

## 2. Using the new features
**Canaries:** Protection → *Plant in folder*. Use folders you care about (Documents, Pictures). *Remove all* deletes only untouched canaries.

**Rule packs:** make a key once, keep the private half off the protected machines, and sign each pack.

    openssl genpkey -algorithm ed25519 -out publisher.key
    openssl pkey -in publisher.key -pubout -out publisher.pem
    openssl pkeyutl -sign -inkey publisher.key -rawin -in mypack.yar -out mypack.yar.sig

Set `publisher.pem` on the Protection page, then *Install pack* and pick `mypack.yar`. `include` is refused, because ClamAV would open whatever file it names.

**Allow list:** select a detection → *Allow...*. Look up the hash first.

**Audit log:** Trust & audit → *Copy head* (or `--audit-head`) and keep the value elsewhere. `--audit-verify HEAD` then also detects a shortened log.

## 3. Honest limits
- The Windows executable has never been run. Its new event watcher, canary creation, file stamps and clamd confirmation are compile-checked only.
- Canaries detect, they do not block, and only while ClamGUI or its service is running (the service checks them while clamd is up).
- Someone running as your own user can read the audit key, edit the allow list or the verdict cache. Setting `CLAMGUI_AUDIT_KEY` keeps the audit key out of the data folder.
- The verdict cache works with the clamscan engine only. It is switched off for folder scans when exclude patterns are set or a file name contains a newline.
- Preparing a cached folder scan reads every file's metadata before the scan starts; on very large trees the window can pause.
- An old, validly signed rule pack can be installed again (no version numbering).
- Rule pack verification needs OpenSSL 3, which Windows does not include by default.
- The audit log is never rotated.
- Below 1066 px window width, pages also scroll sideways.
- From v4: a real infected file with a newline in its path is reported but cannot be acted on; a file can be swapped between confirmation and action; Linux tray and drag-and-drop were tested under Xvfb only; no access to database.clamav.net from the build machine.
- ClamAV 1.5.5 was not built from source here, and the CI workflows were not run.

## 4. Tests
Unit: 105 passed. End to end: 167 passed, 0 failed, 1 skipped (needs a machine without a system clamscan), against the distribution's ClamAV 1.5.5. Windows cross-build passes `-Wall -Wextra -Werror`.
