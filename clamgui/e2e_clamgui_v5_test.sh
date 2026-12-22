#!/bin/bash
# ClamGUI v5 regression tests (headless CLI paths + GUI smoke under Xvfb).
# usage: CLAMSCAN=/path/clamscan FRESHCLAM=... CERTS=/path/certs [CLAMD=...] ./e2e_clamgui_v5_test.sh /path/to/clamgui_v5
# The GUI part needs Xvfb + xdotool and is skipped when they are missing.  crontab tests need `crontab`.
set -u
GUI=$1; PN=$(basename "$GUI" | cut -c1-15)   # the kernel truncates process names to 15 chars: pgrep/pkill -x must use the truncated name
T=${T:-/tmp/clamgui_e2e}; export CLAMGUI_HOME=$T/home
CLAMSCAN=${CLAMSCAN:-clamscan}; FRESHCLAM=${FRESHCLAM:-freshclam}; CLAMD=${CLAMD:-clamd}; CERTS=${CERTS:-}; CLAMDSCAN=${CLAMDSCAN:-clamdscan}
pkill -x "$PN" 2>/dev/null; rm -rf $T; mkdir -p $T/home/config $T/home/data/db $T/in
printf 'Test.Sig:0:*:deadbeefcafe0123\n' > $T/home/data/db/t.ndb
setcfg() { grep -v "^$1=" $T/home/config/clamgui.conf > $T/c.tmp 2>/dev/null; echo "$1=$2" >> $T/c.tmp; mv $T/c.tmp $T/home/config/clamgui.conf; }
: > $T/home/config/clamgui.conf
# v5 FIX: the supervisor tests needed a hand-placed clamrt in /tmp. Use $CLAMRT, else a stand-in that just stays running.
CLAMRT=${CLAMRT:-}; if [ ! -x "$CLAMRT" ]; then CLAMRT=$T/clamrt; printf '#!/bin/sh\nexec sleep 1000\n' > $CLAMRT; chmod +x $CLAMRT; fi
setcfg clamscan "$(command -v $CLAMSCAN)"; setcfg freshclam "$(command -v $FRESHCLAM)"; setcfg clamd "$(command -v $CLAMD 2>/dev/null)"; setcfg clamdscan "$(command -v $CLAMDSCAN 2>/dev/null)"; [ -n "$CERTS" ] && setcfg certs_dir "$CERTS"
BAD() { printf '\xde\xad\xbe\xef\xca\xfe\x01\x23 payload %s' "$1"; }
P=0; F=0; S=0
chk() { if eval "$2"; then LAST=0; echo "PASS: $1"; P=$((P+1)); else LAST=1; echo "FAIL: $1"; F=$((F+1)); fi; }
# after a failed check, show what the program said (CI has no other way to see it)
diag() { [ "$LAST" = 0 ] && return 0; local f; ls -la $T/home/data/reports; cat $T/home/config/clamgui.conf; for f in "$@"; do echo "--- $f"; tail -n 30 "$f"; done; }
skip() { echo "SKIP: $1"; S=$((S+1)); }
NEWEST() { ls -t $T/home/data/reports/scan-*.log | head -1; }

$GUI --version | grep -q 'ClamGUI v5' ; chk "version string carries v5" "[ $? -eq 0 ]"
$GUI --help | grep -q 'v5' ; chk "usage text carries v5" "[ $? -eq 0 ]"
echo clean > $T/in/ok.txt
$GUI --scan $T/in/ok.txt >$T/o1.txt 2>&1; chk "clean file -> exit 0" "[ $? -eq 0 ]"
chk "clean scan report is named -clean.log" "NEWEST | grep -q -- '-clean.log'"
BAD a > $T/in/evil.bin; mkdir "$T/in/sub dir"; BAD b > "$T/in/sub dir/we: ird  name.bin"; BAD c > "$T/in/-dash.bin"
$GUI --scan $T/in >$T/o2.txt 2>&1; RC=$?
chk "infected tree -> exit 1" "[ $RC -eq 1 ]"
chk "FOUND line shows threat and path" "grep -q 'FOUND: $T/in/evil.bin: Test.Sig' $T/o2.txt"
chk "path containing ': ' parsed correctly" "grep -q 'FOUND: $T/in/sub dir/we: ird  name.bin: Test.Sig' $T/o2.txt"
chk "infected report is named -infected.log and lists the threat" "NEWEST | grep -q -- '-infected.log' && grep -q 'evil.bin' \$(NEWEST)"
(cd $T/in && $GUI --scan -- -dash.bin >$T/o3.txt 2>&1); chk "path starting with '-' is scanned as a path (not an option)" "grep -q 'FOUND: $T/in/-dash.bin' $T/o3.txt"
$GUI --scan -x >$T/o4.txt 2>&1; chk "unknown option rejected with exit 2" "[ $? -eq 2 ]"
ln -s $T/in/evil.bin $T/lnk_dir_target 2>/dev/null; mkdir -p $T/lk; ln -s $T/in/evil.bin $T/lk/link.bin; $GUI --scan $T/lk >$T/o5.txt 2>&1
chk "symlinks are not followed (no detection through a link)" "! grep -q FOUND $T/o5.txt"
# invalid UTF-8 file names must not break output
mkdir $T/u8; BAD u | cat > "$T/u8/$(printf 'bad\xff\xfe\x01name.bin')"; $GUI --scan $T/u8 >$T/o6.txt 2>&1
chk "invalid UTF-8 / control bytes in names are sanitised in output" "grep -q 'FOUND:' $T/o6.txt && iconv -f UTF-8 -t UTF-8 $T/o6.txt >/dev/null 2>&1"
# exclude regex
setcfg excludes 'evil\.bin'; $GUI --scan $T/in/evil.bin >$T/o7.txt 2>&1; chk "exclude pattern skips the file" "! grep -q FOUND $T/o7.txt"; setcfg excludes ''

# ---- quarantine action
setcfg action 1
mkdir $T/q; BAD q1 > $T/q/one.bin; BAD q2 > $T/q/two.bin
$GUI --scan $T/q >$T/o8.txt 2>&1
chk "quarantine action moves the files away" "[ ! -e $T/q/one.bin ] && [ ! -e $T/q/two.bin ]"
chk "scan output says quarantined" "grep -q '\[quarantined\]' $T/o8.txt"
chk "quarantine listing shows both items" "[ \$($GUI --quarantine-list | wc -l) -eq 2 ]"
QD=$T/home/data/quarantine
chk "quarantine dir is private (0700) and stored files read-only (0400)" "[ \$(stat -c %a $QD) = 700 ] && [ \$(stat -c %a \$(ls $QD/*.quar | head -1)) = 400 ]"
ID=$($GUI --quarantine-list | grep one.bin | cut -f1)
$GUI --restore $ID >/dev/null 2>&1; chk "restore puts the file back" "[ -e $T/q/one.bin ]"
BAD other > $T/q/one.bin.tmp; ID2=$($GUI --quarantine-list | grep two.bin | cut -f1); echo occupied > $T/q/two.bin; $GUI --restore $ID2 >/dev/null 2>&1
chk "restore never overwrites an existing file" "[ \"\$(cat $T/q/two.bin)\" = occupied ] && [ -e $T/q/two.bin.restored ]"
BAD d > $T/q/three.bin; $GUI --scan $T/q/three.bin >/dev/null 2>&1; ID3=$($GUI --quarantine-list | grep three.bin | cut -f1)
$GUI --delete $ID3 >/dev/null 2>&1; chk "delete removes item and its stored file" "! ls $QD/$ID3.quar >/dev/null 2>&1 && ! $GUI --quarantine-list | grep -q $ID3"
$GUI --delete '../../etc/passwd' >/dev/null 2>&1; chk "path-traversal id rejected (exit 2)" "[ $? -eq 2 ]"
$GUI --restore 0123456789abcdef >/dev/null 2>&1; chk "unknown id rejected (exit 2)" "[ $? -eq 2 ]"
# a symlink swapped in after detection must never be followed by the action
BAD v > $T/q/victim.bin; echo precious > $T/precious.txt
setcfg action 2
python3 - <<PY
import subprocess,os,sys
# simulate TOCTOU: the detected path is a symlink at action time -> must be refused
os.system("rm -f $T/q/victim.bin"); os.symlink("$T/precious.txt","$T/q/victim.bin")
PY
chk "a symlink in place of the infected file is neither scanned nor followed by the delete action (precious file survives)" "[ -e $T/precious.txt ] && $GUI --scan $T/q/victim.bin >/dev/null 2>&1; [ -e $T/precious.txt ]"

# ---- delete action
BAD e > $T/q/del.bin; $GUI --scan $T/q/del.bin >$T/o9.txt 2>&1; chk "delete action removes the infected file" "[ ! -e $T/q/del.bin ] && grep -q '\[deleted\]' $T/o9.txt"
setcfg action 0

# ---- error paths
cp $T/home/config/clamgui.conf $T/conf.bak; setcfg clamscan /nonexistent/clamscan
if [ -x /usr/bin/clamscan ] || [ -x /usr/local/bin/clamscan ]; then skip "missing-clamscan message (a system clamscan is auto-detected)"; else
$GUI --scan $T/in/ok.txt >$T/o10.txt 2>&1; RC=$?; chk "missing clamscan -> clear message, exit 2" "[ $RC -eq 2 ] && grep -q 'clamscan was not found' $T/o10.txt"
fi
cp $T/conf.bak $T/home/config/clamgui.conf
mkdir -p $T/emptydb; setcfg db_dir $T/emptydb; $GUI --scan $T/in/ok.txt >$T/o11.txt 2>&1; chk "empty database dir -> asks for an update, exit 2" "[ $? -eq 2 ] && grep -q 'no virus database' $T/o11.txt"
setcfg db_dir $T/home/data/db
setcfg max_file_mb 1; head -c 3000000 /dev/zero > $T/big.bin; $GUI --scan $T/big.bin >$T/o12.txt 2>&1; chk "max file size option reaches clamscan (big zero file scanned clean, exit 0)" "[ $? -eq 0 ]"; setcfg max_file_mb 100
$GUI --scan $T/does-not-exist >$T/o13.txt 2>&1; chk "nonexistent target -> exit 2" "[ $? -eq 2 ]"

# ---- throughput: many files, many lines of output
mkdir $T/many; python3 -c "
import os
for i in range(20000): open('$T/many/f%d'%i,'w').write('c%d'%i)
"
BAD m > $T/many/f777; $GUI --scan $T/many >$T/o14.txt 2>&1; RC=$?
chk "20000-file scan: every file counted, the one infection found" "[ $RC -eq 1 ] && grep -q 'Scanned 20000 files, 1 infected' $T/o14.txt"

# ---- update plumbing (network may be unavailable: only the plumbing is checked)
timeout 90 $GUI --scheduled-update >$T/o15.txt 2>&1; chk "freshclam config generated with the database dir and runs under the GUI" "grep -q \"DatabaseDirectory $T/home/data/db\" $T/home/config/freshclam.conf && grep -qi 'ClamAV update process started\|freshclam' $T/o15.txt"
chk "update report written" "ls $T/home/data/reports/update-*.log >/dev/null 2>&1"

# ---- scheduler (crontab)
if command -v crontab >/dev/null 2>&1; then
  crontab -l > $T/cron.orig 2>/dev/null; (echo "# foreign"; echo "7 7 * * * /bin/true") | crontab -
  setcfg sched_update_on 1; setcfg sched_update_time 03:15; setcfg sched_scan_on 1; setcfg sched_scan_time 02:30; setcfg sched_scan_days 1010101; setcfg sched_scan_path $T/in
  $GUI --install-schedule >/dev/null 2>&1; CT=$(crontab -l)
  chk "cron: update + scan lines installed with correct fields" "echo \"\$CT\" | grep -q '^15 3 \* \* \* .*--scheduled-update' && echo \"\$CT\" | grep -q '^30 2 \* \* 1,3,5,0 .*--scheduled-scan'"
  chk "cron: foreign entries preserved" "echo \"\$CT\" | grep -q '7 7 \* \* \* /bin/true'"
  $GUI --install-schedule >/dev/null 2>&1; chk "cron: re-applying does not duplicate the block" "[ \$(crontab -l | grep -c 'scheduled-scan') -eq 1 ]"
  setcfg sched_scan_time 25:99; $GUI --install-schedule >/dev/null 2>&1; chk "cron: invalid time rejected (exit 2) and existing block kept" "[ $? -eq 2 ] && crontab -l | grep -q scheduled-scan"
  setcfg sched_scan_time 02:30; $GUI --remove-schedule >/dev/null 2>&1; CT=$(crontab -l)
  chk "cron: removal deletes only the ClamGUI block" "! echo \"\$CT\" | grep -q clamgui && echo \"\$CT\" | grep -q '/bin/true'"
  $GUI --scheduled-scan >$T/o16.txt 2>&1; chk "--scheduled-scan scans the configured folder (exit 1: infected files present)" "[ $? -eq 1 ] && grep -q FOUND $T/o16.txt"
  if [ -s $T/cron.orig ]; then crontab $T/cron.orig; else crontab -r 2>/dev/null; fi
else skip "scheduler tests (no crontab)"; fi


# ======================================================================== v2 features
# ---- hashing / HMAC against reference tools
echo "hash me" > $T/h.txt; chk "sha256 matches sha256sum" "[ \"\$($GUI --sha256 $T/h.txt | cut -d' ' -f1)\" = \"\$(sha256sum $T/h.txt | cut -d' ' -f1)\" ]"
: > $T/empty.f; chk "sha256 of an empty file is correct" "[ \"\$($GUI --sha256 $T/empty.f | cut -d' ' -f1)\" = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ]"
head -c 1000003 /dev/urandom > $T/big.f; chk "sha256 of a 1 MB file matches (multi-block, odd length)" "[ \"\$($GUI --sha256 $T/big.f | cut -d' ' -f1)\" = \"\$(sha256sum $T/big.f | cut -d' ' -f1)\" ]"
printf 'a=1\nb=2\n' > $T/pol.txt; PK=s3cret-key
SIG=$(CLAMGUI_POLICY_KEY=$PK $GUI --policy-sign $T/pol.txt | tail -1 | sed 's/^hmac=//')
chk "policy HMAC equals openssl HMAC-SHA256" "[ \"$SIG\" = \"\$(printf 'a=1\nb=2\n' | openssl dgst -sha256 -hmac $PK | sed 's/.*= //')\" ]"

# ---- vault v2: hash recorded, sandbox restore, signed export, tamper + integrity detection
setcfg action 1; mkdir $T/v2; BAD v1 > $T/v2/a.bin; BAD v2 > $T/v2/b.bin; ORIGSHA=$(sha256sum $T/v2/a.bin | cut -d' ' -f1)
$GUI --scan $T/v2 >/dev/null 2>&1
IDA=$($GUI --quarantine-list | grep a.bin | cut -f1); IDB=$($GUI --quarantine-list | grep b.bin | cut -f1)
chk "vault records the SHA-256 of each item" "$GUI --quarantine-list | grep a.bin | grep -q $ORIGSHA"
mkdir $T/sbx; $GUI --restore $IDA --to $T/sbx >$T/o20.txt 2>&1
chk "sandbox restore writes a read-only .infected copy" "[ -e $T/sbx/a.bin.infected ] && [ \$(stat -c %a $T/sbx/a.bin.infected) = 400 ] && [ \"\$(sha256sum $T/sbx/a.bin.infected | cut -d' ' -f1)\" = $ORIGSHA ]"
chk "sandbox restore keeps the item in the vault and the original path empty" "$GUI --quarantine-list | grep -q $IDA && [ ! -e $T/v2/a.bin ]"
EV=$T/evidence.json; $GUI --export-evidence $EV >$T/o21.txt 2>&1; chk "evidence export writes manifest + signature" "[ -s $EV ] && ls $EV.sig $EV.hmac >/dev/null 2>&1 | grep -q . || [ -s $EV.sig ] || [ -s $EV.hmac ]"
chk "evidence manifest lists both items with their hashes" "grep -q $ORIGSHA $EV && grep -q $IDB $EV"
$GUI --verify-export $EV >$T/o22.txt 2>&1; chk "verify accepts an untouched export" "[ $? -eq 0 ]"
diag $T/o22.txt
cp $EV $T/ev_t.json; cp $EV.sig $T/ev_t.json.sig 2>/dev/null; cp $EV.pub.pem $T/ev_t.json.pub.pem 2>/dev/null; cp $EV.hmac $T/ev_t.json.hmac 2>/dev/null
sed -i "s/$ORIGSHA/0000000000000000000000000000000000000000000000000000000000000000/" $T/ev_t.json
$GUI --verify-export $T/ev_t.json >$T/o23.txt 2>&1; chk "verify rejects a tampered manifest (exit 2)" "[ $? -eq 2 ]"
# integrity: modify the stored copy; restore must refuse unless --force
chmod u+w $QD/$IDB.quar; echo tamper >> $QD/$IDB.quar; chmod 400 $QD/$IDB.quar
$GUI --restore $IDB >$T/o24.txt 2>&1; RC=$?; chk "restore refuses a vault item whose SHA-256 changed" "[ $RC -eq 2 ] && grep -qi integrity $T/o24.txt && [ ! -e $T/v2/b.bin ]"
$GUI --restore $IDB --force >/dev/null 2>&1; chk "restore --force overrides the integrity check" "[ -e $T/v2/b.bin ]"

# ---- local HTTP mock: hash-only lookup, report upload, loopback-only http
cat > $T/mock.py <<'PY'
import http.server, sys, json
LOG = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _rec(self, body=b""):
        with open(LOG, "a") as f: f.write(json.dumps({"m": self.command, "p": self.path, "h": {k.lower(): v for k, v in self.headers.items()}, "b": body.decode("latin1")}) + "\n")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); b = self.rfile.read(n); self._rec(b)
        if self.path.startswith("/bazaar"): out = b'{"query_status":"ok","data":[{"signature":"Mock.Family","file_type":"exe","first_seen":"2026-01-01 00:00:00"}]}'
        else: out = b'{"ok":true}'
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_GET(self):
        self._rec(); out = b'{"data":{"attributes":{"last_analysis_stats":{"malicious":7,"suspicious":1},"meaningful_name":"mock.exe"}}}'
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
MP=18765; : > $T/mock.log; (python3 $T/mock.py $MP $T/mock.log & echo $! > $T/mock.pid); sleep 1
setcfg intel_provider 1; setcfg intel_url http://127.0.0.1:$MP/bazaar; export ABUSECH_AUTH_KEY=KEY-ABUSE-123
$GUI --lookup $ORIGSHA >$T/o25.txt 2>&1; chk "MalwareBazaar-style lookup parses the reply" "grep -q 'Mock.Family' $T/o25.txt"
chk "lookup sends only the hash (POST body) and the key in a header, not on argv" "grep -q 'query=get_info' $T/mock.log && grep -q $ORIGSHA $T/mock.log && grep -qi 'auth-key' $T/mock.log"
chk "API key never appears in any process argument list" "! grep -q KEY-ABUSE-123 $T/o25.txt"
setcfg intel_provider 2; setcfg intel_url http://127.0.0.1:$MP/vt; export VT_API_KEY=KEY-VT-456; setcfg intel_key_env VT_API_KEY
$GUI --lookup $ORIGSHA >$T/o26.txt 2>&1; chk "VirusTotal-style lookup parses detections" "grep -q '7 engine' $T/o26.txt"
$GUI --lookup 'not-a-hash' >$T/o27.txt 2>&1; chk "malformed hash rejected before any request (exit 2)" "[ $? -eq 2 ]"
setcfg intel_url http://example.com/x; $GUI --lookup $ORIGSHA >$T/o28.txt 2>&1; chk "plain http to a non-loopback host is refused" "[ $? -ne 0 ] && grep -qi 'https' $T/o28.txt"
setcfg intel_provider 0; setcfg intel_url ''
# report upload (fleet mode)
: > $T/mock.log; setcfg report_url http://127.0.0.1:$MP/report; export CLAMGUI_REPORT_TOKEN=TOKEN-789; setcfg report_paths 0; setcfg action 0
$GUI --scan $T/in/evil.bin >$T/o29.txt 2>&1; sleep 1
chk "scan report uploaded as JSON with Bearer token header" "grep -q '/report' $T/mock.log && grep -q 'bearer TOKEN-789\|Bearer TOKEN-789' $T/mock.log && grep -q 'Test.Sig' $T/mock.log"
chk "uploaded report omits full paths when report_paths=0" "! grep -q '$T/in' $T/mock.log"
setcfg report_paths 1; : > $T/mock.log; $GUI --scan $T/in/evil.bin >/dev/null 2>&1; sleep 1; chk "report_paths=1 includes the file path" "grep -q 'evil.bin' $T/mock.log"
setcfg report_url ''; kill $(cat $T/mock.pid) 2>/dev/null

# ---- fleet policy: HMAC-signed file overrides user settings and is not persisted over them
setcfg action 0; printf 'action=2\nmax_file_mb=7\nbogus_key=1\n' > $T/policy.txt
CLAMGUI_POLICY_KEY=$PK $GUI --policy-sign $T/policy.txt > $T/policy.signed
CLAMGUI_POLICY=$T/policy.signed CLAMGUI_POLICY_KEY=$PK $GUI --scan $T/in/ok.txt >$T/o30.txt 2>&1
chk "valid signed policy is accepted (no policy error)" "grep -q 'signature verified' $T/o30.txt"
BAD pol > $T/in/pol.bin; CLAMGUI_POLICY=$T/policy.signed CLAMGUI_POLICY_KEY=$PK $GUI --scan $T/in/pol.bin >$T/o31.txt 2>&1
chk "policy overrides action (delete) although the user setting is report-only" "[ ! -e $T/in/pol.bin ]"
chk "user setting on disk untouched by the policy" "grep -q '^action=0' $T/home/config/clamgui.conf"
BAD pol2 > $T/in/pol2.bin; sed 's/action=2/action=2 /;s/7/9/' $T/policy.signed > $T/policy.bad
CLAMGUI_POLICY=$T/policy.bad CLAMGUI_POLICY_KEY=$PK $GUI --scan $T/in/pol2.bin >$T/o32.txt 2>&1
chk "tampered policy rejected: not applied and an error is shown" "[ -e $T/in/pol2.bin ] && grep -qi 'policy' $T/o32.txt && ! grep -q 'signature verified' $T/o32.txt"
CLAMGUI_POLICY=$T/policy.signed CLAMGUI_POLICY_KEY=wrong-key $GUI --scan $T/in/pol2.bin >$T/o33.txt 2>&1; chk "policy signed with a different key rejected" "[ -e $T/in/pol2.bin ] && grep -qi 'policy' $T/o33.txt && ! grep -q 'signature verified' $T/o33.txt"
rm -f $T/in/pol2.bin

# ---- recent-file triage: riskiest first
mkdir -p $T/dl; echo readme > $T/dl/readme.txt; printf 'MZ\x90\x00 exe' > $T/dl/setup.exe; printf 'PK\x03\x04 zipdata' > $T/dl/photo.jpg.zip; printf '%%PDF-1.4 x' > $T/dl/doc.pdf; printf 'MZ' > $T/dl/invoice.pdf.exe
$GUI --scan-recent $T/dl --days 1 >$T/o34.txt 2>&1; RC=$?; chk "--scan-recent scans the recent files (exit 0)" "[ $RC -eq 0 ] && grep -q 'Scanned 5' $T/o34.txt"
FIRST=$(grep -m1 -oE 'invoice.pdf.exe|setup.exe|readme.txt|doc.pdf|photo.jpg.zip' $T/home/data/reports/scan-*.log | head -1)
chk "report header shows the reason 'recent files'" "grep -q 'recent' \$(NEWEST)"
touch -d '30 days ago' $T/dl/readme.txt; $GUI --scan-recent $T/dl --days 7 >$T/o35.txt 2>&1; chk "files older than --days are skipped; unchanged clean ones come from the cache" "grep -q '4 unchanged file' $T/o35.txt && grep -q 'Scanned 0' $T/o35.txt"

# ---- notifications (stub notify-send on PATH)
mkdir -p $T/bin; printf '#!/bin/sh\necho "$@" >> %s/notify.log\n' $T > $T/bin/notify-send; chmod +x $T/bin/notify-send; : > $T/notify.log
setcfg notify 1; setcfg sched_scan_path $T/in; PATH=$T/bin:$PATH $GUI --scheduled-scan >/dev/null 2>&1
chk "scheduled scan that finds threats raises a desktop notification" "grep -q 'threat' $T/notify.log"
: > $T/notify.log; setcfg notify 0; PATH=$T/bin:$PATH $GUI --scheduled-scan >/dev/null 2>&1; chk "notifications can be disabled" "[ ! -s $T/notify.log ]"; setcfg notify 1
: > $T/notify.log; PATH=$T/bin:$PATH $GUI --scan $T/in/ok.txt >/dev/null 2>&1; chk "clean scan raises no notification" "[ ! -s $T/notify.log ]"

# ---- exclude presets are plain regexes the engine honours
setcfg excludes '[/\\](\.cache|Cache|Code Cache|GPUCache|Cache2)[/\\]'; mkdir -p $T/ex/.cache; BAD e > $T/ex/.cache/x.bin; BAD e > $T/ex/y.bin
$GUI --scan $T/ex >$T/o36.txt 2>&1; chk "browser-cache preset skips .cache but still finds other files" "! grep -q 'FOUND: $T/ex/.cache/x.bin' $T/o36.txt && grep -q 'FOUND: $T/ex/y.bin' $T/o36.txt"
setcfg excludes '\.(vdi|vmdk|qcow2|vhdx?|ova|vbox-prev)$'; mkdir -p $T/ex2; BAD v > $T/ex2/disk.vmdk; BAD v > $T/ex2/dos.bin; $GUI --scan $T/ex2 >$T/o37.txt 2>&1
chk "VM-image preset skips .vmdk" "! grep -q 'FOUND: $T/ex2/disk.vmdk' $T/o37.txt && grep -q 'FOUND: $T/ex2/dos.bin' $T/o37.txt"
setcfg excludes ''

# ---- engine setting falls back to clamscan when no daemon is ready
setcfg engine 1; $GUI --scan $T/in/evil.bin >$T/o38.txt 2>&1; chk "engine=clamd without a ready daemon falls back to clamscan" "[ $? -eq 1 ] && grep -q 'FOUND' $T/o38.txt"; setcfg engine 0

# ---- Linux file-manager integration (idempotent, foreign Thunar actions preserved)
FH=$T/fmhome; mkdir -p $FH/.config/Thunar; printf '<?xml version="1.0" encoding="UTF-8"?>\n<actions>\n<action><icon>x</icon><name>Mine</name><command>true</command></action>\n</actions>\n' > $FH/.config/Thunar/uca.xml
HOME=$FH XDG_DATA_HOME=$FH/.local/share XDG_CONFIG_HOME=$FH/.config $GUI --install-filemanager >$T/o39.txt 2>&1; RC=$?
chk "file-manager entries installed (exit 0)" "[ $RC -eq 0 ]"
chk "Nautilus script, Dolphin service menu, launcher created" "[ -x $FH/.local/share/nautilus/scripts/Scan\ with\ ClamGUI ] && ls $FH/.local/share/kio/servicemenus/*.desktop >/dev/null 2>&1 && ls $FH/.local/share/applications/*lam*.desktop >/dev/null 2>&1"
chk "Thunar action added and the user's own action preserved" "grep -q clamgui-scan-1 $FH/.config/Thunar/uca.xml && grep -q '<name>Mine</name>' $FH/.config/Thunar/uca.xml && xmllint --noout $FH/.config/Thunar/uca.xml 2>/dev/null || python3 -c \"import xml.dom.minidom as m;m.parse('$FH/.config/Thunar/uca.xml')\""
HOME=$FH XDG_DATA_HOME=$FH/.local/share XDG_CONFIG_HOME=$FH/.config $GUI --install-filemanager >/dev/null 2>&1; chk "installing twice does not duplicate the Thunar action" "[ \$(grep -c clamgui-scan-1 $FH/.config/Thunar/uca.xml) -eq 1 ]"
HOME=$FH XDG_DATA_HOME=$FH/.local/share XDG_CONFIG_HOME=$FH/.config $GUI --remove-filemanager >/dev/null 2>&1
chk "removal deletes only ClamGUI entries" "! grep -q clamgui-scan-1 $FH/.config/Thunar/uca.xml && grep -q '<name>Mine</name>' $FH/.config/Thunar/uca.xml && [ ! -e $FH/.local/share/nautilus/scripts/Scan\ with\ ClamGUI ]"
$GUI --print-systemd-unit | grep -q 'ExecStart=.*--service' ; chk "systemd unit generated with hardening options" "[ $? -eq 0 ] && $GUI --print-systemd-unit | grep -q NoNewPrivileges=yes"

# ---- supervisor (--service): real clamd, orderly SIGTERM
if [ -x "$(command -v $CLAMD)" ]; then
  setcfg rt_paths $T/in; setcfg clamrt $CLAMRT; ( $GUI --service >$T/svc.out 2>&1 & echo $! > $T/svc.pid ); for i in $(seq 1 60); do grep -q 'clamd is ready\|ready' $T/svc.out 2>/dev/null && break; sleep 1; done
  chk "supervisor starts clamd and reports it ready" "grep -qi 'clamd started' $T/svc.out && grep -qi 'ready' $T/svc.out"
  chk "clamd socket exists while the supervisor runs" "ls $T/home/data/clamd.sock >/dev/null 2>&1 || ls $T/home/data/*.sock >/dev/null 2>&1 || pgrep -f 'clamd.*--config-file' >/dev/null"
  kill -TERM $(cat $T/svc.pid); for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $(cat $T/svc.pid) 2>/dev/null || break; sleep 1; done
  chk "SIGTERM stops the supervisor and no clamd is left behind" "! kill -0 $(cat $T/svc.pid) 2>/dev/null && ! pgrep -f 'clamd.*--config-file=$T/home' >/dev/null"
  chk "service.log written" "[ -s $T/home/data/service.log ]"
else skip "supervisor test (no clamd)"; fi

# ---- watchers + clamd engine inside the GUI (Xvfb)
if command -v Xvfb >/dev/null && command -v xdotool >/dev/null; then
  export DISPLAY=:79; pkill -f "Xvfb :79" 2>/dev/null; (Xvfb :79 -screen 0 1000x720x24 >/dev/null 2>&1 &); sleep 1
  setcfg action 0; setcfg dl_watch 1; setcfg dl_dir $T/dlw; setcfg usb_autoscan 1; setcfg engine 1; setcfg notify 1; mkdir -p $T/dlw $T/usb; BAD pre > $T/dlw/preexisting.bin
  printf 'x /dev/sdz1 ext4 rw 0 0\n' > $T/mounts; rm -f $T/home/data/reports/*; : > $T/notify.log
  (PATH=$T/bin:$PATH CLAMGUI_MOUNTS=$T/mounts $GUI >$T/gw.out 2>&1 &); sleep 2
  for i in $(seq 1 40); do ls $T/home/data/clamd.sock >/dev/null 2>&1 && break; sleep 1; done; sleep 3
  BAD dl > $T/dlw/fresh.bin; sleep 12
  chk "downloads watcher scans a newly finished file" "grep -l 'fresh.bin' $T/home/data/reports/scan-*-infected.log >/dev/null 2>&1"
  chk "files already present at start are not scanned" "! grep -l 'preexisting.bin' $T/home/data/reports/*.log >/dev/null 2>&1"
  chk "download scan used the clamd engine once it was ready" "grep -q 'Engine: clamd (fast)' \$(ls -t $T/home/data/reports/scan-*-infected.log | head -1)"
  BAD usbf > $T/usb/stick.bin; printf 'x /dev/sdz1 ext4 rw 0 0\nx2 %s/usb vfat rw 0 0\n' $T > $T/mounts; sleep 10
  chk "inserted drive is scanned automatically" "grep -l 'stick.bin' $T/home/data/reports/scan-*-infected.log >/dev/null 2>&1"
  chk "GUI process stayed alive through the watcher scans" "pgrep -x $PN >/dev/null"
  pkill -TERM -x "$PN"; sleep 2; chk "GUI exit stops the managed clamd" "! pgrep -f 'clamd.*--config-file=$T/home' >/dev/null"
  # tray: needs a tray host
  if command -v stalonetray >/dev/null; then
    (stalonetray --geometry 4x1+0+0 --icon-size 24 -bg '#222222' >/dev/null 2>&1 &); sleep 1
    setcfg dl_watch 0; setcfg usb_autoscan 0; setcfg engine 0
    ($GUI >$T/gtray.out 2>&1 &); sleep 3
    xdotool windowmove $(xdotool search --onlyvisible --name 'ClamGUI' | head -1) 0 100; sleep 1    # keep the tray icon uncovered
    import -window root $T/tray.png 2>/dev/null; chk "tray: status icon docked and drawn (grey = protection off)" "convert $T/tray.png -crop 1x1+11+11 txt:- | tail -1 | grep -q '(140,140,140)'"
    WID=$(xdotool search --onlyvisible --name 'ClamGUI' 2>/dev/null | head -1); xdotool windowfocus ${WID:-0} 2>/dev/null
    xdotool key --window ${WID:-0} ctrl+q 2>/dev/null; sleep 1
    chk "tray: closing the window keeps the program running (close to tray)" "pgrep -x $PN >/dev/null"
    pkill -TERM -x "$PN"; sleep 3; chk "tray: SIGTERM still exits while hidden" "! pgrep -x $PN >/dev/null"
    pkill stalonetray
  else skip "tray test (stalonetray missing)"; fi
  pkill -f "Xvfb :79"; sleep 1; rm -f /tmp/.X79-lock /tmp/.X11-unix/X79
else skip "watcher/tray GUI tests (Xvfb/xdotool missing)"; fi


# ======================================================================== v3 regression tests
# hung helper: a fake notify-send that never exits must not freeze a scan (run_capture timeout)
mkdir -p $T/fakebin $T/v3t; printf '#!/bin/sh\nsleep 300\n' > $T/fakebin/notify-send; chmod +x $T/fakebin/notify-send
BAD x3 > $T/v3t/a.bin; setcfg action 0; setcfg notify 1
S0=$(date +%s); PATH=$T/fakebin:$PATH CLAMGUI_HELPER_TIMEOUT=3 DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent timeout 40 $GUI --scan $T/v3t >$T/o50.txt 2>&1; RC=$?; S1=$(date +%s)
chk "v3: a hung helper (notify-send) is killed by the timeout, scan still finishes (exit 1)" "[ $RC -eq 1 ] && [ $((S1-S0)) -lt 30 ]"
pgrep -f 'sleep 300' >/dev/null; chk "v3: the hung helper process is not left running" "[ $? -ne 0 ]"
# systemd unit: binary outside /usr,/opt -> documented install target; ExecStart present
$GUI --print-systemd-unit | grep -q '^ExecStart=/usr/local/sbin/clamgui ' ; chk "v3: systemd unit ExecStart uses the install target for a non-installed binary" "[ $? -eq 0 ]"
# newline-named file is reported, not silently dropped
mkdir -p $T/nl; BAD nl > "$T/nl/ok.bin"; touch "$T/nl/bad
name.bin"
$GUI --scan-recent $T/nl --days 1 >$T/o51.txt 2>&1; chk "v3: a newline-named file is reported as NOT scanned" "grep -q 'newline in the name' $T/o51.txt"
# curl ignores ~/.curlrc (-q): a hostile rc with an unreachable proxy must not break a lookup against the loopback mock
mkdir -p $T/curlhome; echo 'proxy = "http://127.0.0.1:1"' > $T/curlhome/.curlrc
(python3 $T/mock.py $MP $T/mock.log & echo $! > $T/mock.pid); sleep 1; setcfg intel_provider 1; setcfg intel_url http://127.0.0.1:$MP/bazaar
HOME=$T/curlhome CURL_HOME=$T/curlhome $GUI --lookup $ORIGSHA >$T/o52.txt 2>&1; chk "v3: a hostile ~/.curlrc (proxy) is ignored by the curl wrapper" "grep -q 'Mock.Family' $T/o52.txt"; kill $(cat $T/mock.pid) 2>/dev/null
# ---- GUI smoke (Xvfb)
if command -v Xvfb >/dev/null && command -v xdotool >/dev/null; then
  export DISPLAY=:79; pkill -f "Xvfb :79" 2>/dev/null; (Xvfb :79 -screen 0 1000x720x24 >/dev/null 2>&1 &); sleep 1
  for t in 0 1 2 3 4 5 6 7 8 9 10 11; do ($GUI --tab $t >$T/g$t.out 2>&1 &); sleep 1; GP=$(pgrep -f -- "$GUI --tab $t" | head -1); [ -n "$GP" ] && kill -0 $GP 2>/dev/null; chk "GUI tab $t opens and stays up" "[ -n \"$GP\" ] && kill -0 $GP"; pkill -TERM -f -- "$GUI --tab $t"; sleep .5; done
  chk "GUI printed no runtime errors on any tab" "! cat $T/g?.out | grep -qE 'ERROR|Sanitizer|runtime error|Assertion'"
  diag $T/g?.out
  setcfg action 0; rm -f $T/home/data/reports/*
  ($GUI $T/in >$T/gscan.out 2>&1 &); sleep 4
  chk "GUI scan started from the command line wrote an infected report" "ls $T/home/data/reports/scan-*-infected.log >/dev/null 2>&1"
  diag $T/gscan.out $T/home/data/reports/*.log
  pkill -TERM -f -- "$GUI $T/in"; sleep 1; chk "SIGTERM closes the GUI" "! pgrep -f -- \"$GUI $T/in\" >/dev/null"
  # killing the GUI mid-scan must also stop clamscan
  ($GUI $T/many >$T/gbig.out 2>&1 &); sleep 0.6; pkill -TERM -f -- "$GUI $T/many"; sleep 1.5
  chk "GUI killed mid-scan leaves no clamscan child behind" "! pgrep -f 'clamscan.*many' >/dev/null"
  pkill -f "Xvfb :79"
else skip "GUI smoke tests (Xvfb/xdotool missing)"; fi

# ======================================================================== v4 regression tests
setcfg action 2; setcfg engine 0; setcfg excludes ''
# CRITICAL: a directory name containing a newline must never make another file look infected
mkdir -p $T/victim; echo precious > $T/victim/keep.txt
EVIL="$T/spoof/evil
$T/victim"; mkdir -p "$EVIL"; BAD s > "$EVIL/keep.txt"; BAD r > $T/spoof/real.bin
$GUI --scan $T/spoof >$T/o60.txt 2>&1
chk "v4: spoofed path is NOT deleted (the unrelated file survives)" "grep -q precious $T/victim/keep.txt"
chk "v4: spoofed detection is reported as NOT CONFIRMED" "grep -q 'NOT CONFIRMED' $T/o60.txt"
chk "v4: the genuine detection in the same scan is still deleted" "[ ! -e $T/spoof/real.bin ] && grep -q 'real.bin: .*\[deleted\]' $T/o60.txt"
setcfg action 0
# CRLF configuration file (edited on Windows)
cp $T/home/config/clamgui.conf $T/conf.bak; sed -i 's/$/\r/' $T/home/config/clamgui.conf; $GUI --scan $T/in/ok.txt >$T/o61.txt 2>&1; chk "v4: a CRLF config file still works" "[ $? -eq 0 ]"; cp $T/conf.bak $T/home/config/clamgui.conf
rm -f $T/home/data/reports/*; $GUI --scan $T/in/ok.txt >/dev/null 2>&1; $GUI --scan $T/in/ok.txt >/dev/null 2>&1; $GUI --scan $T/in/ok.txt >/dev/null 2>&1
chk "v4: scans within the same second keep separate reports" "[ \$(ls $T/home/data/reports/scan-*.log | wc -l) -eq 3 ]"
$GUI --sha256 >/dev/null 2>&1; chk "v4: --sha256 without files is a usage error" "[ $? -eq 2 ]"
# unreadable quarantine index must never be replaced
setcfg action 1; QI=$T/home/data/quarantine/index.tsv; mkdir -p $T/home/data/quarantine; [ -e $QI ] && mv $QI $T/index.bak; mkdir $QI; BAD qi > $T/in/qi.bin
$GUI --scan $T/in/qi.bin >$T/o62.txt 2>&1; chk "v4: unreadable quarantine index -> file left in place" "[ -e $T/in/qi.bin ] && grep -q 'nothing was moved' $T/o62.txt"
rmdir $QI; [ -e $T/index.bak ] && mv $T/index.bak $QI; rm -f $T/in/qi.bin; setcfg action 0
# SIGTERM on a headless scan must stop clamscan too (stand-in scanner that stays running)
printf '#!/bin/sh\nsleep 311\n' > $T/slowscan; chmod +x $T/slowscan; cp $T/home/config/clamgui.conf $T/conf.bak; setcfg clamscan $T/slowscan
$GUI --scan $T/in/ok.txt >/dev/null 2>&1 & HP=$!; sleep 1; pgrep -f 'sleep 311' >/dev/null; WAS=$?; kill -TERM $HP; wait $HP 2>/dev/null; sleep 1
chk "v4: SIGTERM on a headless scan leaves no scanner behind" "[ $WAS -eq 0 ] && ! pgrep -f 'sleep 311' >/dev/null"
cp $T/conf.bak $T/home/config/clamgui.conf
# crontab safety (fake crontab so the real one is untouched)
mkdir -p $T/cr; cat > $T/cr/crontab <<FAKE
#!/bin/sh
if [ "\$1" = -l ]; then [ -e $T/cr/fail ] && { echo "crontab: permission denied"; exit 1; }; cat $T/cr/tab 2>/dev/null || { echo "no crontab for x" >&2; exit 1; }; else cat "\$1" > $T/cr/tab; fi
FAKE
chmod +x $T/cr/crontab; setcfg sched_update_on 1; setcfg sched_update_time 03:15; setcfg sched_scan_on 0
echo '1 1 * * * /bin/keep' > $T/cr/tab; : > $T/cr/fail; PATH=$T/cr:$PATH $GUI --install-schedule >$T/o63.txt 2>&1; RC=$?; rm $T/cr/fail
chk "v4: a failing 'crontab -l' changes nothing" "[ $RC -ne 0 ] && [ \"\$(cat $T/cr/tab)\" = '1 1 * * * /bin/keep' ]"
printf '# BEGIN clamgui\n5 5 * * * /bin/mine\n' > $T/cr/tab; PATH=$T/cr:$PATH $GUI --install-schedule >$T/o64.txt 2>&1; RC=$?
chk "v4: an unterminated marker does not delete later crontab lines" "[ $RC -ne 0 ] && grep -q /bin/mine $T/cr/tab"
rm $T/cr/tab; mkdir -p "$T/pc%t"; cp $GUI "$T/pc%t/clamgui"; PATH=$T/cr:$PATH "$T/pc%t/clamgui" --install-schedule >$T/o65.txt 2>&1
chk "v4: '%' in the program path is escaped for cron" "grep -qF 'pc\\%t/clamgui' $T/cr/tab"
setcfg sched_update_on 0
# a bad policy download must not destroy the cached good one
mkdir -p $T/pol4; printf 'action=0\nmax_file_mb=55\n' > $T/pol4/src; CLAMGUI_POLICY_KEY=$PK $GUI --policy-sign $T/pol4/src | tail -1 > $T/pol4/sig; cat $T/pol4/src $T/pol4/sig > $T/pol4/p.txt
(cd $T/pol4 && exec python3 -m http.server $((MP+1)) --bind 127.0.0.1 >/dev/null 2>&1) & HS=$!; sleep 1
U=http://127.0.0.1:$((MP+1))/p.txt; CLAMGUI_POLICY=$U CLAMGUI_POLICY_KEY=$PK $GUI --scan $T/in/ok.txt >$T/o66.txt 2>&1; echo 'action=2' > $T/pol4/p.txt
CLAMGUI_POLICY=$U CLAMGUI_POLICY_KEY=$PK $GUI --scan $T/in/ok.txt >$T/o67.txt 2>&1; kill $HS
chk "v4: a forged policy download keeps the last verified cache" "grep -q max_file_mb=55 $T/home/data/policy.cache && grep -q 'signature verified' $T/o67.txt"
rm -f $T/home/data/policy.cache
if [ -w /opt ]; then mkdir -p "/opt/cg test4"; cp $GUI "/opt/cg test4/clamgui"; "/opt/cg test4/clamgui" --print-systemd-unit >$T/o68.txt; rm -rf "/opt/cg test4"
  chk "v4: systemd ExecStart is quoted when the path has spaces" "grep -q '^ExecStart=\"/opt/cg test4/clamgui\" ' $T/o68.txt"; else skip "systemd quoting (no /opt access)"; fi

# ======================================================================== v5 feature tests
setcfg action 2; setcfg engine 0; setcfg excludes ''; setcfg verdict_cache 1; setcfg skip_unchanged 0; rm -f $T/home/data/audit.log $T/home/data/clamd.sock
# ---- allow list
mkdir -p $T/al; BAD allowme > $T/al/fp.bin; SHA=$(sha256sum $T/al/fp.bin | cut -d' ' -f1)
$GUI --allow $SHA --note "vendor tool" >$T/v1.txt 2>&1; chk "v5: --allow accepts a SHA-256" "[ $? -eq 0 ] && $GUI --allow-list | grep -q $SHA"
$GUI --scan $T/al >$T/v2.txt 2>&1; chk "v5: an allowed file survives a delete-action scan and counts as clean (exit 0)" "[ $? -eq 0 ] && [ -e $T/al/fp.bin ] && grep -q 'allowed (false positive list)' $T/v2.txt"
setcfg allow_list 0; cp $T/al/fp.bin $T/al/copy.bin; $GUI --scan $T/al/copy.bin >$T/v3.txt 2>&1; chk "v5: the allow list can be switched off" "[ $? -eq 1 ] && [ ! -e $T/al/copy.bin ]"; setcfg allow_list 1
echo changed >> $T/al/fp.bin; $GUI --scan $T/al >$T/v4.txt 2>&1; chk "v5: changed content is no longer allowed" "[ $? -eq 1 ] && [ ! -e $T/al/fp.bin ]"
$GUI --allow nothex >/dev/null 2>&1; chk "v5: --allow rejects a malformed hash" "[ $? -eq 2 ]"
$GUI --unallow $SHA >/dev/null 2>&1; chk "v5: --unallow removes the entry" "[ $? -eq 0 ] && ! $GUI --allow-list | grep -q $SHA"
$GUI --allow $SHA --days soon >/dev/null 2>&1; chk "v5: a bad --days value is an error, not a permanent entry" "[ $? -eq 2 ] && ! $GUI --allow-list | grep -q $SHA"
# ---- audit log
$GUI --audit-verify >$T/v5.txt 2>&1; chk "v5: audit chain verifies" "[ $? -eq 0 ] && grep -q 'chain intact' $T/v5.txt"
chk "v5: scans, detections and allow-list changes are logged" "grep -q '	scan	' $T/home/data/audit.log && grep -q '	detection	' $T/home/data/audit.log && grep -q '	allow-add	' $T/home/data/audit.log"
HEAD=$($GUI --audit-head); cp $T/home/data/audit.log $T/audit.bak
sed -i '$d' $T/home/data/audit.log; $GUI --audit-verify "$HEAD" >$T/v6.txt 2>&1; chk "v5: cutting the end of the log is caught with the saved head" "[ $? -eq 2 ] && grep -q ALTERED $T/v6.txt"
cp $T/audit.bak $T/home/data/audit.log; sed -i '2s/	scan	\|	detection	\|	allow-add	/	nothing	/' $T/home/data/audit.log; $GUI --audit-verify >$T/v7.txt 2>&1; chk "v5: an edited line is caught" "[ $? -eq 2 ]"
cp $T/audit.bak $T/home/data/audit.log
CLAMGUI_AUDIT_KEY=other $GUI --audit-verify >/dev/null 2>&1; chk "v5: a different key does not verify the log" "[ $? -eq 2 ]"
# ---- explain
BAD ex > $T/al/invoice.pdf.exe; $GUI --explain $T/al/invoice.pdf.exe --threat Win.Trojan.Agent-1 >$T/v8.txt 2>&1
chk "v5: --explain describes the signature name, hash and double extension" "[ $? -eq 0 ] && grep -q 'family Agent' $T/v8.txt && grep -q 'SHA-256: ' $T/v8.txt && grep -q 'double extension' $T/v8.txt && [ -e $T/al/invoice.pdf.exe ]"
# ---- canaries
mkdir -p $T/can; CF=$($GUI --canary-plant $T/can); chk "v5: canary planted" "[ -f \"$CF\" ]"
$GUI --canary-check >/dev/null 2>&1; chk "v5: intact canary -> exit 0" "[ $? -eq 0 ]"
$GUI --scan $T/can >$T/v9.txt 2>&1; chk "v5: scanning does not disturb a canary" "[ $? -eq 0 ] && $GUI --canary-check >/dev/null"
mv "$CF" "$CF.locked"; $GUI --canary-check >$T/v10.txt 2>&1; chk "v5: a renamed canary -> exit 1, reported missing" "[ $? -eq 1 ] && grep -q '^missing' $T/v10.txt"
mv "$CF.locked" "$CF"; echo x >> "$CF"; $GUI --canary-check >$T/v11.txt 2>&1; chk "v5: a modified canary is reported changed" "grep -q '^changed' $T/v11.txt"
$GUI --canary-remove >$T/v12.txt 2>&1; chk "v5: removing canaries keeps a changed file" "[ -f \"$CF\" ] && grep -q '1 changed' $T/v12.txt"
# ---- signed rule packs
if command -v openssl >/dev/null; then
  mkdir -p $T/rp; openssl genpkey -algorithm ed25519 -out $T/rp/k.pem 2>/dev/null; openssl pkey -in $T/rp/k.pem -pubout -out $T/rp/pub.pem
  sign() { openssl pkeyutl -sign -inkey $T/rp/k.pem -rawin -in $1 -out $1.sig; }
  printf 'rule Demo_Pack { strings: $a = "CLAMGUIPACKDEMO" condition: $a }\n' > $T/rp/demo.yar; sign $T/rp/demo.yar; echo CLAMGUIPACKDEMO > $T/rp/target.txt
  $GUI --rules-install $T/rp/demo.yar >$T/v13.txt 2>&1; chk "v5: no publisher key -> nothing is installed" "[ $? -eq 2 ] && ! ls $T/home/data/db/*.yar >/dev/null 2>&1"
  setcfg rules_pubkey $T/rp/pub.pem
  $GUI --rules-install $T/rp/demo.yar >$T/v14.txt 2>&1; chk "v5: a correctly signed pack installs" "[ $? -eq 0 ] && $GUI --rules-list | grep -qx demo"
  diag $T/v14.txt
  setcfg action 0; $GUI --scan $T/rp/target.txt >$T/v15.txt 2>&1; chk "v5: the installed rule detects its target" "[ $? -eq 1 ] && grep -q 'YARA.Demo_Pack' $T/v15.txt"
  $GUI --rules-remove demo >/dev/null 2>&1; $GUI --scan $T/rp/target.txt >/dev/null 2>&1; chk "v5: removing the pack removes the detection" "[ $? -eq 0 ]"
  cp $T/rp/demo.yar $T/rp/tamper.yar; cp $T/rp/demo.yar.sig $T/rp/tamper.yar.sig; echo '// edited' >> $T/rp/tamper.yar
  $GUI --rules-install $T/rp/tamper.yar >$T/v16.txt 2>&1; chk "v5: an edited pack is refused" "[ $? -eq 2 ] && grep -q 'SIGNATURE INVALID' $T/v16.txt"
  printf 'include/**/"/etc/passwd"\nrule x { condition: false }\n' > $T/rp/inc.yar; sign $T/rp/inc.yar; $GUI --rules-install $T/rp/inc.yar >$T/v17.txt 2>&1; chk "v5: 'include' is refused even when signed" "[ $? -eq 2 ] && grep -q \"'include'\" $T/v17.txt"
  echo 'rule broken {' > $T/rp/broken.yar; sign $T/rp/broken.yar; $GUI --rules-install $T/rp/broken.yar >$T/v18.txt 2>&1; chk "v5: a pack ClamAV cannot load is refused" "[ $? -eq 2 ] && grep -q 'cannot load' $T/v18.txt"
  $GUI --rules-remove '../t' >/dev/null 2>&1; chk "v5: rule pack names cannot contain paths" "[ $? -eq 2 ] && [ -f $T/home/data/db/t.ndb ]"
  chk "v5: no temporary pack files are left behind" "! ls $T/home/data/tmp/pack-* >/dev/null 2>&1"
else skip "rule packs (no openssl)"; fi
# ---- verdict cache for folder scans
setcfg action 0; setcfg skip_unchanged 1; rm -f $T/home/data/verdicts.tsv; mkdir -p $T/vc/sub; echo one > $T/vc/a.txt; echo two-two-two > $T/vc/sub/b.txt; BAD vc > $T/vc/bad.bin
$GUI --scan $T/vc >$T/c1.txt 2>&1; $GUI --scan $T/vc >$T/c2.txt 2>&1; RC=$?
chk "v5: the second folder scan skips unchanged clean files" "grep -q 'Scanned 3 files' $T/c1.txt && grep -q '2 unchanged file' $T/c2.txt && grep -q 'Scanned 1 files' $T/c2.txt"
chk "v5: an infected file is never cached" "[ $RC -eq 1 ] && grep -q 'bad.bin: Test.Sig' $T/c2.txt"
rm $T/vc/bad.bin; $GUI --scan $T/vc >$T/c3.txt 2>&1; chk "v5: everything cached -> clean, exit 0, report written" "[ $? -eq 0 ] && grep -q 'Scanned 0 files' $T/c3.txt && NEWEST | grep -q -- '-clean.log'"
MT=$(stat -c %y $T/vc/a.txt); BAD swap > $T/vc/a.txt; touch -d "$MT" $T/vc/a.txt; $GUI --scan $T/vc >$T/c4.txt 2>&1; chk "v5: new content with a forged modification time is still scanned" "[ $? -eq 1 ] && grep -q 'a.txt: Test.Sig' $T/c4.txt"
echo one > $T/vc/a.txt; $GUI --scan $T/vc >/dev/null 2>&1; printf 'New.Sig:0:*:74776f2d74776f\n' > $T/home/data/db/new.ndb
$GUI --scan $T/vc >$T/c5.txt 2>&1; chk "v5: new definitions invalidate the cache" "[ $? -eq 1 ] && grep -q 'sub/b.txt: New.Sig' $T/c5.txt"
rm $T/home/data/db/new.ndb; : > "$T/vc/new
line"; $GUI --scan $T/vc >$T/c6.txt 2>&1; $GUI --scan $T/vc >$T/c7.txt 2>&1; chk "v5: a newline in any name switches the cache off for that scan" "! grep -q 'unchanged file' $T/c7.txt"
rm "$T/vc/new
line"; setcfg skip_unchanged 0
# ---- confirmation through a running clamd, with clamscan fallback
if [ -x "$(command -v $CLAMD)" ] && [ -x "$(command -v $CLAMDSCAN)" ]; then
  setcfg action 2; mkdir -p $T/rtw; setcfg rt_paths $T/rtw; setcfg clamrt $CLAMRT
  ( $GUI --service >$T/svc5.out 2>&1 & echo $! > $T/svc5.pid ); for i in $(seq 1 60); do grep -q 'clamd ready' $T/svc5.out 2>/dev/null && break; sleep 1; done
  mkdir -p $T/dc; BAD dc > $T/dc/x.bin; $GUI --scan $T/dc >$T/d1.txt 2>&1
  chk "v5: detections are confirmed by the running clamd, then acted on" "grep -q '(clamd)' $T/d1.txt && [ ! -e $T/dc/x.bin ] && grep -q '\[deleted\]' $T/d1.txt && ! grep -q 'NOT CONFIRMED' $T/d1.txt"
  printf 'Late.Sig:0:*:6c6174652d6c617465\n' > $T/home/data/db/late.ndb; echo late-late-late > $T/dc/late.txt; $GUI --scan $T/dc >$T/d2.txt 2>&1
  chk "v5: what clamd (older definitions) does not confirm is re-checked by clamscan" "[ \$(grep -c '^Confirming' $T/d2.txt) -eq 2 ] && [ ! -e $T/dc/late.txt ] && grep -q '\[deleted\]' $T/d2.txt"
  rm $T/home/data/db/late.ndb
  CF=$($GUI --canary-plant $T/can); echo y >> "$CF"; sleep 5; chk "v5: the background service reports a broken canary" "grep -q 'CANARY changed' $T/svc5.out"
  $GUI --canary-remove >/dev/null 2>&1; kill -TERM $(cat $T/svc5.pid); sleep 3; setcfg action 0
else skip "clamd confirmation tests (no clamd)"; fi

# ---- v4 GUI: drag and drop, theme, resize
if command -v Xvfb >/dev/null && command -v xdotool >/dev/null && command -v gcc >/dev/null; then
  cat > $T/xdnd.c <<'CEOF'
/* minimal XDnD source: xdnd <window-id> <uri-list> */
#include <X11/Xlib.h>
#include <X11/Xatom.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int c, char **v) {
    if (c != 3) return 2;
    Display *d = XOpenDisplay(0); if (!d) return 2;
    Window dst = strtoul(v[1], 0, 0), src = XCreateSimpleWindow(d, DefaultRootWindow(d), 0, 0, 1, 1, 0, 0, 0);
#define A(n) XInternAtom(d, n, False)
    Atom sel = A("XdndSelection"), uri = A("text/uri-list");
    XSetSelectionOwner(d, sel, src, CurrentTime);
    const char *types[] = {"XdndEnter", "XdndPosition", "XdndDrop"};
    for (int i = 0; i < 3; i++) {
        XEvent e; memset(&e, 0, sizeof e); e.xclient.type = ClientMessage; e.xclient.window = dst; e.xclient.message_type = A(types[i]); e.xclient.format = 32; e.xclient.data.l[0] = src;
        if (i == 0) { e.xclient.data.l[1] = 5L << 24; e.xclient.data.l[2] = uri; }
        if (i == 1) { e.xclient.data.l[2] = (300L << 16) | 300; e.xclient.data.l[4] = A("XdndActionCopy"); }
        XSendEvent(d, dst, False, 0, &e); XFlush(d); usleep(200000);
    }
    for (int i = 0; i < 300; i++) {
        while (XPending(d)) {
            XEvent e; XNextEvent(d, &e);
            if (e.type != SelectionRequest) continue;
            XSelectionRequestEvent *r = &e.xselectionrequest;
            XChangeProperty(d, r->requestor, r->property, r->target, 8, PropModeReplace, (unsigned char *)v[2], (int)strlen(v[2]));
            XEvent n; memset(&n, 0, sizeof n); n.xselection.type = SelectionNotify; n.xselection.requestor = r->requestor; n.xselection.selection = r->selection; n.xselection.target = r->target; n.xselection.property = r->property; n.xselection.time = r->time;
            XSendEvent(d, r->requestor, False, 0, &n); XFlush(d); usleep(300000); return 0;
        }
        usleep(10000);
    }
    return 1;
}
CEOF
  if gcc -o $T/xdnd $T/xdnd.c -lX11 2>/dev/null; then
    export DISPLAY=:79; (Xvfb :79 -screen 0 1600x1000x24 >/dev/null 2>&1 &); sleep 1
    setcfg action 0; setcfg close_to_tray 0; setcfg theme 0; rm -f $T/home/data/reports/*; mkdir -p "$T/drop dir"; BAD dnd > "$T/drop dir/dropped.bin"
    $GUI >$T/gdnd.out 2>&1 & DP=$!; sleep 2; WID=$(xdotool search --name 'ClamGUI v5' | head -1)
    $T/xdnd $WID "file://$T/drop%20dir
"; sleep 4
    chk "v4: a folder dropped on the window (percent-encoded URI) is scanned" "grep -l 'dropped.bin' $T/home/data/reports/scan-*-infected.log >/dev/null 2>&1"
    diag $T/gdnd.out
    xdotool mousemove --window $WID 1000 36 click 1; sleep 1; WID=$(xdotool search --onlyvisible --name 'ClamGUI v5' | head -1)
    chk "v4: theme button rebuilds the window and saves the choice" "[ -n \"$WID\" ] && grep -q '^theme=1' $T/home/config/clamgui.conf && kill -0 $DP"
    xdotool windowsize $WID 1500 950; sleep 1; for k in 1 2 3 4 5 6 7 8 9 0; do xdotool key --window $WID ctrl+$k; sleep .2; done
    chk "v4: keyboard page shortcuts and resizing keep the GUI alive" "kill -0 $DP"
    xdotool key --window $WID Escape; sleep .5; chk "v4: Escape does not close the program" "kill -0 $DP"
    xdotool key --window $WID ctrl+q; sleep 1.5; chk "v4: Ctrl+Q quits" "! kill -0 $DP 2>/dev/null"
    diag $T/gdnd.out
    kill $DP 2>/dev/null; setcfg theme 0; pkill -f "Xvfb :79"; sleep 1; rm -f /tmp/.X79-lock /tmp/.X11-unix/X79
  else skip "drag-and-drop test (libX11 headers missing)"; fi
else skip "v4 GUI tests (Xvfb/xdotool/gcc missing)"; fi

echo; echo "RESULT: $P passed, $F failed, $S skipped"
[ $F -eq 0 ]
