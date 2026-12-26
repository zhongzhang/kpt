#!/usr/bin/env bash
# Interop test: KeePassXC (keepassxc-cli 2.7.6) <-> kpt. Uses only synthetic
# test databases created here. Exit non-zero on any failure.
set -u
cd "$(dirname "$0")"
K=${KPT:-../target/release/kpt}
if [ -n "${KEEPASSXC_CLI:-}" ]; then
  KXC=$KEEPASSXC_CLI
elif command -v keepassxc-cli >/dev/null 2>&1; then
  KXC=keepassxc-cli
elif [ -x /Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli ]; then
  KXC=/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli
else
  echo "keepassxc-cli not found in PATH or /Applications/KeePassXC.app" >&2
  exit 1
fi
file_mode(){ if [ "$(uname -s)" = Darwin ]; then stat -f %Lp "$1"; else stat -c %a "$1"; fi; }
export KPT_CONFIG=$PWD/work/kpt-test-config.toml
PW=interop-pw
pass=0; fail=0
ok(){ echo "PASS  $*"; pass=$((pass+1)); }
ko(){ echo "FAIL  $*"; fail=$((fail+1)); }
kx(){ printf '%s\n' "$PW" | "$KXC" "$@" 2>/dev/null; }
canon(){ python3 canon.py "$1"; }

trap 'rm -rf work' EXIT
rm -rf work && mkdir work
printf "$PW\n$PW\n" | "$KXC" import -q -p torture.xml work/a.kdbx >/dev/null 2>&1 || ko "keepassxc import"
$K info work/a.kdbx | grep -q "KDBX 4" && ok "KeePassXC-created torture DB is KDBX 4" || ko "format"

# 1. no-op round trip: KeePassXC export before == after kpt resave
kx export work/a.kdbx > work/before.xml
kx attachment-export work/a.kdbx "Sample Entry 1" myattach.txt work/att_before.bin >/dev/null
MODE_BEFORE=$(file_mode work/a.kdbx)
printf "$PW\n" | $K --pw-stdin resave work/a.kdbx >/dev/null || ko "kpt resave"
kx export work/a.kdbx > work/after.xml
if [ -s work/after.xml ] && diff <(canon work/before.xml) <(canon work/after.xml) >work/noop.diff; then
  ok "no-op resave: KeePassXC export identical (entries, history, attachments, custom fields, CustomData, icons, otp)"
else ko "no-op resave diff (see work/noop.diff)"; fi
[ ! -f work/a.kdbx.kpt.orig ] && [ ! -f work/a.kdbx.kpt.bak ] && ok "no stale .orig/.bak copies left by default" || ko "unexpected backup file"
[ "$(file_mode work/a.kdbx)" = "$MODE_BEFORE" ] && ok "permissions preserved" || ko "perm"

# 2. edits by kpt are visible to KeePassXC
PWV=$(printf "$PW\n" | $K --pw-stdin add work/a.kdbx "kpt-added" -u alice --url https://example.org --generate --print) || ko "kpt add"
printf "$PW\n" | $K --pw-stdin mkdir work/a.kdbx "KptGroup" >/dev/null || ko "kpt mkdir"
printf "$PW\n" | $K --pw-stdin add work/a.kdbx "KptGroup/nested" -u bob >/dev/null || ko "kpt add nested"
kx show -s work/a.kdbx kpt-added | grep -q "UserName: alice" && ok "KeePassXC reads kpt-added entry" || ko "kpt-added not visible"
kx show -s work/a.kdbx KptGroup/nested | grep -q "UserName: bob" && ok "KeePassXC reads entry in kpt-created group" || ko "nested"
KPW=$(kx show -s -a Password work/a.kdbx kpt-added)
[ -n "$PWV" ] && [ "$PWV" = "$KPW" ] && ok "generated protected password identical in both tools" || ko "password mismatch"
# edit creates history visible to KeePassXC
printf "$PW\n" | $K --pw-stdin edit work/a.kdbx kpt-added -u alice2 >/dev/null || ko "kpt edit"
kx show -s work/a.kdbx kpt-added | grep -q "UserName: alice2" && ok "edit visible" || ko "edit"
kx export work/a.kdbx > work/x.xml; python3 - <<'EOF' && ok "edit wrote a History item with the old value" || ko "history"
import xml.etree.ElementTree as ET,sys
r=ET.parse('work/x.xml').getroot()
for e in r.iter('Entry'):
    t=[s.find('Value').text for s in e.findall('String') if s.find('Key').text=='Title']
    if t==['kpt-added']:
        h=e.find('History')
        old=[s.find('Value').text for he in h for s in he.findall('String') if s.find('Key').text=='UserName']
        sys.exit(0 if 'alice' in old else 1)
sys.exit(1)
EOF
# delete -> recycle bin
printf "$PW\n" | $K --pw-stdin rm work/a.kdbx "KptGroup/nested" >/dev/null || ko "kpt rm"
kx ls -R work/a.kdbx | grep -q "Recycle Bin/" && kx ls work/a.kdbx "Recycle Bin" | grep -q nested && ok "rm moved entry to KeePassXC-visible Recycle Bin" || ko "recycle"
# KeePassXC edits after kpt -> kpt reads them
kx edit -u carol work/a.kdbx kpt-added >/dev/null
printf "$PW\n" | $K --pw-stdin search work/a.kdbx carol | grep -qx kpt-added && ok "kpt reads KeePassXC edit of a kpt-written file (search by new username)" || ko "reverse edit"
# TOTP: same code from both tools
A=$(printf "$PW\n" | $K --pw-stdin totp work/a.kdbx "$(kx ls -R -f work/a.kdbx | grep -m1 -v '/$' | head -1)" 2>/dev/null)
T=$(python3 -c "
import xml.etree.ElementTree as ET
r=ET.parse('work/x.xml').getroot()
for e in r.iter('Entry'):
  for s in e.findall('String'):
    if s.find('Key').text=='otp': print([x.find('Value').text for x in e.findall('String') if x.find('Key').text=='Title'][0]); raise SystemExit
")
A=$(printf "$PW\n" | $K --pw-stdin totp work/a.kdbx "$T"); B=$(kx show -t work/a.kdbx "$T")
[ -n "$A" ] && [ "$A" = "$B" ] && ok "TOTP code identical to keepassxc-cli ($T)" || ko "totp '$A' vs '$B'"
# attachments survive edits: KeePassXC exports identical attachment bytes
kx attachment-export work/a.kdbx "Sample Entry 1" myattach.txt work/att_after.bin >/dev/null
[ -s work/att_before.bin ] && cmp -s work/att_before.bin work/att_after.bin && ok "attachment bytes identical (KeePassXC attachment-export) after 6 kpt saves" || ko "attachments"

# 3. key file + no password (KeePassXC-created)
"$KXC" import -q --set-key-file work/k.keyx torture.xml work/k.kdbx </dev/null >/dev/null 2>&1 || true
if [ -f work/k.kdbx ]; then
  $K --no-password -k work/k.keyx --no-remember ls work/k.kdbx >/dev/null && ok "kpt opens KeePassXC key-file-only DB" || ko "keyfile open"
  $K --no-password -k work/k.keyx --no-remember resave work/k.kdbx >/dev/null && "$KXC" ls -q --no-password -k work/k.keyx work/k.kdbx >/dev/null 2>&1 && ok "KeePassXC opens kpt-saved key-file DB" || ko "keyfile resave"
else ko "keepassxc import with keyfile failed"; fi

# 4. kpt-created DB opens in KeePassXC
printf "$PW\n" | $K --pw-stdin create work/new.kdbx --argon2-mib 16 --argon2-iter 2 >/dev/null || ko "kpt create"
printf "$PW\n" | $K --pw-stdin add work/new.kdbx "hello" -u u1 --generate >/dev/null
kx show -s work/new.kdbx hello | grep -q "UserName: u1" && ok "KeePassXC opens kpt-created Argon2id KDBX4 DB" || ko "created db"
printf '%s\n' "$PW" | "$KXC" db-info work/new.kdbx 2>/dev/null | grep -qi "argon2" && ok "db-info reports Argon2" || true

# 5. wrong password / tamper
printf "nope\n" | $K --pw-stdin ls work/a.kdbx >/dev/null 2>&1; [ $? -eq 4 ] && ok "wrong password -> exit 4" || ko "wrong pw"
cp work/a.kdbx work/t.kdbx; python3 -c "
d=bytearray(open('work/t.kdbx','rb').read()); d[len(d)//2]^=1; open('work/t.kdbx','wb').write(d)"
printf "$PW\n" | $K --pw-stdin ls work/t.kdbx >/dev/null 2>&1; [ $? -ne 0 ] && ok "1-bit tamper rejected (HMAC)" || ko "tamper accepted"

# 6. review-2: no-op edit adds no history (KeePassXC's view); exit codes 6 and 2
hcount(){ kx export work/a.kdbx | python3 -c "
import sys,xml.etree.ElementTree as E
r=E.parse(sys.stdin).getroot()
for e in r.iter('Entry'):
    t=[s.find('Value').text for s in e.findall('String') if s.find('Key').text=='Title']
    if t==['kpt-added'] and e.find('History') is not None: print(len(e.find('History').findall('Entry'))); break
else: print(0)"; }
h0=$(hcount)
out=$(printf "$PW\n" | $K --pw-stdin edit work/a.kdbx kpt-added -u carol)
h1=$(hcount)
echo "$out" | grep -q "No changes" && [ "$h0" = "$h1" ] && ok "no-op edit: 'No changes', KeePassXC sees no new history ($h0)" || ko "no-op edit ($out, $h0 -> $h1)"
printf "$PW\n" | $K --pw-stdin totp work/a.kdbx no-such-entry >/dev/null 2>&1; [ $? -eq 6 ] && ok "missing entry -> exit 6" || ko "exit 6"
$K ls >/dev/null 2>&1; [ $? -eq 2 ] && ok "usage error -> exit 2" || ko "exit 2"
# 7. review-2: control characters typed into a title are dropped by kpt's writer (as KeePassXC's), and
# KeePassXC still opens the file. (A hand-crafted file can still carry them; the CLI escapes them on a
# tty — unit test s3_1_term_safe_escapes_escape_sequences.)
printf "$PW\n" | $K --pw-stdin add work/a.kdbx "$(printf 'ctl\033]52;c;SGk=\007x')" -u x >/dev/null
kx ls work/a.kdbx | grep -q "^ctl" && ok "KeePassXC opens a file after a control-char title" || ko "kxc ctl open"
printf "$PW\n" | $K --pw-stdin ls work/a.kdbx | grep -a "^ctl" | grep -q "$(printf '\033')" && ko "kpt wrote ESC" || ok "kpt writer drops control chars"

echo "summary: $pass passed, $fail failed"
[ $fail -eq 0 ]
