#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CS="$SCRIPT_DIR/sc_runner.cs"
EXE="$SCRIPT_DIR/sc_runner.exe"
BOF="$SCRIPT_DIR/iisniper.c"

echo "[*] Compiling sc_runner.cs..."
TERM=dumb mcs -optimize+ -target:exe -r:System.Web.dll -out:"$EXE" "$CS"
echo "    $(wc -c < "$EXE") bytes -> $EXE"

echo "[*] Base64 encoding..."
B64=$(base64 -w0 "$EXE")
B64LEN=${#B64}
echo "    $B64LEN chars base64"

echo "[*] Updating SC_RUNNER_B64 in iisniper.c..."

# Build the new C string: 76-char lines wrapped in quotes
CSTR=$(echo -n "$B64" | fold -w76 | sed 's/.*/"&"/' | paste -sd $'\n')

# Replace everything between the SC_RUNNER_B64 declaration and the #define
python3 -c "
import re, sys

with open('$BOF', 'r') as f:
    src = f.read()

# Match from 'static const char SC_RUNNER_B64[] =' to the line before '#define SC_RUNNER_B64_LEN'
old = re.search(
    r'(static const char SC_RUNNER_B64\[\] =\n).*?(\n#define SC_RUNNER_B64_LEN \d+)',
    src, re.DOTALL)
if not old:
    print('ERROR: could not find SC_RUNNER_B64 block', file=sys.stderr)
    sys.exit(1)

b64 = '''$B64'''
lines = [b64[i:i+76] for i in range(0, len(b64), 76)]
cstr = '\n'.join(f'    \"{line}\"' for line in lines)
new_block = f'static const char SC_RUNNER_B64[] =\n{cstr};\n#define SC_RUNNER_B64_LEN {len(b64)}'
src = src[:old.start()] + new_block + src[old.end():]

with open('$BOF', 'w') as f:
    f.write(src)

print(f'    Replaced with {len(b64)} chars ({len(lines)} lines)')
"

echo "[+] Done. Run 'make' to compile the BOF."
