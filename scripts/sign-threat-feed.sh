#!/usr/bin/env bash
set -euo pipefail

PRIVATE_KEY="${1:?Usage: sign-threat-feed.sh PRIVATE_KEY.pem [entries.json]}"
ENTRIES_FILE="${2:-security/threat-feed.entries.json}"
FEED_FILE="security/threat-feed.json"
SIGNATURE_FILE="security/threat-feed.sig"
VALID_HOURS="${VIGILANT_FEED_VALID_HOURS:-72}"

if [[ ! -f "$PRIVATE_KEY" ]]; then
  echo "Private key file not found." >&2
  exit 1
fi
if [[ ! -f "$ENTRIES_FILE" ]]; then
  echo "Entries JSON file not found: $ENTRIES_FILE" >&2
  exit 1
fi
if ! [[ "$VALID_HOURS" =~ ^[1-9][0-9]{0,2}$ ]] || (( VALID_HOURS > 720 )); then
  echo "VIGILANT_FEED_VALID_HOURS must be between 1 and 720." >&2
  exit 1
fi

python3 - "$ENTRIES_FILE" "$FEED_FILE" "$VALID_HOURS" <<'PY'
import json
import sys
import time

source, destination, valid_hours = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(source, "r", encoding="utf-8") as handle:
    entries = json.load(handle)
if not isinstance(entries, list):
    raise SystemExit("Entries file must contain a JSON array.")
now = int(time.time() * 1000)
feed = {
    "schema": 1,
    "generatedAtMillis": now,
    "expiresAtMillis": now + valid_hours * 60 * 60 * 1000,
    "entries": entries,
}
with open(destination, "w", encoding="utf-8", newline="\n") as handle:
    json.dump(feed, handle, ensure_ascii=False, separators=(",", ":"))
    handle.write("\n")
PY

TMP_SIGNATURE="$(mktemp)"
trap 'rm -f "$TMP_SIGNATURE"' EXIT
openssl dgst -sha256 -sign "$PRIVATE_KEY" -out "$TMP_SIGNATURE" "$FEED_FILE"
base64 < "$TMP_SIGNATURE" | tr -d '\n' > "$SIGNATURE_FILE"
printf '\n' >> "$SIGNATURE_FILE"

echo "Signed feed created: $FEED_FILE"
echo "Detached signature created: $SIGNATURE_FILE"
echo "Commit the JSON and .sig files only. Never commit the private key."
