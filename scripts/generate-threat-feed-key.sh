#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-$HOME/.vigilant-feed-keys}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

PRIVATE_KEY="$OUT_DIR/threat-feed-private.pem"
PUBLIC_KEY="$OUT_DIR/threat-feed-public.pem"
PUBLIC_KEY_B64="$OUT_DIR/threat-feed-public.der.b64"

if [[ -e "$PRIVATE_KEY" ]]; then
  echo "Refusing to overwrite existing private key: $PRIVATE_KEY" >&2
  exit 1
fi

openssl ecparam -name prime256v1 -genkey -noout -out "$PRIVATE_KEY"
openssl pkey -in "$PRIVATE_KEY" -pubout -out "$PUBLIC_KEY"
openssl pkey -pubin -in "$PUBLIC_KEY" -outform DER | base64 | tr -d '\n' > "$PUBLIC_KEY_B64"
chmod 600 "$PRIVATE_KEY" "$PUBLIC_KEY" "$PUBLIC_KEY_B64"

echo "Feed signing key pair created."
echo "PRIVATE key (keep secret): $PRIVATE_KEY"
echo "PUBLIC key (embed in builds): $PUBLIC_KEY_B64"
echo
echo "Never commit the private key. Configure VIGILANT_FEED_PUBLIC_KEY_BASE64"
echo "as a Gradle property and store the private key in a protected CI secret."
