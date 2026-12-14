#!/usr/bin/env bash
# THREAT_MODEL section 6: the MVP must contain no device-communication libraries.
# Fails if a dependency manifest names a BLE, NFC, USB, HID or serial client library.
set -euo pipefail
cd "$(dirname "$0")/.."

PATTERN='(bleak|bluepy|pybluez|pygatt|bluetooth|pyusb|libusb|nfcpy|pyscard|hidapi|pyserial|noble|node-hid|node-usb|"usb"|serialport|web-bluetooth|tinyb|bluecove|usb4java|nrjavaserial|jserialcomm|jssc|nfc-pcsc)'
MANIFESTS=$(git ls-files 2>/dev/null | grep -E '(^|/)(pom\.xml|pyproject\.toml|requirements[^/]*\.txt|package\.json|package-lock\.json)$' \
            || find . -name pom.xml -o -name pyproject.toml -o -name 'requirements*.txt' -o -name package.json | grep -v node_modules)

found=0
for f in $MANIFESTS; do
  if grep -niE "$PATTERN" "$f"; then
    echo "::error file=$f::device-communication dependency found (THREAT_MODEL section 6)"
    found=1
  fi
done

if [ "$found" -eq 0 ]; then
  echo "No device-communication libraries found."
fi
exit $found
