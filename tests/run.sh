#!/bin/bash
# Biên dịch và chạy các test không cần root. Dùng trong CI (job build) và chạy tay: tests/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/tests
swiftc -Onone -o build/tests/es_prefilter es/Rules.swift tests/es_prefilter/main.swift
build/tests/es_prefilter

# Chữ ký số: chỉ daemon/Sources/Signature.swift được gọi Security framework theo đường dẫn, và chỉ test được gọi
# thẳng signerBounded — mọi chỗ khác phải qua signer (bỏ FIFO trước, có giới hạn thời gian)
if grep -rnE 'SecStaticCode|SecCodeCopy|signerBounded\(' daemon/Sources shared | grep -v '^daemon/Sources/Signature.swift:'; then
  echo "FAIL: kiểm chữ ký ngoài signer() (daemon/Sources/Signature.swift)"
  exit 1
fi
swiftc -Onone -o build/tests/signer daemon/Sources/Signature.swift tests/signer/main.swift
build/tests/signer

swiftc -Onone -o build/tests/hotspot daemon/Sources/HotspotParse.swift tests/hotspot/main.swift
build/tests/hotspot

swiftc -Onone -o build/tests/contact daemon/Sources/HotspotParse.swift daemon/Sources/ContactParse.swift tests/contact/main.swift
build/tests/contact
