#!/bin/bash
# Biên dịch và chạy các test không cần root. Dùng trong CI (job build) và chạy tay: tests/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/tests
swiftc -Onone -o build/tests/es_prefilter es/Rules.swift tests/es_prefilter/main.swift
build/tests/es_prefilter
