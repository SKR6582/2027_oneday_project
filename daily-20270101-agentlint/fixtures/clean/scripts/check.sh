#!/bin/sh
set -eu
python3 -m py_compile src/app.py
echo "checks passed"
