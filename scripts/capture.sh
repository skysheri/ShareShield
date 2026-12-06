#!/usr/bin/env bash
set -euo pipefail
mkdir -p docs
xsetroot -solid '#101820'
ffmpeg -hide_banner -loglevel error -y -f x11grab -framerate 15 -video_size 1280x800 -i "$DISPLAY" -t 17 -c:v libx264 -pix_fmt yuv420p -movflags +faststart /tmp/ShareShield-demo.mp4 &
recording=$!
/usr/bin/python3 scripts/capture_demo.py
wait "$recording"
