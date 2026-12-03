#!/usr/bin/env bash
set +e
for tool in nmap nuclei zap.sh testssl.sh httpx; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf "[FOUND]  %-12s %s\n" "$tool" "$(command -v "$tool")"
  else
    printf "[MISSING] %-12s\n" "$tool"
  fi
done
