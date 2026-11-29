#!/data/data/com.termux/files/usr/bin/bash
# Waits (up to 15 min) for the GitHub Actions run of the current commit.
# Green  -> downloads full-flash-0x0.bin to Downloads/deauth-detector and verifies its SHA-256.
# Failed -> downloads build.log and prints its last lines (paste/clipboard that to the chat).
cd "$(dirname "$0")/.." || exit 1
REPO="${REPO:-Ibneilyas124/Ibneilyas124-esp32-deauth-detector}"
DL="${CKPT_DL:-$HOME/storage/downloads/deauth-detector}"
command -v jq >/dev/null 2>&1 || pkg install -y jq >/dev/null 2>&1
command -v jq >/dev/null 2>&1 || { echo "jq missing. Run: pkg install jq"; exit 2; }
# docs-only checkpoint commits do not trigger a build, so look at the last commit that touched code
SHA="$(git log -1 --format=%H -- . ":!HANDOVER.md" ":!CHECKPOINTS.md" ":!README.md" ":!tools")"
echo "waiting for the Actions run of commit ${SHA:0:7} ($REPO)"
STATUS=""; CONC=""; URL=""
for i in $(seq 1 60); do
  J="$(curl -fsS "https://api.github.com/repos/$REPO/actions/runs?per_page=10" 2>/dev/null)"
  if [ -n "$J" ]; then
    LINE="$(printf '%s' "$J" | jq -r --arg s "$SHA" '[.workflow_runs[]|select(.head_sha==$s)][0] | if .==null then "none none none" else "\(.status) \(.conclusion // "none") \(.html_url)" end')"
    STATUS="${LINE%% *}"; REST="${LINE#* }"; CONC="${REST%% *}"; URL="${REST#* }"
  fi
  printf '[%02d:%02d] status=%s conclusion=%s\n' $((i*15/60)) $((i*15%60)) "${STATUS:-?}" "${CONC:-?}"
  [ "$STATUS" = "completed" ] && break
  sleep 15
done
if [ "$STATUS" != "completed" ]; then
  echo "NOT FINISHED or no run found yet: ${URL:-no url}. Run this script again in a minute."
  exit 3
fi
mkdir -p "$DL" 2>/dev/null
BASE="https://github.com/$REPO/releases/download/latest"
RC=0
curl -fL -sS -o "$DL/build.log" "$BASE/build.log" || echo "(no build.log in release)"
LOGSHA="$(grep -m1 '^commit: ' "$DL/build.log" 2>/dev/null | cut -d' ' -f2)"
if [ -n "$LOGSHA" ] && [ "$LOGSHA" != "$SHA" ]; then echo "WARNING: build.log is from commit ${LOGSHA:0:7}, not ${SHA:0:7} (release step may have failed)"; fi
if [ "$CONC" = "success" ]; then
  echo "BUILD GREEN: $URL"
  if curl -fL -sS -o "$DL/full-flash-0x0.bin" "$BASE/full-flash-0x0.bin"; then
    GOT="$(sha256sum "$DL/full-flash-0x0.bin" | cut -d' ' -f1)"
    WANT="$(grep -E "^[0-9a-f]{64}  full-flash-0x0[.]bin" "$DL/build.log" 2>/dev/null | head -1 | cut -c1-64)"
    ls -l "$DL/full-flash-0x0.bin"
    echo "sha256: $GOT"
    if [ -n "$WANT" ] && [ "$GOT" = "$WANT" ]; then echo "SHA-256 matches the CI build log"; else echo "WARNING: SHA-256 does not match the CI log ($WANT)"; RC=1; fi
    echo "firmware saved: $DL/full-flash-0x0.bin"
  else
    echo "release download failed. Get the artifact from: $URL"
    RC=1
  fi
else
  echo "BUILD FAILED (conclusion: $CONC): $URL"
  echo "---- last 60 lines of build.log ----"
  tail -n 60 "$DL/build.log" 2>/dev/null
  RC=1
fi
exit $RC
