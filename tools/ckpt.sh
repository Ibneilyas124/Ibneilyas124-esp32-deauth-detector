#!/data/data/com.termux/files/usr/bin/bash
# Checkpoint: log it, refresh HANDOVER.md, commit, pull --rebase, push (never force),
# verify with a fetch, and copy handover files + a source snapshot to Downloads/deauth-detector.
# usage: bash tools/ckpt.sh "what just happened"
cd "$(dirname "$0")/.." || exit 1
MSG="$(printf '%s' "${1:-checkpoint}" | tr -d '\r' | tr '\n' ' ')"
DL="${CKPT_DL:-$HOME/storage/downloads/deauth-detector}"
BR="main"
TS="$(date '+%d %b %Y, %I:%M:%S %p')"
RC=0

echo "- $TS  $MSG" >> CHECKPOINTS.md
grep '^- ' CHECKPOINTS.md | tail -n 12 > .ckpt_tail
sed -i '/<!-- CKPT-START -->/,/<!-- CKPT-END -->/{/<!-- CKPT-START -->/!{/<!-- CKPT-END -->/!d}}' HANDOVER.md
sed -i '/<!-- CKPT-START -->/r .ckpt_tail' HANDOVER.md
rm -f .ckpt_tail
echo "CHECKPOINT: $TS  $MSG"

git add -A
if git diff --cached --quiet; then
  echo "git: nothing new to commit"
else
  git commit -q -m "checkpoint: $MSG" || { echo "git: COMMIT FAILED"; RC=1; }
fi

if [ "$RC" -eq 0 ] && git ls-remote --exit-code --heads origin "$BR" >/dev/null 2>&1; then
  git pull --rebase origin "$BR" || { echo "git: PULL --REBASE FAILED (fix, then rerun)"; RC=1; }
fi
if [ "$RC" -eq 0 ]; then
  git push -u origin "HEAD:$BR"
  PRC=$?
  if [ "$PRC" -ne 0 ]; then echo "git: PUSH FAILED (exit $PRC). Is the GitHub repo created and are you logged in?"; RC=1; fi
fi
if [ "$RC" -eq 0 ]; then
  git fetch -q origin "$BR"
  if [ "$(git rev-parse HEAD)" = "$(git rev-parse "origin/$BR")" ]; then
    echo "SYNCED (verified by fetch): local == origin/$BR @ $(git rev-parse --short HEAD)"
  else
    echo "NOT SYNCED: local $(git rev-parse --short HEAD) vs origin $(git rev-parse --short "origin/$BR")"
    RC=1
  fi
fi

# Downloads copy is made even if the push failed, so nothing is ever lost
if mkdir -p "$DL" 2>/dev/null; then
  cp HANDOVER.md CHECKPOINTS.md README.md "$DL"/
  if git archive --format=zip -o "$DL/esp32-deauth-detector-src.zip" HEAD 2>/dev/null; then
    echo "downloads: $DL updated (HANDOVER.md, CHECKPOINTS.md, README.md, esp32-deauth-detector-src.zip)"
  else
    echo "downloads: docs copied, source snapshot failed"
  fi
else
  echo "downloads: NOT available. Run termux-setup-storage once, then rerun."
  RC=1
fi
exit $RC
