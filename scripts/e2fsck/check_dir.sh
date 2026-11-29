#!/bin/bash
# Run the self-built e2fsck (read-only, -fn) on every image file in $1;
# print one line per image, details for failures, then delete the images
# if $2 = rm. Image files only.
E=${E2FSCK:-e2fsck}   # path to the e2fsck you built
D=$1
clean=0; bad=0
for f in "$D"/*.img; do
  if [ "$3" = replay ]; then
    # Crash images: replay the journal only (like a mount), then check.
    rep=$("$E" -E journal_only -y "$f" 2>&1); rrc=$?
    if [ $rrc -gt 1 ]; then echo "== $(basename "$f") replay rc=$rrc"; echo "$rep" | head -10; fi
  fi
  out=$("$E" -fn "$f" 2>&1); rc=$?
  if [ $rc -eq 0 ]; then
    clean=$((clean+1))
  else
    bad=$((bad+1))
    echo "== $(basename "$f") rc=$rc"
    echo "$out" | grep -v "^Pass [0-9]\|^e2fsck 1\.\|^$" | head -25
  fi
  [ "$2" = rm ] && rm -f "$f"
done
echo "e2fsck: $clean clean, $bad with findings"
