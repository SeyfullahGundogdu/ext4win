#!/bin/bash
# Windows stress on e2fsprogs test images (copies). Test images only.
# Usage (from the repository root):
#   IMAGES=dir/with/images WORK=scratch/dir bash scripts/winfsp_corpus_stress.sh name.img ...
E=${IMAGES:?set IMAGES to the folder of test images}
WK=${WORK:?set WORK to a scratch folder}; mkdir -p $WK; W=$(cygpath -w $WK)
EXE=${EXT4WIN:-target/release/ext4win.exe}
for name in "$@"; do
  rm -rf $WK/t.img $WK/stop $WK/log $WK/shadow; cp $E/$name $WK/t.img
  (EXT4WIN_DEBUG_ACCT=1 $EXE mount "$W\t.img" V: --rw --allow-no-journal --stop-file "$W\stop" > $WK/log 2>&1 &)
  ok=0; for i in $(seq 1 10); do [ -d /v/ ] && { ok=1; break; }; python -c "import time;time.sleep(1)"; done
  if [ $ok = 0 ]; then echo "$name: no mount: $(grep -v '^mounted' $WK/log | head -2 | tr '\n' ' ' | cut -c1-150)"; continue; fi
  st=$(timeout 300 python -I scripts/winfsp_random_stress.py 'V:\stress' "$W\shadow" 2 300 2>&1 | grep -E "outcome" | tr '\n' ' ')
  touch $WK/stop; for i in $(seq 1 20); do [ -d /v/ ] || break; python -c "import time;time.sleep(1)"; done
  v=$($EXE verify "$W\t.img" 2>&1 | grep -E "problems|PROBLEM|mismatch" | head -2 | tr '\n' ' ' | cut -c1-200)
  nospace=$(grep -c "no space" $WK/log); other=$(grep "^\[ext4win\]\|acct" $WK/log | grep -v "no space" | head -2 | tr '\n' ' ' | cut -c1-200)
  echo "$name: [$st] verify[$v] enospc=$nospace other[$other]"
done
