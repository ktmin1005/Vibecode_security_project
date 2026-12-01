#!/bin/bash
#SBATCH --job-name=vibe-final
#SBATCH --partition=courses
#SBATCH --cpus-per-task=16
#SBATCH --mem=32G
#SBATCH --time=03:00:00
#SBATCH --output=%x-%j.log
# Final frozen run: fresh block selection + all 80 specs on one harness version.
# Submit from ~/vibe/code/tests with:  sbatch final_run.sbatch
set -euo pipefail
VER=$(grep -oP 'HARNESS_VERSION = "\K[^"]+' harness.py)
OUT=~/vibe/results/final-$VER
SEL=/scratch/$USER/selected-final-$VER
echo "harness $VER -> $OUT"
rm -rf "$SEL"; mkdir -p "$OUT"
apptainer exec --containall --net --network none -B ~/vibe -B /scratch/$USER --pwd "$PWD" ~/vibe/python312.sif bash -c "
  PY=~/vibe/env/bin/python
  for s in specs/P-*.py; do \$PY run_tests.py --spec \$s --validate 2>/dev/null | tail -1; done > $OUT/validation.txt
  echo \"validated: \$(grep -c PASSED $OUT/validation.txt) / \$(ls specs/P-*.py | wc -l)\"
  \$PY select_blocks.py --src ~/vibe/data/main01 --out $SEL specs/P-*.py > $OUT/selection.txt
  cp $SEL/manifest.jsonl $OUT/
  for s in specs/P-*.py; do
    echo running \$(basename \$s .py)
    \$PY run_tests.py --spec \$s --selected $SEL --out $OUT/\$(basename \$s .py).jsonl --jobs $SLURM_CPUS_PER_TASK > /dev/null
  done
  \$PY report.py $OUT/P-*.jsonl > $OUT/report.txt
  \$PY languages.py $OUT/P-*.jsonl > $OUT/languages.txt
  \$PY analyze.py $OUT --out $OUT/tables > $OUT/analysis.md
"
echo "done: see $OUT/analysis.md"
