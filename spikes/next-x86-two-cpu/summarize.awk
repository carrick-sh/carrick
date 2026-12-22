# Totals per backend, load and row over every run in the given TSV files.
BEGIN { FS = "\t"; printf "%-5s %4s %-16s %5s %9s %10s %7s %7s %7s %9s %5s %7s\n", "cpu", "load", "row", "runs", "rounds", "checks", "A", "B", "C", "mem", "hung", "bad_runs" }
$1 == "backend" || NF < 11 { next }
{
  k = $1 "\t" $3 "\t" $2
  if (!(k in runs)) order[++n] = k
  runs[k]++; rounds[k] += $4; checks[k] += $5; a[k] += $6; b[k] += $7; c[k] += $8
  hung[k] += ($11 != "done"); mem[k] += ($9 == "-" ? 0 : $9)
  bad[k] += ($6 + $7 + $8 + $9 > 0 || $11 != "done")
}
END { for (i = 1; i <= n; i++) { k = order[i]; split(k, p, "\t")
  printf "%-5s %4s %-16s %5d %9d %10d %7d %7d %7d %9d %5d %7d\n", p[1], p[2], p[3], runs[k], rounds[k], checks[k], a[k], b[k], c[k], mem[k], hung[k], bad[k] } }
