BEGIN { printf("%d %d %d %d %d %d\n", 1 && 2, 1 && 0, 0 || 5, 0 || 0, !0, !7); exit(0); }
