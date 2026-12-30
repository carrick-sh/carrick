BEGIN { printf("%d %d %d %d %d\n", 1 - -1, !-1, 1 < 2 < 3, -1 > 0, -1 < 0xffff800000001000); exit(0); }
