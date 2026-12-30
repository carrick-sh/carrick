BEGIN { printf("%d %d\n", 0 && (1 / 0), 1 || (1 / 0)); exit(0); }
