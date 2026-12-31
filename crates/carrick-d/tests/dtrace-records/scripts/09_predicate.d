BEGIN /2 + 2 == 4 && "ok" == "ok"/ { printf("yes\n"); } BEGIN /2 + 2 == 5/ { printf("no\n"); } BEGIN { exit(0); }
