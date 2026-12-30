BEGIN { printf("start\n"); @n["x"] = count(); exit(0); } END { printf("done\n"); @n["x"] = count(); }
