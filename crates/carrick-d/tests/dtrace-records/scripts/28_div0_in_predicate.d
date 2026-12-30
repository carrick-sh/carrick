BEGIN /1 / (pid - pid)/ { printf("in\n"); }
BEGIN { printf("after\n"); exit(0); }
