BEGIN { printf("[%s]\n", "a\nb\tc"); @["a\n"] = count(); @["a\\n"] = count(); @["a\tb"] = count(); exit(0); }
