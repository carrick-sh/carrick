BEGIN { printf("%d %d %d %d %d %d\n", "a" == "a", "a" != "b", "a" < "b", "b" < "a", "ab" < "abc", "ab" >= "ab"); exit(0); }
