p = r'E:\Kirin9000-43499\work\timer-98260\src\timer98260.c'
s = open(p, encoding='utf-8').read()
s = s.replace("""    cfg.rcu_wait_ms = 25;
    cfg.keep_zombie_on_miss = 1;""", """    cfg.rcu_wait_ms = 25;
    cfg.keep_zombie_on_miss = 1;
    cfg.dry = 0;""")
s = s.replace("""        else if (!strcmp(argv[i], "--value") && i + 1 < argc)""",
              """        else if (!strcmp(argv[i], "--dry"))
            cfg.dry = 1;
        else if (!strcmp(argv[i], "--value") && i + 1 < argc)""")
s = s.replace("""    if (!target) {
        usage();
        return 2;
    }""", """    if (!target && !cfg.dry) {
        usage();
        return 2;
    }""")
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('patched')
