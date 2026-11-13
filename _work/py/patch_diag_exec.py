p = r'E:\Kirin9000-43499\work\timer-98260\src\timer98260.c'
s = open(p, encoding='utf-8').read()

# 1. log a failed execve instead of exiting silently
s = s.replace("""    {
        char *const argv[] = { (char *)"t98260", (char *)"--execed", NULL };
        execve("/proc/self/exe", argv, NULL);
    }
    _exit(0);""",
"""    {
        char *const argv[] = { (char *)"t98260", (char *)"--execed", NULL };
        execve("/proc/self/exe", argv, NULL);
        /* reaching here means execve returned: it failed *before* the
         * unkillable point, so there is no stale node this round */
        logf_("  [!] execve returned: %d (%s)\\n", errno, strerror(errno));
        write_all(g_fd_to_parent, "E", 1);
    }
    _exit(0);""")

# 2. locker reports its first mprotect so we can see whether it really holds
#    mmap_write_lock (a failing mprotect means zero contention)
s = s.replace("""    while (!g_ham_stop) {
        syscall(SYS_mprotect, g_frag, g_frag_len, prot);
        prot = (prot == PROT_NONE) ? PROT_READ : PROT_NONE;
    }""",
"""    {
        struct timespec t0, t1;
        long rc;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        rc = syscall(SYS_mprotect, g_frag, g_frag_len, PROT_NONE);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        logf_("  [locker%d] mprotect(%zu)=%ld errno=%d in %ldus\\n", idx,
              g_frag_len, rc, rc < 0 ? errno : 0,
              (long)((t1.tv_sec - t0.tv_sec) * 1000000 +
                     (t1.tv_nsec - t0.tv_nsec) / 1000));
        prot = PROT_READ;
    }
    while (!g_ham_stop) {
        syscall(SYS_mprotect, g_frag, g_frag_len, prot);
        prot = (prot == PROT_NONE) ? PROT_READ : PROT_NONE;
    }""")

# 3. parent: notice the 'E' byte the exec thread writes when execve returns
s = s.replace("""    logf_("round%d: zombie held (killed), draining + spraying\\n", idx);""",
"""    {
        char e = 0;
        int fl = fcntl(c2p[0], F_GETFL, 0);
        fcntl(c2p[0], F_SETFL, fl | O_NONBLOCK);
        if (read(c2p[0], &e, 1) == 1 && e == 'E') {
            logf_("round%d: execve failed before de_thread -> no stale node\\n",
                  idx);
            waitpid(c, &st, 0);
            close(c2p[0]);
            close(p2c[1]);
            return 0;
        }
        fcntl(c2p[0], F_SETFL, fl);
    }

    logf_("round%d: zombie held (killed), draining + spraying\\n", idx);""")

open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('patched')
