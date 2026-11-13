p = r'E:\Kirin9000-43499\work\timer-98260\src\timer98260.c'
s = open(p, encoding='utf-8').read()

# --- 1. shared stop flag so the parent can stop helpers of a dead trigger ---
s = s.replace("static volatile int g_ham_stop;",
              "static volatile int *g_ham;          /* shared page: survives fork */\n"
              "#define g_ham_stop (*g_ham)")

s = s.replace("""    g_ham_stop = 0;
    for (int i = 0; i < LOCKERS; i++)""",
              """    g_ham_stop = 0;
    for (int i = 0; i < LOCKERS; i++)""")

# --- 2. unpin helper -------------------------------------------------------
s = s.replace("""static void pin_cpu(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu % 8, &set);
    sched_setaffinity(0, sizeof(set), &set);
}""",
"""static void pin_cpu(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu % 8, &set);
    sched_setaffinity(0, sizeof(set), &set);
}

static void unpin_cpu(void)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    for (int i = 0; i < 8; i++)
        CPU_SET(i, &set);
    sched_setaffinity(0, sizeof(set), &set);
}""")

# --- 3. prefill from a thread pinned to the victim's CPU -------------------
s = s.replace("""static int prefill_timers(int n)""",
              """/* The victim k_itimer is allocated by the exec thread, which is pinned to
 * CPU 5, and SLUB serves that allocation from CPU 5's *active slab*.  Our
 * prefill therefore has to fill that same slab, otherwise the victim lands in a
 * slab shared with other processes' timers and can never become empty (and
 * therefore never be returned to the buddy allocator). */
struct prefill_arg { int n; };

static void *prefill_thread(void *arg)
{
    struct sigevent ev;
    struct prefill_arg *pa = arg;
    int i;

    pin_cpu(5);
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (i = 0; i < pa->n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]) != 0)
            break;
    g_prefill_n = i;
    return NULL;
}

static int prefill_on_cpu5(int n)
{
    pthread_t th;
    struct prefill_arg pa;
    if (n > PREFILL_MAX)
        n = PREFILL_MAX;
    pa.n = n;
    g_prefill_n = 0;
    if (pthread_create(&th, NULL, prefill_thread, &pa) != 0)
        return 0;
    pthread_join(th, NULL);
    return g_prefill_n;
}

static int prefill_timers(int n)""")

# --- 4. main: allocate the shared flag, use prefill_on_cpu5 ----------------
s = s.replace("""    cfg.target = target;
    pin_cpu(5);   /* same CPU as the exec thread: the victim k_itimer must come
                   * from *this* CPU's active slab, which our prefill fills */
""",
"""    cfg.target = target;
""")

s = s.replace("""        prefill_timers(cfg.prefill);
        done = run_round(&cfg, r);""",
              """        prefill_on_cpu5(cfg.prefill);
        done = run_round(&cfg, r);""")

s = s.replace("""    setvbuf(stdout, NULL, _IONBF, 0);""",
              """    setvbuf(stdout, NULL, _IONBF, 0);
    {
        /* one page shared across fork() and the CLONE_VM helpers */
        void *sh = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (sh == MAP_FAILED) {
            fprintf(stderr, "shared page: %d\\n", errno);
            return 2;
        }
        g_ham = sh;
        g_ham_stop = 0;
    }""")

# --- 5. stop the helpers after every round --------------------------------
s = s.replace("""    g_killer_run = 0;
    pthread_join(g_killer_th, NULL);
""",
              """    g_killer_run = 0;
    pthread_join(g_killer_th, NULL);
    g_ham_stop = 1;   /* shared with the lockers/hammer of this round */
""")

open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('patched')
