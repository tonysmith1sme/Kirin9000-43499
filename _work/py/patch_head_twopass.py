p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = ("            select_errno = errno;" + nl
       + "            route::restore_standard_io(stdio_backup);" + nl)
assert old in s, "anchor missing"

block = (
    "            select_errno = errno;" + nl
    + "            route::restore_standard_io(stdio_backup);" + nl
    + "            if (std::getenv(\"GLK_TWO_PASS\") != nullptr) {" + nl
    + "                /* Second stamping pass at shift 8.  The window covers only five" + nl
    + "                 * waiter words per fd_set and the three sets are separate" + nl
    + "                 * kernel-stack buffers, so shift 4 (+0x20..0x40: pi_right," + nl
    + "                 * pi_left, task, lock, major_prio) can never reach" + nl
    + "                 * tree_entry.rb_parent_color(0x00)/rb_right(0x08)/rb_left(0x10)." + nl
    + "                 * Without those words rt_mutex_dequeue() sees RB_EMPTY_NODE()" + nl
    + "                 * and returns without erasing, i.e. no write at all." + nl
    + "                 */" + nl
    + "                (void) setenv(\"GLK_SHIFT\", \"8\", 1);" + nl
    + "                route::select_stack_build_fdsets(this);" + nl
    + "                errno = 0;" + nl
    + "                if (layout.compact_waiter.value_or(0)) {" + nl
    + "                    uint32_t timeout_us2 = profile.select_timeout_us();" + nl
    + "                    struct timespec ts2 = {" + nl
    + "                        .tv_sec = timeout_us2 / 1000000," + nl
    + "                        .tv_nsec = (long) (timeout_us2 % 1000000) * 1000," + nl
    + "                    };" + nl
    + "                    select_result = pselect(" + nl
    + "                        PSELECT_ROUTE_NFDS, input_set.raw(), output_set.raw()," + nl
    + "                        exception_set.raw(), &ts2, nullptr);" + nl
    + "                }" + nl
    + "                route::restore_standard_io(stdio_backup);" + nl
    + "                (void) unsetenv(\"GLK_SHIFT\");" + nl
    + "                pr_info(\"pselect pass2 shift=8 ex0=%016llx ex1=%016llx \" " + nl
    + "                        \"ex2=%016llx ret=%d\\n\"," + nl
    + "                        (unsigned long long) route::fdset_get_word(exception_set.raw(), 0)," + nl
    + "                        (unsigned long long) route::fdset_get_word(exception_set.raw(), 1)," + nl
    + "                        (unsigned long long) route::fdset_get_word(exception_set.raw(), 2)," + nl
    + "                        select_result);" + nl
    + "            }" + nl
)
s = s.replace(old, block, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("two-pass added on HEAD")
