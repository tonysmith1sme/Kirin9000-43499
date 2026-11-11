p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\preload.c'
s = open(p, encoding='utf-8').read()

# dedicated O_SYNC log so a panic does not lose the last lines
old = """  pr_success("preload starting pid=%d\\n", getpid());
  run_exploit(1, argv);"""
new = """  /* Panic-proof log: the panic path can take the box down mid-write and the
   * shell-redirected stdout comes back as zeroed blocks after the reboot.
   * Send stdout/stderr straight at an O_SYNC fd instead. */
  const char *env_log = getenv("GHOSTLOCK_LOG");
  const char *log_path = env_log ? env_log : "/data/local/tmp/ghostlock.log";
  int log_fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_SYNC, 0644);
  if (log_fd >= 0) {
    dup2(log_fd, STDOUT_FILENO);
    dup2(log_fd, STDERR_FILENO);
    if (log_fd > STDERR_FILENO) {
      close(log_fd);
    }
  }

  pr_success("preload starting pid=%d\\n", getpid());
  run_exploit(1, argv);"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('preload.c: O_SYNC dedicated log')
