
#include <linux/kconfig.h>
#include <linux/types.h>
#include <linux/sched.h>
__attribute__((used, section(".vals")))
const unsigned int vals[] = {
  (unsigned int)offsetof(struct task_struct, cred),
  (unsigned int)sizeof(struct task_struct),
  (unsigned int)offsetof(struct task_struct, sched_task_group),
  (unsigned int)offsetof(struct task_struct, pid),
};
