#include <linux/module.h>
#include <linux/init.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Security Student");
MODULE_DESCRIPTION("Educational hello kernel module");

static int __init hello_init(void)
{
    pr_info("hello_lab: module loaded\n");
    return 0;
}

static void __exit hello_exit(void)
{
    pr_info("hello_lab: module unloaded\n");
}

module_init(hello_init);
module_exit(hello_exit);
