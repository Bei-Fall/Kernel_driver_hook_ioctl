#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/list.h>
#include <linux/kobject.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/mutex.h>
#include "comm.h"
#include "memory.h"
#include "process.h"

// ============================================================================
// gyro 风格驱动 v3 —— 两级唤醒 + 空闲自毁:
//
//   冷通道 (常驻): kretprobe 挂 arm_symbol (默认 __arm64_sys_getrandom),
//     只处理 16 字节 {MEM_MAGIC, sub} 包: sub=1 唤醒热通道 / sub=2 休眠.
//     对系统影响 = 每次普通 getrandom 多一次 uid 判断 + 长度过滤, 无痕.
//   热通道 (按需): kretprobe 挂 hook_symbol (默认 __arm64_sys_ioctl),
//     真正的 读写/基址 命令. 空闲 arm_timeout_sec 秒无流量 -> 自动卸钩,
//     kprobes 注册表/brk 断点在 99% 的时间里不存在.
//
//   剩余检测窗口: 仅功能使用中的数秒 + 常驻的冷通道探测点.
//
//   1. magic + uid==0 双重过滤: 非 root 进程(游戏)探测与未装驱动一致
//   2. kretprobe 回写返回值: 命中的命令一律返回 0
//   3. 全部符号 gyro_* 传感器伪装命名; 零 printk; 无设备节点/proc/sysfs
//   4. hide=1 摘除模块链表/sysfs; llvm-strip --strip-all 后 .ko 无符号表
//
// 参数:
//   insmod gyro_sensor.ko hide=1 \
//     symbol="__arm64_sys_ioctl" layout=1 \
//     arm_symbol="__arm64_sys_getrandom" arm_timeout_sec=10
//
//   layout=1: 被挂函数是系统调用包装器, x0 指向用户态 pt_regs 副本
//   layout=0: 被挂函数直接收 (fd/sock, cmd, arg) 于 x0/x1/x2
//   arm_timeout_sec<=0: 禁用空闲自毁 (唤醒后常驻直到显式休眠/卸载)
// ============================================================================

static char *hook_symbol = "__arm64_sys_ioctl";
module_param(hook_symbol, charp, 0);

static int hook_layout = 1;
module_param(hook_layout, int, 0);

static char *arm_symbol = "__arm64_sys_getrandom";
module_param(arm_symbol, charp, 0);

static int arm_timeout_sec = 10;
module_param(arm_timeout_sec, int, 0);

static bool hide_module_flag = false;
module_param(hide_module_flag, bool, 0);

struct gyro_rp_data {
    unsigned int cmd;
    bool         hit;
};

// ---------------------------------------------------------------------------
// 热通道: 命令分发 (kretprobe entry 上下文, 禁睡眠)
// ---------------------------------------------------------------------------
static void gyro_dispatch(unsigned int cmd, unsigned long arg, bool *hit)
{
    GYRO_XFER xf;
    GYRO_MODQ mq;
    char name[0x100];

    switch (cmd)
    {
    case OP_CMD_READ:
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.pid < 1 || !xf.buffer || xf.size == 0 || xf.size > MEM_MAX_RW)
            return;
        gyro_read_mem(xf.pid, xf.addr, xf.buffer, xf.size);
        *hit = true;
        break;

    case OP_CMD_WRITE:
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.pid < 1 || !xf.buffer || xf.size == 0 || xf.size > MEM_MAX_RW)
            return;
        gyro_write_mem(xf.pid, xf.addr, xf.buffer, xf.size);
        *hit = true;
        break;

    case OP_CMD_WATCH:
        // 预留: 兼容 EXEC 风格客户端的周期调用, 验 magic 后直接成功
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        *hit = true;
        break;

    case OP_CMD_MODBASE:
        if (copy_from_user(&mq, (void __user *)arg, sizeof(mq)) != 0)
            return;
        if (mq.magic != MEM_MAGIC)
            return;
        if (mq.pid < 1 || !mq.name)
            return;
        memset(name, 0, sizeof(name));
        if (copy_from_user(name, (void __user *)mq.name, sizeof(name) - 1) != 0)
            return;
        mq.base = gyro_module_base(mq.pid, name);
        if (copy_to_user((void __user *)arg, &mq, sizeof(mq)) != 0)
            return;
        *hit = true;
        break;

    default:
        break;
    }
}

// 热通道状态 (arm/disarm 只在 work 上下文改, 读在 handler 上下文)
static bool gyro_armed = false;
static DEFINE_MUTEX(gyro_state_lock);
static struct work_struct gyro_arm_work;
static struct work_struct gyro_disarm_work;
static struct timer_list gyro_idle_timer;

static int gyro_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_rp_data *d = (struct gyro_rp_data *)ri->data;
    unsigned int cmd;
    unsigned long arg;

    d->hit = false;
    d->cmd = 0;

    // 过滤1: 只服务 root 调用者, 游戏进程探测无效
    if (current_uid().val != 0)
        return 0;

    if (hook_layout == 1) {
        // __arm64_sys_ioctl(struct pt_regs *regs):
        // kprobe 的 regs->regs[0] 即该 pt_regs*, 里面是用户态参数
        struct pt_regs *sys = (struct pt_regs *)regs->regs[0];
        if (!sys)
            return 0;
        cmd = (unsigned int)sys->regs[1];   // ioctl 第2参 cmd
        arg = (unsigned long)sys->regs[2];  // ioctl 第3参 arg
    } else {
        // sock_ioctl / inet_ioctl: x1 = cmd, x2 = arg
        cmd = (unsigned int)regs->regs[1];
        arg = (unsigned long)regs->regs[2];
    }

    d->cmd = cmd;

    if (cmd == OP_CMD_HANDSHAKE) {
        d->hit = true;
    } else {
        gyro_dispatch(cmd, arg, &d->hit);
    }

    // 命中即刷新空闲定时器 (atomic 上下文安全)
    if (d->hit && arm_timeout_sec > 0)
        mod_timer(&gyro_idle_timer,
                  jiffies + (unsigned long)arm_timeout_sec * HZ);
    return 0;
}

static int gyro_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_rp_data *d = (struct gyro_rp_data *)ri->data;

    if (d->hit)
        regs->regs[0] = 0;
    return 0;
}

static struct kretprobe gyro_kr = {
    .handler       = gyro_ret,
    .entry_handler = gyro_entry,
    .data_size     = sizeof(struct gyro_rp_data),
    .maxactive     = 64,
};

// ---------------------------------------------------------------------------
// 冷通道: 唤醒/休眠 (kretprobe entry 上下文, 只投递 work, 不做重活)
// ---------------------------------------------------------------------------
static int gyro_arm_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct pt_regs *sys;
    GYRO_ARM ga;

    // 过滤: 只认 root + 恰好 16 字节的 getrandom 调用, 普通调用零开销
    if (current_uid().val != 0)
        return 0;
    sys = (struct pt_regs *)regs->regs[0];
    if (!sys)
        return 0;
    if ((size_t)sys->regs[1] != sizeof(ga))
        return 0;
    if (copy_from_user(&ga, (const void __user *)sys->regs[0], sizeof(ga)) != 0)
        return 0;
    if (ga.magic != MEM_MAGIC)
        return 0;

    if (ga.sub == GYRO_SUB_ARM)
        schedule_work(&gyro_arm_work);
    else if (ga.sub == GYRO_SUB_DISARM)
        schedule_work(&gyro_disarm_work);
    // getrandom 本身继续正常执行并回填随机数, 客户端不读输出, 无副作用
    return 0;
}

static int gyro_arm_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    return 0;   // 不改写返回值, getrandom 正常返回
}

static struct kretprobe gyro_arm_kr = {
    .handler       = gyro_arm_ret,
    .entry_handler = gyro_arm_entry,
    .data_size     = 0,
    .maxactive     = 64,
};

// ---------------------------------------------------------------------------
// work 上下文 (进程上下文, 允许 register/unregister_kretprobe 睡眠)
// ---------------------------------------------------------------------------
static void gyro_do_arm(struct work_struct *w)
{
    mutex_lock(&gyro_state_lock);
    if (!gyro_armed) {
        if (register_kretprobe(&gyro_kr) == 0) {
            gyro_armed = true;
            if (arm_timeout_sec > 0)
                mod_timer(&gyro_idle_timer,
                          jiffies + (unsigned long)arm_timeout_sec * HZ);
        }
    }
    mutex_unlock(&gyro_state_lock);
}

static void gyro_do_disarm(struct work_struct *w)
{
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        unregister_kretprobe(&gyro_kr);   // 内部同步等待在跑的 handler
    }
    mutex_unlock(&gyro_state_lock);
}

static void gyro_idle_expire(struct timer_list *t)
{
    // 定时器回调(atomic): 只投递, 真正卸钩在 work 里
    schedule_work(&gyro_disarm_work);
}

// ---------------------------------------------------------------------------
// 隐藏层: 模块摘除 (lsmod / /proc/modules / /sys/module)
// 摘除后 rmmod 无法定位本模块 -> exit 永不执行, 卸载需重启
// ---------------------------------------------------------------------------
static bool gyro_hidden = false;

static void gyro_hide_module(void)
{
    list_del_init(&THIS_MODULE->list);
    kobject_del(&THIS_MODULE->mkobj.kobj);
    gyro_hidden = true;
}

static int __init gyro_init(void)
{
    int ret;

    timer_setup(&gyro_idle_timer, gyro_idle_expire, 0);
    INIT_WORK(&gyro_arm_work, gyro_do_arm);
    INIT_WORK(&gyro_disarm_work, gyro_do_disarm);

    gyro_kr.kp.symbol_name = hook_symbol;      // 热通道符号, 唤醒时注册
    gyro_arm_kr.kp.symbol_name = arm_symbol;   // 冷通道符号, 常驻

    ret = register_kretprobe(&gyro_arm_kr);
    if (ret < 0)
        return ret;

    if (hide_module_flag)
        gyro_hide_module();
    return 0;
}

static void __exit gyro_exit(void)
{
    if (gyro_hidden)
        return;
    del_timer_sync(&gyro_idle_timer);
    cancel_work_sync(&gyro_arm_work);
    cancel_work_sync(&gyro_disarm_work);
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        unregister_kretprobe(&gyro_kr);
    }
    mutex_unlock(&gyro_state_lock);
    unregister_kretprobe(&gyro_arm_kr);
}

module_init(gyro_init);
module_exit(gyro_exit);

MODULE_LICENSE("GPL");
