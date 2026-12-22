// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (C) 2007 Alan Stern
 * Copyright (C) IBM Corporation, 2009
 * Copyright (C) 2009, Frederic Weisbecker <fweisbec@gmail.com>
 *
 * Thanks to Ingo Molnar for his many suggestions.
 *
 * Authors: Alan Stern <stern@rowland.harvard.edu>
 *          K.Prasad <prasad@linux.vnet.ibm.com>
 *          Frederic Weisbecker <fweisbec@gmail.com>
 */

/*
 * HW_breakpoint: a unified kernel/user-space hardware breakpoint facility,
 * using the CPU's debug registers.
 * This file contains the arch-independent routines.
 */

#include <linux/irqflags.h>
#include <linux/kallsyms.h>
#include <linux/notifier.h>
#include <linux/kprobes.h>
#include <linux/kdebug.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/bitops.h>
#include <linux/cpu.h>
#include <linux/smp.h>
#include <linux/bug.h>
#include <linux/refcount.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/lwfp.h>

#include <asm/ptrace.h>
#include <linux/kvm_host.h>
#include <uapi/linux/lwfp.h>
#include <linux/perf_event.h>

#define EVENT_HTABLE_WIDTH	16
#define LWFP_MODULE_WIDTH	4
#define PROC_TABLE_WIDTH	4

static inline void lwfp_check_irq_state(const char *where,
					bool expected_disabled)
{
	bool disabled = irqs_disabled();

	if (disabled != expected_disabled)
		trace_printk("LWFP IRQ mismatch at %s: disabled=%d expected=%d\n",
			     where, disabled, expected_disabled);
}

static inline void lwfp_restore_irq_state(unsigned long flags)
{
	if (irqs_disabled_flags(flags))
		local_irq_disable();
	else
		local_irq_restore(flags);
}

#if defined(__x86_64__)
static const int arch_reg_offsets[MAX_REGISTER_MATCH_COUNT] = {
	[X86_REG_RAX] = offsetof(struct pt_regs, ax),
	[X86_REG_RBX] = offsetof(struct pt_regs, bx),
	[X86_REG_RCX] = offsetof(struct pt_regs, cx),
	[X86_REG_RDX] = offsetof(struct pt_regs, dx),
	[X86_REG_RSI] = offsetof(struct pt_regs, si),
	[X86_REG_RDI] = offsetof(struct pt_regs, di),
	[X86_REG_RBP] = offsetof(struct pt_regs, bp),
	[X86_REG_RSP] = offsetof(struct pt_regs, sp),
	[X86_REG_R8]  = offsetof(struct pt_regs, r8),
	[X86_REG_R9]  = offsetof(struct pt_regs, r9),
	[X86_REG_R10] = offsetof(struct pt_regs, r10),
	[X86_REG_R11] = offsetof(struct pt_regs, r11),
	[X86_REG_R12] = offsetof(struct pt_regs, r12),
	[X86_REG_R13] = offsetof(struct pt_regs, r13),
	[X86_REG_R14] = offsetof(struct pt_regs, r14),
	[X86_REG_R15] = offsetof(struct pt_regs, r15),
};

#elif defined(__aarch64__)
static const int arch_reg_offsets[MAX_REGISTER_MATCH_COUNT] = {
	[ARM64_REG_X0]  = offsetof(struct pt_regs, regs[0]),
	[ARM64_REG_X1]  = offsetof(struct pt_regs, regs[1]),
	[ARM64_REG_X2]  = offsetof(struct pt_regs, regs[2]),
	[ARM64_REG_X3]  = offsetof(struct pt_regs, regs[3]),
	[ARM64_REG_X4]  = offsetof(struct pt_regs, regs[4]),
	[ARM64_REG_X5]  = offsetof(struct pt_regs, regs[5]),
	[ARM64_REG_X6]  = offsetof(struct pt_regs, regs[6]),
	[ARM64_REG_X7]  = offsetof(struct pt_regs, regs[7]),
	[ARM64_REG_X8]  = offsetof(struct pt_regs, regs[8]),
	[ARM64_REG_X9]  = offsetof(struct pt_regs, regs[9]),
	[ARM64_REG_X10] = offsetof(struct pt_regs, regs[10]),
	[ARM64_REG_X11] = offsetof(struct pt_regs, regs[11]),
	[ARM64_REG_X12] = offsetof(struct pt_regs, regs[12]),
	[ARM64_REG_X13] = offsetof(struct pt_regs, regs[13]),
	[ARM64_REG_X14] = offsetof(struct pt_regs, regs[14]),
	[ARM64_REG_X15] = offsetof(struct pt_regs, regs[15]),
	[ARM64_REG_X16] = offsetof(struct pt_regs, regs[16]),
	[ARM64_REG_X17] = offsetof(struct pt_regs, regs[17]),
	[ARM64_REG_X18] = offsetof(struct pt_regs, regs[18]),
	[ARM64_REG_X19] = offsetof(struct pt_regs, regs[19]),
	[ARM64_REG_X20] = offsetof(struct pt_regs, regs[20]),
	[ARM64_REG_X21] = offsetof(struct pt_regs, regs[21]),
	[ARM64_REG_X22] = offsetof(struct pt_regs, regs[22]),
	[ARM64_REG_X23] = offsetof(struct pt_regs, regs[23]),
	[ARM64_REG_X24] = offsetof(struct pt_regs, regs[24]),
	[ARM64_REG_X25] = offsetof(struct pt_regs, regs[25]),
	[ARM64_REG_X26] = offsetof(struct pt_regs, regs[26]),
	[ARM64_REG_X27] = offsetof(struct pt_regs, regs[27]),
	[ARM64_REG_X28] = offsetof(struct pt_regs, regs[28]),
	[ARM64_REG_X29] = offsetof(struct pt_regs, regs[29]),
	[ARM64_REG_X30] = offsetof(struct pt_regs, regs[30]),
	[ARM64_REG_SP]  = offsetof(struct pt_regs, sp),
};
#endif

struct tcs {
	u64 reserved0;
	u64 flags;
	u64 ossa;
	u32 cssa;
	u32 nssa;
	u64 oentry;
	u64 reserved1;
	u64 ofs_base;
	u64 ogs_base;
	u32 ofs_limit;
	u32 ogs_limit;
//	u8  reserved[4024];
};

/*
 * SGX GPRSGX layout (Intel SDM, SSA GPRSGX area). 184 bytes.
 */
struct gprs {
	u64 rax;
	u64 rcx;
	u64 rdx;
	u64 rbx;
	u64 rsp;
	u64 rbp;
	u64 rsi;
	u64 rdi;
	u64 r8;
	u64 r9;
	u64 r10;
	u64 r11;
	u64 r12;
	u64 r13;
	u64 r14;
	u64 r15;
	u64 rflags;
	u64 rip;
	u64 ursp;
	u64 urbp;
	u32 exitinfo;
	u8 reserved[3];
	u8 aexnotify;
	u64 fsbase;
	u64 gsbase;
} __packed;

typedef struct gprs gprs_t;

static_assert(sizeof(gprs_t) == 184, "gprs_t must match SGX GPRSGX layout");

#define SGX_GPRSGX_RFLAGS_OFFSET	offsetof(gprs_t, rflags)
#define SGX_GPRSGX_RIP_OFFSET		offsetof(gprs_t, rip)

struct lwfp {
	u64 base_addr;
	struct perf_event *event;
	u64 config1;
	u64 config2;
	pid_t o_pid;
	pid_t t_pid;
	pid_t t_tid;
	enum lwfp_type type;
	struct perf_lwfp_attr *attr;

	/* SGX-specific storage: kernel-owned copy of user data. */
	struct perf_sgx_attr *sgx_attr;
	int parent_data;

	struct list_head node;
	struct rcu_head rcu;
	bool removed;
	refcount_t refs;
};

struct lwfp_saved_attr
{
	struct perf_lwfp_attr lwfp_attr;
	struct perf_sgx_attr  sgx_attr;
};

struct thread_node {
	pid_t tid;
	struct list_head lwfp_list;
	struct hlist_node node;
	spinlock_t lwfp_lock;
	struct rcu_head rcu;
	refcount_t refcount;
};

struct process_node {
	pid_t pid;
	struct hlist_node node;
	DECLARE_HASHTABLE(thread_hashtable, PROC_TABLE_WIDTH);
	spinlock_t thread_lock;
	struct rcu_head rcu;
	refcount_t refcount;
};

struct lwfp_event {
	struct perf_event *event;
	struct lwfp *value;
	struct hlist_node node;
	struct rcu_head rcu;
	refcount_t refs;
	int added;
};

struct lwfp_context {
	struct perf_lwfp_attr *lwfp_attr;
	struct perf_event *event;
	struct pt_regs *regs;
};

struct lwfp_sgx_match_state {
	gprs_t gprs;
	u64 gprs_sgx_addr;
	u32 loaded_regs;
	bool gprs_valid;
	struct pt_regs regs;
};

DEFINE_HASHTABLE(lwfp_module, LWFP_MODULE_WIDTH);
DEFINE_HASHTABLE(events_table, EVENT_HTABLE_WIDTH);

static spinlock_t lwfp_module_lock;
static spinlock_t events_lock;

#if defined(CONFIG_HAVE_KVM)
/*TODO: Fix the architecture dependent writes*/

typedef int (*lwfp_kvm_nmi_handler_t)(struct kvm_vcpu *vcpu);

extern void *kvm_switch_handle_exception_nmi(void *new_handler);

static int lwfp_handle_kvm_exception_nmi(struct kvm_vcpu *vcpu);


static int lwfp_default_kvm_handle_exception_nmi(struct kvm_vcpu *vcpu)
{
	(void)vcpu;

	return 0;
}

static atomic_long_t kvm_handle_exception_nmi =
	ATOMIC_LONG_INIT((long)lwfp_default_kvm_handle_exception_nmi);

/*
 * This is the handler returned by KVM when the local LWFP handler
 * is installed. It is passed back to KVM during restoration.
 */
static void *kvm_original_handle_exception_nmi;

#endif /* CONFIG_KVM */

struct lwfp *search_for_event(pid_t pid, pid_t tid,
				     struct pt_regs *regs,
				     struct lwfp_sgx_match_state *sgx_state);
static int execute_event(struct lwfp *target, struct pt_regs *regs,
			struct lwfp_sgx_match_state *sgx_state);

static void lwfp_rcu_free(struct rcu_head *rcu)
{
	struct lwfp *lwfp;

	lwfp = container_of(rcu, struct lwfp, rcu);
	if (lwfp->parent_data == 0) {
		kfree(lwfp->sgx_attr);
		kfree(lwfp->attr);
	}
	kfree(lwfp);
}

static void lwfp_put(struct lwfp *lwfp)
{
	if (lwfp && refcount_dec_and_test(&lwfp->refs))
		call_rcu(&lwfp->rcu, lwfp_rcu_free);
}

static void thread_node_rcu_free(struct rcu_head *rcu)
{
	struct thread_node *thread;

	thread = container_of(rcu, struct thread_node, rcu);
	kfree(thread);
}

static void thread_node_put(struct thread_node *thread)
{
	if (thread && refcount_dec_and_test(&thread->refcount))
		call_rcu(&thread->rcu, thread_node_rcu_free);
}

static void process_node_rcu_free(struct rcu_head *rcu)
{
	struct process_node *proc;

	proc = container_of(rcu, struct process_node, rcu);
	kfree(proc);
}

static void process_node_put(struct process_node *proc)
{
	if (proc && refcount_dec_and_test(&proc->refcount))
		call_rcu(&proc->rcu, process_node_rcu_free);
}

static void lwfp_event_rcu_free(struct rcu_head *rcu)
{
	struct lwfp_event *event;

	event = container_of(rcu, struct lwfp_event, rcu);
	kfree(event);
}

static void lwfp_event_put(struct lwfp_event *event)
{
	if (event && refcount_dec_and_test(&event->refs))
		call_rcu(&event->rcu, lwfp_event_rcu_free);
}

static inline int
lwfp_match_regs_attr(const struct perf_lwfp_attr *attr,
		     const struct pt_regs *regs)
{
	unsigned long match_bitmap;
	unsigned int bit_index;
	u64 reg_value;
	int count = 0;

	if (!attr || !regs)
		return 0;

	match_bitmap = (unsigned long)attr->match;
	if (!match_bitmap)
		return 1;//full match

	for_each_set_bit(bit_index, &match_bitmap,
			 MAX_REGISTER_MATCH_COUNT) {
#if defined(__x86_64__) || defined(__aarch64__)
		reg_value = regs_get_register((struct pt_regs *)regs,
					      arch_reg_offsets[bit_index]);
#else
		reg_value = 0;
#endif
		//trace_printk("matching %llx to reg %llx",attr->regs[bit_index],reg_value);
		if (reg_value != attr->regs[bit_index])
			return 0;

		count++;
	}

	return count > 0;
}

static int lwfp_extended_handle_flags(struct lwfp *lwfp,
				      struct pt_regs *regs,
				      u64 supported_flags)
{
	u64 flags;

	if (!lwfp || !lwfp->attr || !regs)
		return -EINVAL;

	flags = lwfp->attr->flags & supported_flags;

	if (flags & LWFP_FLAG_IP_INC)
		instruction_pointer_set(regs,
					instruction_pointer(regs) + 1);

#if defined(CONFIG_X86_64)
	if (flags & LWFP_FLAG_SINGLE_STEP)
		regs->flags |= X86_EFLAGS_TF;
#elif defined(CONFIG_ARM64)
	if (flags & LWFP_FLAG_SINGLE_STEP)
		regs->pstate |= PSR_D_BIT;
#endif

	return 0;
}

#if defined(CONFIG_ARM64)
void kvm_set_vcpu_ip(struct kvm_vcpu *vcpu, unsigned long new_pc) {
    vcpu_gp_regs(vcpu)->pc = new_pc;

    smp_wmb();
    set_bit(KVM_REQ_EVENT & KVM_REQUEST_MASK, (unsigned long *)&vcpu->requests);
}
#endif

static int lwfp_kvm_handle_flags(struct lwfp *lwfp,
				 struct kvm_vcpu *vcpu,
				 struct pt_regs *regs)
{
	u64 flags;
	unsigned long ip;

	if (!lwfp || !lwfp->attr || !vcpu || !regs)
		return -EINVAL;

	flags = lwfp->attr->flags;

	if (flags & LWFP_FLAG_IP_INC) {
		ip = instruction_pointer(regs) + 1;
		instruction_pointer_set(regs, ip);

#if defined(CONFIG_X86_64)
		//trace_printk("KVM:update vcpu ip 0x%lx\n", ip);
	//	vcpu->arch.regs[VCPU_REGS_RIP] = ip;
	//	__set_bit(VCPU_REGS_RIP, (unsigned long *)&vcpu->arch.regs_avail);
	//	__set_bit(VCPU_REGS_RIP, (unsigned long *)&vcpu->arch.regs_dirty);
		kvm_skip_emulated_instruction(vcpu);
#elif defined(CONFIG_ARM64)
		kvm_set_vcpu_ip(vcpu, ip);
#else
		return -EOPNOTSUPP;
#endif
		//trace_printk("KVM:done update vcpu ip\n");
	}

	if (flags & LWFP_FLAG_SINGLE_STEP) {
		vcpu->guest_debug |=
			KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP;
	}

	return 0;
}

/*
 * Access an SGX VMA directly to avoid the generic GUP path in
 * access_process_vm(). The VMA lock keeps the callback and its mapping stable.
 */
static int lwfp_sgx_access_enclave(struct task_struct *task,
				   unsigned long addr,
				   void *buf,
				   size_t len,
				   bool write)
{
#ifndef CONFIG_X86_SGX
	(void)task;
	(void)addr;
	(void)buf;
	(void)len;
	(void)write;
	return -EOPNOTSUPP;
#else
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	int ret;

	//trace_printk("reading %ld data from enclave\n",len);

	if (!task || !addr || !buf || !len)
		return -EINVAL;

	mm = get_task_mm(task);
	if (!mm)
		return -EINVAL;

	mmap_read_lock(mm);

	vma = find_vma(mm, addr);
	if (!vma || addr < vma->vm_start || addr >= vma->vm_end ||
	    len > vma->vm_end - addr ||
	    (vma->vm_flags & (VM_IO | VM_PFNMAP)) != (VM_IO | VM_PFNMAP) ||
	    !vma->vm_ops ||
	    !vma->vm_ops->access) {
		ret = -EFAULT;
		goto out_unlock;
	}

	ret = vma->vm_ops->access(vma, addr, buf, (int)len, write);
	if (ret >= 0 && ret != (int)len)
		ret = -EFAULT;

out_unlock:
	mmap_read_unlock(mm);
	mmput(mm);

	return ret;
#endif
}

/*
 * Compute the GPRSGX address for a given TCS. Each subsequent access validates
 * that its range lies within the task's SGX VMA.
 */
static void *
lwfp_sgx_get_gprs_sgx_addr(struct task_struct *task, u64 enclave_base, u64 tcs_addr,
			 u32 ssa_framesize)
{
	u64 gprs_sgx_addr;
	struct tcs tcs = {0};
	int ret;

	if (!task || !tcs_addr || !ssa_framesize)
		return NULL;

	ret = lwfp_sgx_access_enclave(
			task, &(((struct tcs*)tcs_addr)->ossa),
			&tcs.ossa, 12,/*only obtain till oentry*/
			false);
	if (ret != 12)
		return NULL;

	if (tcs.cssa == 0 || tcs.ossa == 0)
		return NULL;
	//nrace_printk("read tcs succesfully base %llx ossa %llx cssa %d \n", enclave_base, tcs.ossa, tcs.cssa);
	gprs_sgx_addr = enclave_base + tcs.ossa + ((u64)ssa_framesize * tcs.cssa );
	//trace_printk("gprs_sgx %llx\n", gprs_sgx_addr);
	gprs_sgx_addr = gprs_sgx_addr - sizeof(gprs_t);

	return (void *)(unsigned long)gprs_sgx_addr;
}

static int lwfp_sgx_handle_flags(struct lwfp *lwfp,
				 struct task_struct *task,
				 u64 gprs_sgx_addr,
				 struct pt_regs *regs)
{
	u64 value;
	int ret;

	if (!lwfp || !lwfp->attr || !task || !gprs_sgx_addr || !regs)
		return -EINVAL;

	if (lwfp->attr->flags & LWFP_FLAG_IP_INC) {
		value = instruction_pointer(regs) + 1;
		//trace_printk("attempting to increment sgx rip 0x%llx\n", value);
		ret = lwfp_sgx_access_enclave(
			task,
			gprs_sgx_addr + SGX_GPRSGX_RIP_OFFSET,
			&value,
			sizeof(value),
			true);
		if (ret < 0)
			return ret;
		//trace_printk("setting instruction pointer 0x%llx\n", value);
		instruction_pointer_set(regs, value);
	}

	if (lwfp->attr->flags & LWFP_FLAG_SINGLE_STEP) {
		value = regs->flags | X86_EFLAGS_TF;

		ret = lwfp_sgx_access_enclave(
			task,
			gprs_sgx_addr + SGX_GPRSGX_RFLAGS_OFFSET,
			&value,
			sizeof(value),
			true);
		if (ret < 0)
			return ret;

		regs->flags = value;
	}

	return 0;
}

static int
lwfp_handle_flags(struct lwfp *lwfp,
		  struct pt_regs *regs,
		  struct kvm_vcpu *vcpu,
		  struct task_struct *task,
		  u64 gprs_sgx_addr)
{
	if (!lwfp || !lwfp->attr || !lwfp->attr->flags)
		return -1;

	switch (lwfp->type) {
	case LWFP_TYPE_EXTENDED:
		return lwfp_extended_handle_flags(lwfp, regs, ~0ULL);

	case LWFP_TYPE_VM:
		return lwfp_kvm_handle_flags(lwfp, vcpu, regs);

	case LWFP_TYPE_SGX:
		return lwfp_sgx_handle_flags(lwfp, task, gprs_sgx_addr, regs);

	default:
		return 0;
	}
}

static bool unlink_empty_process(struct process_node *proc)
{
	bool removed = false;

	if (!proc)
		return false;

	spin_lock(&proc->thread_lock);

	if (hash_empty(proc->thread_hashtable)) {
		spin_lock(&lwfp_module_lock);

		if (!hlist_unhashed(&proc->node)) {
			hash_del_rcu(&proc->node);
			removed = true;
		}
		spin_unlock(&lwfp_module_lock);
	}

	spin_unlock(&proc->thread_lock);

	return removed;
}


static int execute_event(struct lwfp *target,
			struct pt_regs *regs,
			struct lwfp_sgx_match_state *sgx_state)
{
	unsigned long flags;
	int ret;

	if (!target || !target->event || !regs)
		return -1;

	switch (target->type) {
	case LWFP_TYPE_NORMAL:
	case LWFP_TYPE_ENCLAVE:
		local_irq_save(flags);
		perf_bp_event(target->event, regs);
		local_irq_restore(flags);
		return 1;

	case LWFP_TYPE_EXTENDED:
		local_irq_save(flags);
		perf_bp_event(target->event, regs);
		local_irq_restore(flags);
		return 1;
	case LWFP_TYPE_SGX:
		if (!sgx_state || !sgx_state->gprs_valid) {
			//trace_printk("SGX: sgx_state or invalid gprs\n");
			return -EFAULT;
		}

		//trace_printk("executing SGX\n");
		local_irq_save(flags);
		lwfp_check_irq_state("before perf_bp_event", true);
		perf_bp_event(target->event, &sgx_state->regs);
		lwfp_check_irq_state("after perf_bp_event", true);
		local_irq_restore(flags);
		lwfp_check_irq_state("after perf_bp_event restore", irqs_disabled_flags(flags));
		local_irq_save(flags);
		local_irq_enable();
		lwfp_check_irq_state("before SGX flag writes", false);
		ret = lwfp_sgx_handle_flags(target,
					     current,
					     sgx_state->gprs_sgx_addr,
					     &sgx_state->regs);
		lwfp_check_irq_state("after SGX flag writes", false);
		lwfp_restore_irq_state(flags);
		lwfp_check_irq_state("after SGX flag-write restore",
				     irqs_disabled_flags(flags));
		if (ret >= 0) return 1;
		return -1;
	case LWFP_TYPE_VM:
		pr_err_ratelimited(
			"lwfp: unexpected LWFP_TYPE_VM in INT3 notifier; "
			"VM breakpoints must be handled by the KVM exception/NMI path\n");
		return -EOPNOTSUPP;

	default:
		return -1;
	}
}

int lwfp_exceptions_notify(struct notifier_block *unused,
			   unsigned long val,
			   void *data)
{
	struct die_args *args = data;
	struct lwfp_sgx_match_state sgx_state = {};
	struct pt_regs *regs;
	struct lwfp *lwfp;
	int ret;
	u64 start;
	u64 end;
	start = ktime_get_ns();
	sgx_state.gprs_valid = 0;

	if (val != DIE_INT3)
		return NOTIFY_DONE;

	if (!args || !args->regs)
		return NOTIFY_DONE;

	regs = args->regs;

	if (!user_mode(regs))
		return NOTIFY_DONE;
	lwfp_check_irq_state("#BP notifier entry", true);
	lwfp = search_for_event(task_tgid_nr(current),
				task_pid_nr(current),
				regs,
				&sgx_state);
	lwfp_check_irq_state("after event lookup", true);
	end = ktime_get_ns();
	if (!lwfp) {
		//trace_printk("duration in kernel is %lld\n",end-start);
		lwfp_check_irq_state("#BP notifier no-match exit", true);
		return NOTIFY_DONE;
	}

	ret = execute_event(lwfp, regs, &sgx_state);
	lwfp_check_irq_state("after execute_event", true);

	lwfp_put(lwfp);
	lwfp_check_irq_state("after event reference release", true);

	if (ret < 0) {
		lwfp_check_irq_state("#BP notifier error exit", true);
		return NOTIFY_DONE;
	}

	lwfp_check_irq_state("#BP notifier handled exit", true);
	return NOTIFY_STOP;
}

static struct notifier_block lwfp_exceptions_nb = {
	.notifier_call = lwfp_exceptions_notify,
	.priority = 0x7ffffffe,
};

static int remove_and_free_lwfp(struct thread_node *thread,
				struct lwfp *bp)
{
	bool removed = false;

	if (!bp || !thread)
		return 0;

	spin_lock(&thread->lwfp_lock);

	if (!bp->removed) {
		bp->removed = true;
		list_del_rcu(&bp->node);
		removed = true;
	}

	spin_unlock(&thread->lwfp_lock);

	if (removed)
		lwfp_put(bp);

	return removed;
}

static int remove_thread(struct process_node *proc,
			 struct thread_node *thread)
{
	bool removed = false;

	if (!proc || !thread)
		return 0;

	spin_lock(&proc->thread_lock);

	if (!hlist_unhashed(&thread->node)) {
		hash_del_rcu(&thread->node);
		removed = true;
	}

	spin_unlock(&proc->thread_lock);

	if (removed)
		thread_node_put(thread);

	return removed;
}

static struct thread_node *
lwfp_get_thread_node(struct process_node *proc, pid_t tid)
{
	struct thread_node *thread;

	if (!proc)
		return NULL;

	rcu_read_lock();

	hash_for_each_possible_rcu(proc->thread_hashtable,
				   thread,
				   node,
				   tid) {
		if (thread->tid == tid &&
		    refcount_inc_not_zero(&thread->refcount)) {
			rcu_read_unlock();
			return thread;
		}
	}

	rcu_read_unlock();

	return NULL;
}

static struct process_node *
lwfp_get_process_node(pid_t pid)
{
	struct process_node *proc;

	rcu_read_lock();

	hash_for_each_possible_rcu(lwfp_module, proc, node, pid) {
		if (proc->pid == pid &&
		    refcount_inc_not_zero(&proc->refcount)) {
			rcu_read_unlock();
			return proc;
		}
	}

	rcu_read_unlock();

	return NULL;
}

static struct process_node *
add_new_process(pid_t pid)
{
	struct process_node *proc_item;

	proc_item = kzalloc(sizeof(*proc_item), GFP_ATOMIC);
	if (!proc_item) return NULL;

	proc_item->pid = pid;
	spin_lock_init(&proc_item->thread_lock);
	hash_init(proc_item->thread_hashtable);
	refcount_set(&proc_item->refcount, 2);

	hash_add_rcu(lwfp_module,
		     &proc_item->node, pid);
	return proc_item;
}

static struct thread_node * 
add_new_thread(struct process_node *proc_item, pid_t tid)
{
	struct thread_node *thread;

	thread = kzalloc(sizeof(*thread), GFP_ATOMIC);
	if (!thread) return NULL;
	
	thread->tid = tid;
	INIT_LIST_HEAD(&thread->lwfp_list);
	spin_lock_init(&thread->lwfp_lock);
	refcount_set(&thread->refcount, 2);

	hash_add_rcu(proc_item->thread_hashtable,
			&thread->node, tid);
	return thread;
}

static int remove_process(pid_t pid)
{
	struct process_node *proc;
	bool empty;
	bool removed = false;

	proc = lwfp_get_process_node(pid);
	if (!proc)
		return 0;

	spin_lock(&proc->thread_lock);
	empty = hash_empty(proc->thread_hashtable);
	spin_unlock(&proc->thread_lock);

	if (!empty) {
		process_node_put(proc);
		return 0;
	}

	spin_lock(&lwfp_module_lock);

	if (!hlist_unhashed(&proc->node)) {
		hash_del_rcu(&proc->node);
		removed = true;
	}

	spin_unlock(&lwfp_module_lock);

	process_node_put(proc);

	if (removed)
		process_node_put(proc);

	return removed;
}

/*
 * Validate the SGX attribute structure referenced by
 * attr->context1.
 */
static int validate_sgx_lwfp_attr(const struct perf_lwfp_attr *attr, struct perf_sgx_attr *header)
{
	void __user *user_sgx;

	if (!attr || !attr->context1 || !header) {
		return -EINVAL;
	}

	user_sgx = u64_to_user_ptr(attr->context1);

	if (copy_from_user(header, user_sgx, sizeof(struct perf_sgx_attr))) {
		//trace_printk("failed to read user address %p\n",user_sgx);
		return -EFAULT;
	}

	//trace_printk("user address %p\n",user_sgx);
	//trace_printk("framesize: 0x%llx\n", header->ssa_framesize);
	//trace_printk("tcs_count: 0x%llx\n", header->tcs_count);
	//trace_printk("base_address: 0x%llx\n", header->enclave_base);

	if (!header->ssa_framesize || !header->tcs_count) {
		//trace_printk("failed ssa and tcs count\n");
		return -EINVAL;
	}

	if (header->tcs_count > ARRAY_SIZE(header->tcs_bases)) {
		//trace_printk("incorrect tcs count\n");
		return -EINVAL;
	}


	return 0;
}



/*
 * Allocate and populate a partial lwfp for an SGX probe: copies
 * perf_lwfp_attr from event_attr->config2, validates the referenced
 * perf_sgx_attr, and copies the complete SGX structure into
 * kernel-owned memory. Common lwfp fields are filled in by the
 * caller (add_new_lwfp()).
 */
static struct lwfp *
handle_new_sgx_lwfp(const struct perf_event_attr *event_attr)
{
	struct perf_lwfp_attr *lwfp_attr;
	struct perf_sgx_attr *sgx_attr;
	struct lwfp *lwfp;
	void __user *user_attr;
	int ret;

	if (!event_attr || !event_attr->config2) {
		//trace_printk("failed event attr and config2\n");
		return ERR_PTR(-EINVAL);
	}

	user_attr = u64_to_user_ptr(event_attr->config2);

	lwfp_attr = kzalloc(sizeof(*lwfp_attr), GFP_KERNEL);
	if (!lwfp_attr) {
		//trace_printk("1st memalloc\n");
		return ERR_PTR(-ENOMEM);
	}

	if (copy_from_user(lwfp_attr,
			   user_attr,
			   sizeof(*lwfp_attr))) {
		//trace_printk("failed copy from user user attr\n");
		ret = -EFAULT;
		goto err_attr;
	}

	sgx_attr = kzalloc(sizeof(struct perf_sgx_attr), GFP_KERNEL);
	if (!sgx_attr) {
		//trace_printk("2nd memalloc\n");
		ret = -ENOMEM;
		goto err_attr;
	}

	ret = validate_sgx_lwfp_attr(lwfp_attr, sgx_attr);
	if (ret) {
		//trace_printk("failed to validate sgx attributes\n");
		goto err_sgx;
	}


	lwfp = kzalloc(sizeof(struct lwfp), GFP_KERNEL);
	if (!lwfp) {
		//trace_printk("3rd memalloc\n");
		ret = -ENOMEM;
		goto err_sgx;
	}

	lwfp->attr = lwfp_attr;
	lwfp->sgx_attr = sgx_attr;

	return lwfp;

err_sgx:
	kfree(sgx_attr);
err_attr:
	kfree(lwfp_attr);

	return ERR_PTR(ret);
}

static inline 
void kick_not_current_thread(struct perf_event *event)
{
	pid_t ctid = task_pid_nr(current);
	pid_t ttid = task_pid_nr(event->hw.target);

	if (ctid != ttid) {
		kick_process(event->hw.target);
	}
}

static void
add_event_to_thread(struct lwfp *lwfp, struct thread_node *target)
{
	spin_lock(&target->lwfp_lock);
	list_add_rcu(&lwfp->node, &target->lwfp_list);
	spin_unlock(&target->lwfp_lock);
}

static struct lwfp *
add_new_lwfp(struct perf_event *event)
{
	struct lwfp_saved_attr attr = {0};
	unsigned long count;
	struct lwfp *lwfp;
	struct perf_lwfp_attr *lwfp_attr;
	struct perf_sgx_attr *sgx_attr;
	void *ret;
	struct lwfp_saved_attr *saved;
	int needs_copy = 0;

	if (event->attr.bp_type == LWFP_TYPE_EXTENDED ||
		event->attr.bp_type == LWFP_TYPE_SGX  ||
		event->attr.bp_type == LWFP_TYPE_VM ) {
		needs_copy = 1;
	}

	if ( needs_copy && event->parent && event->parent->pmu_private) {
		if (event->pmu_private != NULL) return NULL;

		ret = memcpy(&attr, event->parent->pmu_private, sizeof(struct lwfp_saved_attr));
		if (ret != &attr) return NULL;

		lwfp = kzalloc(sizeof(struct lwfp), GFP_KERNEL);
		if (!lwfp) return NULL;

		saved = event->parent->pmu_private;
		lwfp->sgx_attr = &saved->sgx_attr;
		lwfp->attr = &saved->lwfp_attr;
		lwfp->parent_data = 1;

	} else {
		if (event->attr.bp_type == LWFP_TYPE_SGX) { //trace_printk("adding LWFP_TYPE_SGX \n");
			lwfp = handle_new_sgx_lwfp(&event->attr);
			if (IS_ERR(lwfp)) { //trace_printk("failed handling lwfp attributes 0x%llx\n", lwfp);
				return NULL;
			}
		} else {
			lwfp = kzalloc(sizeof(*lwfp), GFP_KERNEL);
			if (!lwfp){ //trace_printk("failed 2 lwfp alloc\n");
				return NULL;
			}

			if (event->attr.bp_type == LWFP_TYPE_VM ||
			    event->attr.bp_type == LWFP_TYPE_EXTENDED) {
				if (!event->attr.config2) { //trace_printk("event attr config2\n");
					goto error_attr_alloc;
				}

				lwfp->attr = kzalloc(sizeof(*lwfp->attr),
						     GFP_KERNEL);
				if (!lwfp->attr)
					goto error_attr_alloc;

				count = copy_from_user(
					lwfp->attr,
					u64_to_user_ptr(event->attr.config2),
					sizeof(*lwfp->attr));
				if (count != 0)
					goto error_copy;
			}
		}

		if (needs_copy) {
			if (event->pmu_private != NULL) { //trace_printk("pmu private is not NULL for a new event!\n");
				goto error_copy;
			}

			event->pmu_private = kzalloc(sizeof(struct lwfp_saved_attr), GFP_KERNEL);
			if (!event->pmu_private) goto error_copy;

			if (lwfp->sgx_attr) {
				sgx_attr = (struct perf_sgx_attr*) &(((struct lwfp_saved_attr*)event->pmu_private)->sgx_attr);
				memcpy(sgx_attr, lwfp->sgx_attr, sizeof(struct perf_sgx_attr));
			}

			lwfp_attr = (struct perf_lwfp_attr*) &(((struct lwfp_saved_attr*)event->pmu_private)->lwfp_attr);
			memcpy(lwfp_attr, lwfp->attr, sizeof(struct perf_lwfp_attr));
		}
	}

	lwfp->config1 = event->attr.config1;
	lwfp->config2 = event->attr.config2;
	lwfp->type = event->attr.bp_type;
	lwfp->o_pid = task_tgid_nr(current);
	lwfp->t_pid = task_tgid_nr(current);
	lwfp->t_tid = task_pid_nr(current);
	lwfp->event = event;
	lwfp->removed = false;
	refcount_set(&lwfp->refs, 1);


	//trace_printk("created a new lwfp of type %d pid: %d tid: %d\n", event->attr.bp_type, lwfp->t_pid, lwfp->t_tid);
	//kick_not_current_thread(event);	
	return lwfp;

error_copy:
	kfree(lwfp->attr);

error_attr_alloc:
	kfree(lwfp);

	return NULL;
}

static struct lwfp_event *
create_lwfp_event(struct perf_event *event,
		  struct lwfp *lwfp)
{
	struct lwfp_event *new_node;

	new_node = kzalloc(sizeof(*new_node), GFP_KERNEL);
	if (!new_node)
		return NULL;

	new_node->event = event;
	new_node->value = lwfp;
	new_node->added = 0;
	refcount_set(&new_node->refs, 1);

	return new_node;
}

static struct lwfp_event *
search_for_lwfp_current(struct perf_event *event)
{
	struct lwfp_event *target_event;
	pid_t pid; 
	pid_t tid;

	pid = task_tgid_nr(current);
	tid = task_pid_nr(current);

	rcu_read_lock();

	hash_for_each_possible_rcu(events_table,
				   target_event,
				   node,
				   (unsigned long)event) {
		if (target_event->event == event &&
			target_event->value->t_tid == tid &&
			target_event->value->t_pid == pid &&
		    refcount_inc_not_zero(&target_event->refs)) {
			rcu_read_unlock();
			return target_event;
		}
	}

	rcu_read_unlock();

	return NULL;
}

static struct lwfp_event *
search_for_lwfp(struct perf_event *event)
{
	struct lwfp_event *target_event;

	rcu_read_lock();

	hash_for_each_possible_rcu(events_table,
				   target_event,
				   node,
				   (unsigned long)event) {
		if (target_event->event == event &&
		    refcount_inc_not_zero(&target_event->refs)) {
			rcu_read_unlock();
			return target_event;
		}
	}

	rcu_read_unlock();

	return NULL;
}

static inline int
lwfp_match_extended(struct lwfp *lwfp,
		    struct pt_regs *regs)
{
	int ret;
	ret = lwfp_match_regs_attr(lwfp ? lwfp->attr : NULL,
				    regs);
	//trace_printk("return value: %d matching extended for rip %lx, rbx %lx",ret, regs->ip, regs->bx);
	return ret;
}

int lwfp_report_extended_event(struct pt_regs *regs, u64 *flags)
{
	struct process_node *proc;
	struct thread_node *thread;
	struct lwfp *lwfp;
	struct pt_regs original_regs;
	unsigned long irq_flags;
	u64 combined_flags = 0;
	int ret = -ENOENT;

	if (!flags)
		return -EINVAL;

	*flags = 0;

	if (!regs)
		return -EINVAL;

	original_regs = *regs;

	proc = lwfp_get_process_node(task_tgid_nr(current));
	if (!proc)
		return -ENOENT;

	thread = lwfp_get_thread_node(proc, task_pid_nr(current));
	if (!thread)
		goto out_proc;

	rcu_read_lock();
	list_for_each_entry_rcu(lwfp, &thread->lwfp_list, node) {
		if (lwfp->type != LWFP_TYPE_EXTENDED ||
		    instruction_pointer(&original_regs) != lwfp->config1 ||
		    !lwfp_match_extended(lwfp, &original_regs))
			continue;

		combined_flags |= lwfp->attr->flags;

		local_irq_save(irq_flags);
		perf_bp_event(lwfp->event, regs);
		local_irq_restore(irq_flags);

		ret = 1;
	}
	rcu_read_unlock();

	*flags = combined_flags;
	thread_node_put(thread);
out_proc:
	process_node_put(proc);
	return ret;
}
EXPORT_SYMBOL_GPL(lwfp_report_extended_event);

static inline int
lwfp_match_vm(struct lwfp *lwfp,
	      struct pt_regs *regs)
{
	return lwfp_match_regs_attr(lwfp ? lwfp->attr : NULL,
				    regs);
}

/*
 * SGX matching:
 *   1. regs->bx (host exception context) is the current TCS.
 *   2. Confirm the TCS belongs to this lwfp's enclave.
 *   3. Compute + validate the GPRSGX address (userspace, in-VMA).
 *   4. Read RIP first, then fetch only matched or explicitly requested
 *      registers, caching them in sgx_state.
 *   5. Rebuild a local pt_regs from the cached gprs_t.
 *   6. Run the generic attribute matcher against that local
 *      pt_regs; this handles the enclave-internal IP automatically
 *      via sgx_regs.ip.
 *
 * The host regs->ip (interruption IP) is never compared here.
 */
enum lwfp_sgx_reg_index {
	LWFP_SGX_REG_RAX,
	LWFP_SGX_REG_RCX,
	LWFP_SGX_REG_RDX,
	LWFP_SGX_REG_RBX,
	LWFP_SGX_REG_RSP,
	LWFP_SGX_REG_RBP,
	LWFP_SGX_REG_RSI,
	LWFP_SGX_REG_RDI,
	LWFP_SGX_REG_R8,
	LWFP_SGX_REG_R9,
	LWFP_SGX_REG_R10,
	LWFP_SGX_REG_R11,
	LWFP_SGX_REG_R12,
	LWFP_SGX_REG_R13,
	LWFP_SGX_REG_R14,
	LWFP_SGX_REG_R15,
	LWFP_SGX_REG_RFLAGS,
	LWFP_SGX_REG_RIP,
	LWFP_SGX_REG_FSBASE,
	LWFP_SGX_REG_GSBASE,
	LWFP_SGX_REG_COUNT,
};

struct lwfp_sgx_reg_desc {
	u16 offset;
	u8 index;
	u64 read_flag;
	u64 match_mask;
};

static const struct lwfp_sgx_reg_desc lwfp_sgx_reg_descs[] = {
	{ offsetof(gprs_t, rax), LWFP_SGX_REG_RAX, LWFP_FLAG_READ_RAX,
	  BIT_ULL(X86_REG_RAX) },
	{ offsetof(gprs_t, rcx), LWFP_SGX_REG_RCX, LWFP_FLAG_READ_RCX,
	  BIT_ULL(X86_REG_RCX) },
	{ offsetof(gprs_t, rdx), LWFP_SGX_REG_RDX, LWFP_FLAG_READ_RDX,
	  BIT_ULL(X86_REG_RDX) },
	{ offsetof(gprs_t, rbx), LWFP_SGX_REG_RBX, LWFP_FLAG_READ_RBX,
	  BIT_ULL(X86_REG_RBX) },
	{ offsetof(gprs_t, rsp), LWFP_SGX_REG_RSP, LWFP_FLAG_READ_RSP,
	  BIT_ULL(X86_REG_RSP) },
	{ offsetof(gprs_t, rbp), LWFP_SGX_REG_RBP, LWFP_FLAG_READ_RBP,
	  BIT_ULL(X86_REG_RBP) },
	{ offsetof(gprs_t, rsi), LWFP_SGX_REG_RSI, LWFP_FLAG_READ_RSI,
	  BIT_ULL(X86_REG_RSI) },
	{ offsetof(gprs_t, rdi), LWFP_SGX_REG_RDI, LWFP_FLAG_READ_RDI,
	  BIT_ULL(X86_REG_RDI) },
	{ offsetof(gprs_t, r8), LWFP_SGX_REG_R8, LWFP_FLAG_READ_R8,
	  BIT_ULL(X86_REG_R8) },
	{ offsetof(gprs_t, r9), LWFP_SGX_REG_R9, LWFP_FLAG_READ_R9,
	  BIT_ULL(X86_REG_R9) },
	{ offsetof(gprs_t, r10), LWFP_SGX_REG_R10, LWFP_FLAG_READ_R10,
	  BIT_ULL(X86_REG_R10) },
	{ offsetof(gprs_t, r11), LWFP_SGX_REG_R11, LWFP_FLAG_READ_R11,
	  BIT_ULL(X86_REG_R11) },
	{ offsetof(gprs_t, r12), LWFP_SGX_REG_R12, LWFP_FLAG_READ_R12,
	  BIT_ULL(X86_REG_R12) },
	{ offsetof(gprs_t, r13), LWFP_SGX_REG_R13, LWFP_FLAG_READ_R13,
	  BIT_ULL(X86_REG_R13) },
	{ offsetof(gprs_t, r14), LWFP_SGX_REG_R14, LWFP_FLAG_READ_R14,
	  BIT_ULL(X86_REG_R14) },
	{ offsetof(gprs_t, r15), LWFP_SGX_REG_R15, LWFP_FLAG_READ_R15,
	  BIT_ULL(X86_REG_R15) },
	{ offsetof(gprs_t, rflags), LWFP_SGX_REG_RFLAGS,
	  LWFP_FLAG_READ_RFLAGS, 0 },
	{ offsetof(gprs_t, rip), LWFP_SGX_REG_RIP, 0, 0 },
	{ offsetof(gprs_t, fsbase), LWFP_SGX_REG_FSBASE,
	  LWFP_FLAG_READ_FSBASE, 0 },
	{ offsetof(gprs_t, gsbase), LWFP_SGX_REG_GSBASE,
	  LWFP_FLAG_READ_GSBASE, 0 },
};

static u32 lwfp_sgx_required_regs(const struct perf_lwfp_attr *attr)
{
	u32 required = BIT(LWFP_SGX_REG_RIP);
	unsigned int i;

	if (attr->flags & LWFP_FLAG_SINGLE_STEP)
		required |= BIT(LWFP_SGX_REG_RFLAGS);

	for (i = 0; i < ARRAY_SIZE(lwfp_sgx_reg_descs); i++) {
		const struct lwfp_sgx_reg_desc *desc = &lwfp_sgx_reg_descs[i];

		if ((attr->flags & desc->read_flag) ||
		    (attr->match & desc->match_mask))
			required |= BIT(desc->index);
	}

	return required;
}

static int lwfp_sgx_read_regs(struct task_struct *task,
			      struct lwfp_sgx_match_state *state,
			      const struct perf_lwfp_attr *attr,
			      u32 required)
{
	unsigned int i = 0;
	int ret;

	while (i < ARRAY_SIZE(lwfp_sgx_reg_descs)) {
		const struct lwfp_sgx_reg_desc *desc = &lwfp_sgx_reg_descs[i];
		unsigned int start, end, j;
		unsigned long offset;
		size_t len;

		if (!(required & BIT(desc->index)) ||
		    (state->loaded_regs & BIT(desc->index))) {
			i++;
			continue;
		}

		start = i;
		end = i + 1;
		while (end < ARRAY_SIZE(lwfp_sgx_reg_descs)) {
			const struct lwfp_sgx_reg_desc *prev =
				&lwfp_sgx_reg_descs[end - 1];
			const struct lwfp_sgx_reg_desc *next =
				&lwfp_sgx_reg_descs[end];

			if (!(required & BIT(next->index)) ||
			    (state->loaded_regs & BIT(next->index)) ||
			    next->offset != prev->offset + sizeof(u64))
				break;
			end++;
		}

		offset = lwfp_sgx_reg_descs[start].offset;
		len = lwfp_sgx_reg_descs[end - 1].offset + sizeof(u64) -
		      offset;
		ret = lwfp_sgx_access_enclave(task,
					      state->gprs_sgx_addr + offset,
					      (u8 *)&state->gprs + offset,
					      len, false);
		if (ret < 0)
			return ret;
		if (ret != (int)len)
			return -EFAULT;

		for (j = start; j < end; j++)
			state->loaded_regs |=
				BIT(lwfp_sgx_reg_descs[j].index);
		i = end;
	}

	return 0;
}

static int
lwfp_match_sgx(struct lwfp *lwfp,
	       struct task_struct *task,
	       struct pt_regs *regs,
	       struct lwfp_sgx_match_state *state)
{
	u64 tcs_addr;
	u64 rip_addr;
	u32 required;
	size_t i;
	int ret;

	if (!lwfp || !lwfp->attr || !lwfp->sgx_attr ||
	    !task || !regs || !state)
		return -EINVAL;

	tcs_addr = regs->bx;
	if (!tcs_addr)
		return 0;

	//trace_printk("matching sgx\n");
	for (i = 0; i < lwfp->sgx_attr->tcs_count; i++) {
		if (lwfp->sgx_attr->tcs_bases[i] == tcs_addr)
			break;
	}

	if (i == lwfp->sgx_attr->tcs_count) {
		//trace_printk("sgx item not found\n");
		return 0;
	}

	if (!state->gprs_valid) {
		void *addr;
		//trace_printk("reading gprs\n");

		addr = lwfp_sgx_get_gprs_sgx_addr(
			task,
			lwfp->sgx_attr->enclave_base,
			tcs_addr,
			lwfp->sgx_attr->ssa_framesize);
		if (!addr) {
			return -EFAULT;
		}

		state->gprs_sgx_addr = (u64)(unsigned long)addr;
		/*lets compare the rip first*/
		rip_addr = ((u64)addr) + offsetof(struct gprs, rip);

		ret = lwfp_sgx_access_enclave(
				task,
				rip_addr,
				&state->gprs.rip,
				sizeof(u64),
				false);

		if (ret <= 0)
			return ret;
		state->loaded_regs |= BIT(LWFP_SGX_REG_RIP);
		state->gprs_valid = true;
	}

	if (state->gprs.rip != lwfp->attr->context0)
		return 0;

	required = lwfp_sgx_required_regs(lwfp->attr);
	ret = lwfp_sgx_read_regs(task, state, lwfp->attr, required);
	if (ret)
		return ret;

	memset(&state->regs, 0, sizeof(state->regs));

	if (required & BIT(LWFP_SGX_REG_RAX))
		state->regs.ax = state->gprs.rax;
	if (required & BIT(LWFP_SGX_REG_RBX))
		state->regs.bx = state->gprs.rbx;
	if (required & BIT(LWFP_SGX_REG_RCX))
		state->regs.cx = state->gprs.rcx;
	if (required & BIT(LWFP_SGX_REG_RDX))
		state->regs.dx = state->gprs.rdx;
	if (required & BIT(LWFP_SGX_REG_RSI))
		state->regs.si = state->gprs.rsi;
	if (required & BIT(LWFP_SGX_REG_RDI))
		state->regs.di = state->gprs.rdi;
	if (required & BIT(LWFP_SGX_REG_RBP))
		state->regs.bp = state->gprs.rbp;
	if (required & BIT(LWFP_SGX_REG_RSP))
		state->regs.sp = state->gprs.rsp;
	if (required & BIT(LWFP_SGX_REG_R8))
		state->regs.r8 = state->gprs.r8;
	if (required & BIT(LWFP_SGX_REG_R9))
		state->regs.r9 = state->gprs.r9;
	if (required & BIT(LWFP_SGX_REG_R10))
		state->regs.r10 = state->gprs.r10;
	if (required & BIT(LWFP_SGX_REG_R11))
		state->regs.r11 = state->gprs.r11;
	if (required & BIT(LWFP_SGX_REG_R12))
		state->regs.r12 = state->gprs.r12;
	if (required & BIT(LWFP_SGX_REG_R13))
		state->regs.r13 = state->gprs.r13;
	if (required & BIT(LWFP_SGX_REG_R14))
		state->regs.r14 = state->gprs.r14;
	if (required & BIT(LWFP_SGX_REG_R15))
		state->regs.r15 = state->gprs.r15;
	if (required & BIT(LWFP_SGX_REG_RFLAGS))
		state->regs.flags = state->gprs.rflags;
	if (required & BIT(LWFP_SGX_REG_GSBASE))
		state->regs.cs = state->gprs.gsbase;
	if (required & BIT(LWFP_SGX_REG_FSBASE))
		state->regs.ss = state->gprs.fsbase;
	state->regs.ip = state->gprs.rip;

	return lwfp_match_regs_attr(lwfp->attr, &state->regs);
}

#if defined(CONFIG_KVM)

int lwfp_handle_kvm_exception_context(struct kvm_vcpu *vcpu,
				      struct pt_regs *regs,
				      int orig_ret)
{
	struct process_node *proc_item;
	struct thread_node *thread_item;
	struct lwfp *lwfp;
	pid_t pid;
	pid_t tid;
	int found = 0;
	int ret;
	unsigned long flags;

	if (orig_ret < 0 || !vcpu || !regs)
		return orig_ret;

	if ((vcpu->guest_debug &
	     (KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_USE_SW_BP)) !=
	    (KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_USE_SW_BP))
		return orig_ret;

	if (vcpu->run->exit_reason != KVM_EXIT_DEBUG)
		return orig_ret;

	pid = task_tgid_nr(current);
	tid = task_pid_nr(current);

	//trace_printk("KVM_EXIT_DEBUG pid: %d tid: %d\n", pid, tid);

	proc_item = lwfp_get_process_node(pid);
	if (!proc_item) {
	//	trace_printk("process item not found\n");
		return orig_ret;
	}

	thread_item = lwfp_get_thread_node(proc_item, tid);
	if (!thread_item) {
		//trace_printk("thread item not found\n");
		process_node_put(proc_item);
		return orig_ret;
	}
	//trace_printk("vcpu ip is 0x%lx\n", instruction_pointer(regs));

	rcu_read_lock();

	list_for_each_entry_rcu(lwfp,
				 &thread_item->lwfp_list,
				 node) {
		if (lwfp->type != LWFP_TYPE_VM)
			continue;
		//get the rip from kvm_regs
		if (instruction_pointer(regs) != lwfp->config1)
			continue;

		if (!lwfp_match_vm(lwfp, regs))
			continue;

		if (!refcount_inc_not_zero(&lwfp->refs))
			continue;

		found = 1;
		break;
	}

	rcu_read_unlock();

	thread_node_put(thread_item);
	process_node_put(proc_item);

	if (!found){
		//trace_printk("no matching probe found\n");
		return orig_ret;
	}

	//trace_printk("KVM: handling KVM_EXIT_DEBUG with perf_bp_event\n");
	local_irq_save(flags);
	perf_bp_event(lwfp->event, regs);
	local_irq_restore(flags);
	//trace_printk("KVM: done with perf_bp_event\n");
	ret = lwfp_kvm_handle_flags(lwfp, vcpu, regs);
	//trace_printk("KVM: done handling flags\n");

	lwfp_put(lwfp);
	(void)ret;
	return 1;
}

#endif /* CONFIG_KVM */

#if defined(CONFIG_X86_64) && defined(CONFIG_KVM)
extern unsigned long kvm_get_rflags(struct kvm_vcpu *vcpu);

static void
lwfp_x86_get_regs_from_vcpu(struct kvm_vcpu *vcpu,
			    struct pt_regs *regs)
{
	struct kvm_segment kvm_cs, kvm_ss;

	if (!vcpu || !regs)
		return;

    regs->ax  = vcpu->arch.regs[VCPU_REGS_RAX];
    regs->bx  = vcpu->arch.regs[VCPU_REGS_RBX];
    regs->cx  = vcpu->arch.regs[VCPU_REGS_RCX];
    regs->dx  = vcpu->arch.regs[VCPU_REGS_RDX];
    regs->si  = vcpu->arch.regs[VCPU_REGS_RSI];
    regs->di  = vcpu->arch.regs[VCPU_REGS_RDI];
    regs->bp  = vcpu->arch.regs[VCPU_REGS_RBP];
    regs->sp  = vcpu->arch.regs[VCPU_REGS_RSP];
    regs->r8  = vcpu->arch.regs[VCPU_REGS_R8];
    regs->r9  = vcpu->arch.regs[VCPU_REGS_R9];
    regs->r10 = vcpu->arch.regs[VCPU_REGS_R10];
    regs->r11 = vcpu->arch.regs[VCPU_REGS_R11];
    regs->r12 = vcpu->arch.regs[VCPU_REGS_R12];
    regs->r13 = vcpu->arch.regs[VCPU_REGS_R13];
    regs->r14 = vcpu->arch.regs[VCPU_REGS_R14];
    regs->r15 = vcpu->arch.regs[VCPU_REGS_R15];
    regs->ip  = vcpu->arch.regs[VCPU_REGS_RIP];
    regs->flags = kvm_get_rflags(vcpu);
    static_call(kvm_x86_get_segment)(vcpu, &kvm_cs, VCPU_SREG_CS);
    static_call(kvm_x86_get_segment)(vcpu, &kvm_ss, VCPU_SREG_SS);
    regs->cs = kvm_cs.selector;
    regs->ss = kvm_ss.selector;
    regs->orig_ax = regs->ax;
}

static int
lwfp_x86_handle_kvm_nmi(struct kvm_vcpu *vcpu)
{
	struct pt_regs regs;
	int orig_ret;

	if (!vcpu)
		return 0;

	orig_ret = ((lwfp_kvm_nmi_handler_t)
		    atomic_long_read(&kvm_handle_exception_nmi))(vcpu);

	lwfp_x86_get_regs_from_vcpu(vcpu, &regs);

	return lwfp_handle_kvm_exception_context(vcpu, &regs, orig_ret);
}

#endif /* CONFIG_X86_64 && CONFIG_KVM */

#if defined(CONFIG_ARM64) && defined(CONFIG_KVM)

static void
lwfp_arm64_get_regs_from_vcpu(struct kvm_vcpu *vcpu,
			      struct pt_regs *regs)
{
	struct kvm_regs *guest_regs;
	unsigned int i;

	guest_regs = vcpu_gp_regs(vcpu);

	for (i = 0; i < ARRAY_SIZE(guest_regs->regs); i++)
		regs->regs[i] = guest_regs->regs[i];

	regs->sp = guest_regs->sp;
	regs->pc = guest_regs->pc;
	regs->pstate = guest_regs->pstate;
}

static int
lwfp_arm64_handle_kvm_nmi(struct kvm_vcpu *vcpu)
{
	struct pt_regs regs;
	int orig_ret;

	if (!vcpu)
		return 0;

	orig_ret = ((lwfp_kvm_nmi_handler_t)
		    atomic_long_read(&kvm_handle_exception_nmi))(vcpu);

	lwfp_arm64_get_regs_from_vcpu(vcpu, &regs);

	return lwfp_handle_kvm_exception_context(vcpu, &regs, orig_ret);
}

#endif /* CONFIG_ARM64 && CONFIG_KVM */

#if defined(CONFIG_KVM)

int lwfp_handle_kvm_exception_nmi(struct kvm_vcpu *vcpu)
{
#if defined(CONFIG_X86_64) && defined(CONFIG_KVM)
	return lwfp_x86_handle_kvm_nmi(vcpu);
#elif defined(CONFIG_ARM64) && defined(CONFIG_KVM)
	return lwfp_arm64_handle_kvm_nmi(vcpu);
#else
	return 1;
#endif
}

#endif /* CONFIG_KVM */

struct lwfp *
search_for_event(pid_t pid,
		 pid_t tid,
		 struct pt_regs *regs,
		 struct lwfp_sgx_match_state *sgx_state)
{
	struct process_node *proc_item;
	struct thread_node *thread_item;
	struct lwfp *lwfp;
	int found = 0;
	unsigned long irq_flags;

	if (!regs || !sgx_state)
		return NULL;

	proc_item = lwfp_get_process_node(pid);
	if (!proc_item) {
	//	trace_printk("process not found %d\n", pid);
		return NULL;
	}

	thread_item = lwfp_get_thread_node(proc_item, tid);
	if (!thread_item) {
		process_node_put(proc_item);
		//trace_printk("thread not found pid: %d tid %d rip:%lx bx: %lx\n", pid, tid, regs->ip, regs->bx);
		return NULL;
	}

	rcu_read_lock();

	//trace_printk("searching for event pid %d:tid %d , ip: %lx\n",pid,tid,regs->ip);
	list_for_each_entry_rcu(lwfp,
				&thread_item->lwfp_list,
				node) {
		switch (lwfp->type) {
		case LWFP_TYPE_NORMAL:
			if (instruction_pointer(regs) != lwfp->config1)
				continue;

			found = 1;
			break;

		case LWFP_TYPE_ENCLAVE:
#if defined(__x86_64__)
			if (lwfp->config2 == regs->bx)
				found = 1;
#endif
			break;

		case LWFP_TYPE_EXTENDED:
			if (instruction_pointer(regs) != lwfp->config1)
				continue;
			//trace_printk("lwfp matching type extended\n");

			found = lwfp_match_extended(lwfp, regs);
			break;

		case LWFP_TYPE_SGX:
//			//trace_printk("lwfp matching type sgx\n");
			if (instruction_pointer(regs) != lwfp->config1)
				continue;
			lwfp_check_irq_state("before SGX match save", true);
			local_irq_save(irq_flags);
			lwfp_check_irq_state("after SGX match save", true);
			local_irq_enable();
			lwfp_check_irq_state("before SGX match", false);
			found = lwfp_match_sgx(lwfp,
					       current,
					       regs,
					       sgx_state);
			lwfp_check_irq_state("after SGX match", false);
			lwfp_restore_irq_state(irq_flags);
			lwfp_check_irq_state("after SGX match restore",
					     irqs_disabled_flags(irq_flags));
			break;

		case LWFP_TYPE_VM:
			pr_err_ratelimited(
				"lwfp: unsupported LWFP_TYPE_VM in "
				"search_for_event(); VM breakpoints must "
				"be handled by the KVM exception/NMI path\n");
			found = -EINVAL;
			break;

		default:
			break;
		}

		if (found)
			break;
	}

	if (found > 0 && !refcount_inc_not_zero(&lwfp->refs))
		found = 0;
	//trace_printk("found lwfp of type %d\n", lwfp->type);

	rcu_read_unlock();

	thread_node_put(thread_item);
	process_node_put(proc_item);

	if (found <= 0)
		return NULL;

	return lwfp;
}

static void lwfp_event_destroy(struct perf_event *event)
{
	struct process_node *proc_item = NULL;
	struct thread_node *thread = NULL;
	struct lwfp_event *bp_event;
	struct lwfp *lwfp;
	pid_t pid;
	pid_t tid;

	while ( (bp_event = search_for_lwfp(event)) ) {
		if (!bp_event)
			break;
		//trace_printk("destroying event %p pid %d tid %d\n",bp_event, task_tgid_nr(current), task_pid_nr(current));
		lwfp = bp_event->value;
		if (!lwfp || !refcount_inc_not_zero(&lwfp->refs)) {
			lwfp_event_put(bp_event);
			continue;
		}
	
		pid = lwfp->t_pid;
		tid = lwfp->t_tid;
	
		spin_lock(&events_lock);
	
		if (!hlist_unhashed(&bp_event->node))
			hash_del_rcu(&bp_event->node);
	
		spin_unlock(&events_lock);
	
		lwfp_put(lwfp);
	
		proc_item = lwfp_get_process_node(pid);
		if (proc_item) {
			thread = lwfp_get_thread_node(proc_item, tid);
	
			if (thread) {
				remove_and_free_lwfp(thread, lwfp);
	
				spin_lock(&thread->lwfp_lock);
	
				if (list_empty(&thread->lwfp_list))
					remove_thread(proc_item, thread);
	
				spin_unlock(&thread->lwfp_lock);
	
				thread_node_put(thread);
			}
	
			if (unlink_empty_process(proc_item))
				process_node_put(proc_item);
	
			process_node_put(proc_item);
		}
	
		lwfp_put(lwfp);
	
		lwfp_event_put(bp_event);
		if (event->pmu_private) {
			kfree(event->pmu_private);
		}
	}
	return;
}

struct process_node *
get_process(pid_t pid) {
	struct process_node *proc_item;

	spin_lock(&lwfp_module_lock);
	hash_for_each_possible(lwfp_module, proc_item, node, pid) {
		if (proc_item->pid == pid) {
			refcount_inc(&proc_item->refcount);
			break;
		}
	}
	spin_unlock(&lwfp_module_lock);
	return proc_item;
}

static int 
add_lwfp_to_events_table(struct perf_event *event, struct lwfp_event *target_event, struct lwfp *lwfp)
{
	struct lwfp_event *existing_event;
	pid_t pid;
	pid_t tid;

	pid = task_tgid_nr(current);
	tid = task_pid_nr(current);

	if (!event || !target_event || !lwfp)
		return -EINVAL;

	spin_lock(&events_lock);

	hash_for_each_possible(events_table,
			       existing_event,
			       node,
			       (unsigned long)event) {
		if (existing_event->event == event &&
			existing_event->value->t_tid == tid &&
			existing_event->value->t_pid == pid) {
			spin_unlock(&events_lock);
			return -EEXIST;
		}
	}

	hash_add_rcu(events_table,
		     &target_event->node,
		     (unsigned long)event);
	refcount_inc(&lwfp->refs);//reference to lwfp containing target eventj

	spin_unlock(&events_lock);
	return 1;
}

static int lwfp_event_init(struct perf_event *event)
{
	struct process_node *proc_item = NULL;
	struct thread_node *thread = NULL;
	struct lwfp_event *target_event = NULL;
	struct lwfp *lwfp = NULL;
	bool process_created = false;
	bool thread_created = false;
	pid_t pid;
	pid_t tid;
	int ret = -EINVAL;

	//trace_printk("create new event parent: %p event: %p pmu:%p\n",
	//event->parent, event, event->pmu_private);
	if (event->attr.type != PERF_TYPE_LWFP)
		return -ENOENT;

	if (event->attr.exclude_kernel || event->attr.exclude_user)
		return -EINVAL;

	if (event->attr.bp_type != LWFP_TYPE_VM &&
	    event->attr.config1 >= TASK_SIZE)
		return -EINVAL;

	if ((event->attr.bp_type == LWFP_TYPE_VM ||
	     event->attr.bp_type == LWFP_TYPE_SGX ||
	     event->attr.bp_type == LWFP_TYPE_EXTENDED) &&
	    event->attr.config2 == 0)
		return -EINVAL;
//	trace_printk("create new event pid %d: tid %d\n",task_tgid_nr(current), task_pid_nr(current));
	if (event->hw.target) {
		pid = task_tgid_nr(event->hw.target);
		tid = task_pid_nr(event->hw.target);
	} else {
		pid = task_tgid_nr(current);
		tid = task_pid_nr(current);
	}

	//trace_printk("create new event for pid %d tid %d config1 %llx config2 %llx\n",
	//		pid ,tid, event->attr.config1, event->attr.config2);


	proc_item = get_process(pid);

	spin_lock(&lwfp_module_lock);

	if (!proc_item) {
		proc_item = add_new_process(pid);
		if (proc_item) process_created = true;
	}

	spin_unlock(&lwfp_module_lock);

	if (!proc_item)
		return -ENOMEM;

	spin_lock(&proc_item->thread_lock);

	hash_for_each_possible(proc_item->thread_hashtable,
			       thread,
			       node,
			       tid) {
		if (thread->tid == tid) {
			refcount_inc(&thread->refcount);
			break;
		}
	}

	if (!thread) {
		thread = add_new_thread(proc_item, tid);
		if (thread) thread_created = true;
	}

	spin_unlock(&proc_item->thread_lock);

	if (!thread)
		goto process_cleanup;

	lwfp = add_new_lwfp(event);
	if (!lwfp) {
		//trace_printk("failed to add new lwfp\n");
		goto thread_cleanup;
	} //else {
	//	trace_printk("added pid %d, tid %d, ip: %llx, type %d\n",
//				pid, tid, event->attr.config1, event->attr.bp_type);
//	}
//HERE WE ARE TO FIX THIS ISSUE!
	add_event_to_thread(lwfp, thread);//add event to thread --> do this in add

	target_event = create_lwfp_event(event, lwfp);
	if (!target_event)
		goto lwfp_cleanup;

	ret = add_lwfp_to_events_table(event, target_event, lwfp);
	if (ret < 0) goto event_cleanup;

	thread_node_put(thread);
	process_node_put(proc_item);

	event->destroy = lwfp_event_destroy;
	//trace_printk("successfully create a new lwfp event\n");

	return 0;

event_cleanup:
	lwfp_event_put(target_event);

lwfp_cleanup:
	remove_and_free_lwfp(thread, lwfp);

thread_cleanup:
	if (thread_created)
		remove_thread(proc_item, thread);

	thread_node_put(thread);

process_cleanup:
	process_node_put(proc_item);

	if (process_created)
		remove_process(pid);
	//trace_printk("final return value is %ld\n",ret);
	return ret;
}

static int lwfp_add(struct perf_event *event, int flags)
{
	struct lwfp_event *lwfp_event;
	struct lwfp *lwfp;
	struct process_node *proc;
	struct thread_node *thread;
	pid_t pid;
	pid_t tid;
	int ret;

	pid = task_tgid_nr(current);
	tid = task_pid_nr(current);

	//trace_printk("add event %p pid: %d tid: %d\n", event, pid, tid);

	lwfp_event = search_for_lwfp_current(event);
	if (lwfp_event && lwfp_event->added) {
		ret = 0;
		goto lwfp_add_end;
	}

	if (lwfp_event) {
		lwfp_event->added = 1;
		lwfp_event_put(lwfp_event);
		return 0;
	}

	proc = lwfp_get_process_node(pid);
	if (!proc) {
		ret = -ENOENT;
		goto no_proc_node;
	}

	thread =  lwfp_get_thread_node(proc, tid);
	
	if(!thread) /*add thread*/
		thread = add_new_thread(proc, tid); 

	if (!thread) {
		ret = -ENOMEM;
		goto thread_fail;
	}
	if (!lwfp_event) {
		lwfp = add_new_lwfp(event);
		ret = -ENOMEM;
		if(!lwfp) goto lwfp_fail;
		lwfp_event = create_lwfp_event(event, lwfp);
		add_lwfp_to_events_table(event, lwfp_event, lwfp);
	}
	
	add_event_to_thread(lwfp, thread);

	process_node_put(proc);
	thread_node_put(thread);
	return 0;
lwfp_fail:
	thread_node_put(thread);
thread_fail:
	process_node_put(proc);
no_proc_node:
	lwfp_event_put(lwfp_event);
lwfp_add_end:
	return ret;
}

static void lwfp_del(struct perf_event *event,
		     int flags)
{
	pid_t pid;
	pid_t tid;

	pid = task_tgid_nr(current);
	tid = task_pid_nr(current);

	//trace_printk("delete event %p pid: %d tid: %d\n", event, pid, tid);
}

static void lwfp_start(struct perf_event *event,
		       int flags)
{
	event->hw.state = 0;
}

static void lwfp_stop(struct perf_event *event,
		      int flags)
{
	event->hw.state = PERF_HES_STOPPED;
}

static void lwfp_pmu_read(struct perf_event *event)
{
}

static struct pmu perf_lwfp = {
	.task_ctx_nr = perf_sw_context,
	.event_init = lwfp_event_init,
	.add = lwfp_add,
	.del = lwfp_del,
	.start = lwfp_start,
	.stop = lwfp_stop,
	.read = lwfp_pmu_read,
};

#if defined(CONFIG_KVM)

static void lwfp_restore_kvm_exception_nmi(void)
{
	void *current_handler;

	current_handler = kvm_switch_handle_exception_nmi(
		kvm_original_handle_exception_nmi);

	WARN_ON_ONCE(current_handler !=
		     (void *)lwfp_handle_kvm_exception_nmi);

	atomic_long_set(&kvm_handle_exception_nmi,
			(long)lwfp_default_kvm_handle_exception_nmi);
}

#endif /* CONFIG_KVM */

int __init init_lwfp(void)
{
	int ret;

#if defined(CONFIG_KVM)
void *old_handler;
#endif

	hash_init(lwfp_module);
	spin_lock_init(&lwfp_module_lock);

	hash_init(events_table);
	spin_lock_init(&events_lock);

	ret = perf_pmu_register(&perf_lwfp,
				"lwfp_breakpoint",
				PERF_TYPE_LWFP);
	if (ret)
		return ret;

#if defined(CONFIG_KVM)
	old_handler = kvm_switch_handle_exception_nmi(
		(void *)lwfp_handle_kvm_exception_nmi);

	kvm_original_handle_exception_nmi = old_handler;

	if (old_handler)
		atomic_long_set(&kvm_handle_exception_nmi,
				(long)old_handler);
#endif

	ret = register_die_notifier(&lwfp_exceptions_nb);
	if (ret) {
#if defined(CONFIG_KVM)
		lwfp_restore_kvm_exception_nmi();
#endif
		perf_pmu_unregister(&perf_lwfp);
	}

	return ret;
}

void __exit exit_lwfp(void)
{
	unregister_die_notifier(&lwfp_exceptions_nb);

#if defined(CONFIG_KVM)
	lwfp_restore_kvm_exception_nmi();
#endif

	perf_pmu_unregister(&perf_lwfp);
}

void unregister_lwfp(struct perf_event *event)
{
	if (event)
		perf_event_release_kernel(event);
}
EXPORT_SYMBOL_GPL(unregister_lwfp);
