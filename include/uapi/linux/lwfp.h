/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_LWFP_H
#define _UAPI_LINUX_LWFP_H

#define PERF_LWFP_MATCH_REG       BIT(0)
#define PERF_LWFP_KERNEL_SPACE    BIT(1)
#define PERF_LWFP_USER_SPACE      BIT(2)
#define PERF_LWFP_MATCH_FLAGS     BIT(3)
#define PERF_LWFP_MATCH_ENCLAVE   BIT(4)

#define LWFP_X86_64_REG_MAX 16
#define LWFP_ARM64_REG_MAX  32

#if defined(__x86_64__)
#define MAX_REGISTER_MATCH_COUNT LWFP_X86_64_REG_MAX

enum x86_64_reg_idx {
	X86_REG_RAX = 0,
	X86_REG_RBX,
	X86_REG_RCX,
	X86_REG_RDX,
	X86_REG_RSI,
	X86_REG_RDI,
	X86_REG_RBP,
	X86_REG_RSP,
	X86_REG_R8,
	X86_REG_R9,
	X86_REG_R10,
	X86_REG_R11,
	X86_REG_R12,
	X86_REG_R13,
	X86_REG_R14,
	X86_REG_R15,
};

#elif defined(__aarch64__)
#define MAX_REGISTER_MATCH_COUNT ARM64_REG_MAX

enum arm64_reg_idx {
	ARM64_REG_X0 = 0,
	ARM64_REG_X1, ARM64_REG_X2, ARM64_REG_X3, ARM64_REG_X4,
	ARM64_REG_X5, ARM64_REG_X6, ARM64_REG_X7, ARM64_REG_X8,
	ARM64_REG_X9, ARM64_REG_X10, ARM64_REG_X11, ARM64_REG_X12,
	ARM64_REG_X13, ARM64_REG_X14, ARM64_REG_X15, ARM64_REG_X16,
	ARM64_REG_X17, ARM64_REG_X18, ARM64_REG_X19, ARM64_REG_X20,
	ARM64_REG_X21, ARM64_REG_X22, ARM64_REG_X23, ARM64_REG_X24,
	ARM64_REG_X25, ARM64_REG_X26, ARM64_REG_X27, ARM64_REG_X28,
	ARM64_REG_X29, /* Frame Pointer */
	ARM64_REG_X30, /* Link Register */
	ARM64_REG_SP,  /* Stack Pointer */
	ARM64_REG_MAX
};

#else
#define MAX_REGISTER_MATCH_COUNT 32 /* Architecture-agnostic maximum fallback */
#endif

#define LWFP_FLAG_IP_INC		(1ULL << 0)
#define LWFP_FLAG_SINGLE_STEP	(1ULL << 1)
#define LWFP_FLAG_GSREG 		(1ULL << 2)
#define LWFP_FLAG_FSREG   		(1ULL << 3)

/*
 * SGX register-read flags occupy the upper half of perf_lwfp_attr.flags.
 * READ_FULL selects all listed registers, excluding URSP, URBP, EXITINFO,
 * reserved bytes and AEX-notify. FSBASE/GSBASE are forwarded in synthetic
 * pt_regs.ss/cs, respectively. Read flags fetch registers for BPF without
 * matching them. A register in perf_lwfp_attr.match is fetched and compared
 * with perf_lwfp_attr.regs, regardless of its read flag.
 */
#define LWFP_FLAG_READ_RAX		(1ULL << 32)
#define LWFP_FLAG_READ_RBX		(1ULL << 33)
#define LWFP_FLAG_READ_RCX		(1ULL << 34)
#define LWFP_FLAG_READ_RDX		(1ULL << 35)
#define LWFP_FLAG_READ_RSI		(1ULL << 36)
#define LWFP_FLAG_READ_RDI		(1ULL << 37)
#define LWFP_FLAG_READ_RBP		(1ULL << 38)
#define LWFP_FLAG_READ_RSP		(1ULL << 39)
#define LWFP_FLAG_READ_R8		(1ULL << 40)
#define LWFP_FLAG_READ_R9		(1ULL << 41)
#define LWFP_FLAG_READ_R10		(1ULL << 42)
#define LWFP_FLAG_READ_R11		(1ULL << 43)
#define LWFP_FLAG_READ_R12		(1ULL << 44)
#define LWFP_FLAG_READ_R13		(1ULL << 45)
#define LWFP_FLAG_READ_R14		(1ULL << 46)
#define LWFP_FLAG_READ_R15		(1ULL << 47)
#define LWFP_FLAG_READ_RFLAGS		(1ULL << 48)
#define LWFP_FLAG_READ_GSBASE		(1ULL << 49)
#define LWFP_FLAG_READ_FSBASE		(1ULL << 50)
#define LWFP_FLAG_READ_FULL		(LWFP_FLAG_READ_RAX | \
					 LWFP_FLAG_READ_RBX | \
					 LWFP_FLAG_READ_RCX | \
					 LWFP_FLAG_READ_RDX | \
					 LWFP_FLAG_READ_RSI | \
					 LWFP_FLAG_READ_RDI | \
					 LWFP_FLAG_READ_RBP | \
					 LWFP_FLAG_READ_RSP | \
					 LWFP_FLAG_READ_R8 | \
					 LWFP_FLAG_READ_R9 | \
					 LWFP_FLAG_READ_R10 | \
					 LWFP_FLAG_READ_R11 | \
					 LWFP_FLAG_READ_R12 | \
					 LWFP_FLAG_READ_R13 | \
					 LWFP_FLAG_READ_R14 | \
					 LWFP_FLAG_READ_R15 | \
					 LWFP_FLAG_READ_RFLAGS | \
					 LWFP_FLAG_READ_GSBASE | \
					 LWFP_FLAG_READ_FSBASE)

/*TODO: compile guards*/
extern int init_lwfp(void);

struct perf_sgx_attr {
	__u64 enclave_base;
	__u64 ssa_framesize;
	__u32 tcs_count;
	__u32 reserved;
	__u64 tcs_bases[64];
};

enum lwfp_type {
	LWFP_TYPE_NORMAL   = 0,
	LWFP_TYPE_ENCLAVE  = 1, /*match only RIP && RBX*/
	LWFP_TYPE_EXTENDED = 2,
	LWFP_TYPE_SGX 	   = 3, /*match only RIP, internal SGX registers */
	LWFP_TYPE_VM       = 4,
};

struct perf_lwfp_attr {
	uint64_t context0;
	uint64_t context1;
	uint64_t flags;
	uint64_t match;
	uint64_t regs[MAX_REGISTER_MATCH_COUNT];
};


#endif /* _UAPI_LINUX_LWFP_H */
