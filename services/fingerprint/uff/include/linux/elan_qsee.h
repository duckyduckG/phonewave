/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Copyright (C) 2026 Aman <duckyduckg65@gmail.com>
 */
#ifndef _UAPI_LINUX_ELAN_QSEE_H
#define _UAPI_LINUX_ELAN_QSEE_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define ELAN_QSEE_MAX_DATA	0x2400
#define ELAN_QSEE_LISTENER_SIZE	20480

struct elan_qsee_cmd {
	__u32 cmd_id;
	__u32 data_len;
	__u32 param1;
	__u32 param2;
	__s32 status;
	__u32 reserved;
	__u8 data[ELAN_QSEE_MAX_DATA];
};

struct elan_qsee_irq {
	__u32 timeout_ms;
	__s32 pending;
};

struct elan_qsee_reset {
	__u32 pulse_low_ms;
	__u32 wait_high_ms;
};

struct elan_qsee_listener_hdr {
	__u32 id;
	__u32 size;
};

struct elan_qsee_listener_reply {
	__u32 id;
	__s32 status;
};

#define ELAN_QSEE_IOC_MAGIC	0xBC
#define ELAN_QSEE_IOC_CMD	_IOWR(ELAN_QSEE_IOC_MAGIC, 0x01, struct elan_qsee_cmd)
#define ELAN_QSEE_IOC_WAIT_IRQ	_IOWR(ELAN_QSEE_IOC_MAGIC, 0x02, struct elan_qsee_irq)
#define ELAN_QSEE_IOC_RESET	_IOW(ELAN_QSEE_IOC_MAGIC, 0x03, struct elan_qsee_reset)

#endif /* _UAPI_LINUX_ELAN_QSEE_H */
