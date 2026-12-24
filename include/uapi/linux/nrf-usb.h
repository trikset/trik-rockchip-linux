/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * nRF52833 USB driver ABI (CyberTech Labs)
 * Copyright (C) 2026 CyberTech Labs Ltd.
 *
 * VID 0x2FE9 / PID 0x0100 USB peripheral module.
 *
 * The module exposes a char device /dev/nrfN with:
 *   - POLLIN  + NRF_IO_READ_BATCH   — telemetry frames;
 *   - POLLPRI + NRF_IO_READ_REPLIES — command replies;
 *   - write()          — one command via the interrupt OUT endpoint;
 *   - ioctl()          — one-shot bulk and vendor control transfers.
 *
 * This header is the single source of truth for the user/kernel ABI.
 * It may be included both by the kernel driver and by userspace
 * applications (it is installed to /usr/include/linux/ by
 * "make headers_install").
 */

#ifndef _LINUX_NRF_USB_H
#define _LINUX_NRF_USB_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define NRF_VID			0x2fe9
#define NRF_PID			0x0100

#define NRF_IOCTL_BASE		0xFE

/* Maximum size, in bytes, of a received frame. */
#define NRF_TELEMETRY_SIZE	128

/*
 * Synchronous vendor control transfer (host → device, with optional
 * response). The 'data' buffer holds 'wLength' bytes on the way out and
 * is filled with the device response ('wLength' bytes) on the way back.
 */
struct nrf_ctrl {
	__u8	bRequest;
	__u8	bmRequestType;
	__u16	wValue;
	__u16	wIndex;
	__u16	wLength;
	__s32	timeout;
	__u8	data[256];
};

/* One-shot bulk OUT transfer (host → device). */
struct nrf_bulk {
	void	*data;
	__u16	length;
};

#define NRF_BATCH_MAX_FRAMES	8

struct nrf_batch_frame {
	__u16 length;
	__u8 data[NRF_TELEMETRY_SIZE];
};

/*
 * Output only: wait for one frame, then drain up to eight available frames.
 * Returns 0 on success and writes only frames[0..count-1]. O_NONBLOCK
 * returns EAGAIN if empty. After disconnect, ENODEV means the queue is empty.
 * Telemetry drops the oldest frame on overflow. A full reply queue retains
 * pending replies and drops new ones until userspace drains the queue and
 * receives EOVERFLOW from NRF_IO_READ_REPLIES. POLLPRI also signals a pending
 * EOVERFLOW. Frames larger than NRF_TELEMETRY_SIZE are discarded whole.
 */
struct nrf_batch {
	__u16 count;
	__u16 reserved;
	struct nrf_batch_frame frames[NRF_BATCH_MAX_FRAMES];
};

#define NRF_IO_CTRL		_IOWR(NRF_IOCTL_BASE, 0, struct nrf_ctrl)
#define NRF_IO_BULK		_IOW(NRF_IOCTL_BASE, 1, struct nrf_bulk)
#define NRF_IO_READ_BATCH	_IOR(NRF_IOCTL_BASE, 2, struct nrf_batch)
#define NRF_IO_READ_REPLIES	_IOR(NRF_IOCTL_BASE, 3, struct nrf_batch)

#endif /* _LINUX_NRF_USB_H */
