// SPDX-License-Identifier: GPL-2.0
/*
 * nRF52833 USB driver — telemetry + commands
 *
 * Devices (CyberTech Labs):
 *   VID 0x2FE9  PID 0x0100
 *
 * The device exposes:
 *   ISO  IN  0x88  — isochronous telemetry stream
 *   INT  OUT 0x02  — low-latency command channel (write)
 *   BULK OUT       — bulk command channel (ioctl NRF_IO_BULK)
 *   BULK IN        — command replies, or telemetry on bulk-only firmware
 *
 * The kernel <-> userspace ABI (structs and ioctls) is defined in
 * <linux/nrf-usb.h> (include/uapi/linux/nrf-usb.h) — the same header is
 * shared with the userspace stack.
 *
 * Copyright (C) 2026 CyberTech Labs Ltd.
 */

#include <linux/device.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/usb.h>

#include <linux/nrf-usb.h> /* UAPI: structs, ioctls, constants */

/* USB iProduct string of the TRIK periphery firmware (runs the app). */
#define NRF_PRODUCT		"periphery-module"

#define NRF_MAX_PACKETS_PER_URB	64
#define NRF_MAX_POOL_SIZE	64
#define NRF_MAX_RINGBUF_DEPTH	256
#define NRF_IO_TIMEOUT		5000	/* ms, synchronizing transfers */
#define NRF_WIRE_HEADER_SIZE	6
#define NRF_WIRE_LENGTH_OFFSET	4
#define NRF_WIRE_TYPE_PERIPHERY	0x01
#define NRF_WIRE_TELEMETRY	0x09
#define NRF_WIRE_TELEMETRY_PREFIX	13	/* marker, timestamp, sequence */

/* Defaults, tunable via module parameters (taken at probe time). */
#define NRF_ISO_PACKETS_DEFAULT		4
#define NRF_POOL_SIZE_DEFAULT		4
#define NRF_RINGBUF_DEPTH_DEFAULT	8

static int nrf_packets_per_urb = NRF_ISO_PACKETS_DEFAULT;
module_param(nrf_packets_per_urb, int, 0644);
MODULE_PARM_DESC(nrf_packets_per_urb, "packets per ISO URB");

static int nrf_pool_size = NRF_POOL_SIZE_DEFAULT;
module_param(nrf_pool_size, int, 0644);
MODULE_PARM_DESC(nrf_pool_size, "size of the receive URB pool");

static int nrf_ringbuf_depth = NRF_RINGBUF_DEPTH_DEFAULT;
module_param(nrf_ringbuf_depth, int, 0644);
MODULE_PARM_DESC(nrf_ringbuf_depth, "depth of each receive queue (frames)");

static struct usb_driver nrf_driver;

struct nrf_rx_queue {
	struct nrf_batch_frame	*frames;
	unsigned int		head;
	unsigned int		tail;
	bool			overflow;
	wait_queue_head_t	wait;
};

/*
 * Per-device state.  The device owns the USB device/interface references;
 * every open file holds one extra reference (kref), so the structures stay
 * alive until the last handle is closed.
 */
struct nrf_device {
	struct usb_device	*udev;
	struct usb_interface	*interface;

	/* Pipes.  Zero means the endpoint was not present. */
	unsigned int		iso_pipe;
	unsigned int		int_pipe;
	unsigned int		bulk_in_pipe;
	unsigned int		bulk_out_pipe;

	unsigned int		iso_maxp;
	unsigned int		iso_interval;
	unsigned int		bulk_maxp;
	unsigned int		ringbuf_depth;

	/* ISO URB pool and one bulk IN URB, when present. */
	unsigned int		rx_pool_size;
	struct urb		**rx_pool;

	/* Bulk reassembly state, accessed only by the single bulk URB. */
	u8			bulk_frame[NRF_TELEMETRY_SIZE];
	unsigned int		bulk_used;
	unsigned int		bulk_size;

	/* Both queues and receive-side disconnect state share this lock. */
	spinlock_t		rx_lock;
	struct nrf_rx_queue	telemetry;
	struct nrf_rx_queue	replies;

	/*
	 * Serializes outgoing transfers (interrupt OUT used by write() and
	 * the bulk OUT used by the ioctl) against each other and against
	 * disconnect.
	 */
	struct mutex		io_mutex;
	bool			disconnected;
	struct kref		kref;
};

#define to_nrf_dev(d) container_of(d, struct nrf_device, kref)

static void nrf_kill_rx_pool(struct nrf_device *dev)
{
	unsigned int i;

	for (i = 0; i < dev->rx_pool_size; i++)
		usb_kill_urb(dev->rx_pool[i]);
}

static void nrf_delete(struct kref *kref)
{
	struct nrf_device *dev = to_nrf_dev(kref);
	unsigned int i;

	nrf_kill_rx_pool(dev);

	for (i = 0; i < dev->rx_pool_size; i++)
		usb_free_urb(dev->rx_pool[i]);

	kfree(dev->rx_pool);
	kfree(dev->telemetry.frames);
	kfree(dev->replies.frames);
	usb_put_intf(dev->interface);
	usb_put_dev(dev->udev);
	kfree(dev);
}

/* ------------------------------------------------------------------ */
/* Receive queues                                                     */
/* ------------------------------------------------------------------ */

static void nrf_queue_put_locked(struct nrf_device *dev, struct nrf_rx_queue *q,
				 const u8 *data, size_t len)
{
	unsigned int next = (q->head + 1) % dev->ringbuf_depth;
	struct nrf_batch_frame *frame = &q->frames[q->head];

	/* Deliver queued replies before reporting the gap and accepting new ones. */
	if (q->overflow)
		return;
	if (next == q->tail) {
		if (q == &dev->replies) {
			q->overflow = true;
			return;
		}
		q->tail = (q->tail + 1) % dev->ringbuf_depth;
	}
	memcpy(frame->data, data, len);
	frame->length = len;
	q->head = next;
}

static bool nrf_queue_ready_locked(const struct nrf_rx_queue *q)
{
	return q->head != q->tail || q->overflow;
}

static bool nrf_queue_ready(struct nrf_device *dev, struct nrf_rx_queue *q)
{
	unsigned long flags;
	bool ready;

	spin_lock_irqsave(&dev->rx_lock, flags);
	ready = dev->disconnected || nrf_queue_ready_locked(q);
	spin_unlock_irqrestore(&dev->rx_lock, flags);

	return ready;
}

/* Firmware streams telemetry on BULK only when it has no ISO endpoint. */
static bool nrf_bulk_is_telemetry(struct nrf_device *dev)
{
	const u8 *frame = dev->bulk_frame;

	return !dev->iso_pipe &&
	       dev->bulk_size >= NRF_WIRE_HEADER_SIZE + NRF_WIRE_TELEMETRY_PREFIX &&
	       frame[0] == NRF_WIRE_TYPE_PERIPHERY &&
	       !frame[1] && !frame[2] && !frame[3] &&
	       frame[NRF_WIRE_HEADER_SIZE] == NRF_WIRE_TELEMETRY;
}

/* Bulk URBs read one USB packet: a full-size packet can be the whole frame
 * or just its beginning. Use the wire length, not the URB boundary.
 */
static __poll_t nrf_bulk_receive_locked(struct nrf_device *dev, const u8 *buf,
					unsigned int len)
{
	unsigned int remaining = len;
	__poll_t ready = 0;

	while (remaining) {
		unsigned int target = dev->bulk_size ?: NRF_WIRE_HEADER_SIZE;
		unsigned int chunk = min(remaining, target - dev->bulk_used);

		if (target <= NRF_TELEMETRY_SIZE)
			memcpy(dev->bulk_frame + dev->bulk_used, buf, chunk);
		dev->bulk_used += chunk;
		buf += chunk;
		remaining -= chunk;

		if (dev->bulk_used != target)
			continue;
		if (!dev->bulk_size) {
			const u8 *length = dev->bulk_frame + NRF_WIRE_LENGTH_OFFSET;

			dev->bulk_size = NRF_WIRE_HEADER_SIZE + get_unaligned_le16(length);
		}
		if (dev->bulk_used != dev->bulk_size)
			continue;
		if (dev->bulk_size <= NRF_TELEMETRY_SIZE) {
			bool telemetry = nrf_bulk_is_telemetry(dev);
			struct nrf_rx_queue *q = telemetry ? &dev->telemetry : &dev->replies;

			nrf_queue_put_locked(dev, q, dev->bulk_frame, dev->bulk_size);
			ready |= telemetry ? EPOLLIN : EPOLLPRI;
		}
		dev->bulk_used = 0;
		dev->bulk_size = 0;
	}
	/* A short packet ends the device transfer. Discard incomplete frames. */
	if (len < dev->bulk_maxp) {
		dev->bulk_used = 0;
		dev->bulk_size = 0;
	}
	return ready;
}

/* ------------------------------------------------------------------ */
/* Receive path (ISO IN and bulk IN)                                  */
/* ------------------------------------------------------------------ */

static void nrf_rx_complete(struct urb *urb)
{
	struct nrf_device *dev = urb->context;
	const u8 *buf = urb->transfer_buffer;
	unsigned long flags;
	__poll_t ready = 0;
	int i, ret;

	/* Disconnect path kills all URBs; do not resubmit after that. */
	if (urb->status == -ENOENT || urb->status == -ECONNRESET ||
	    urb->status == -ESHUTDOWN)
		return;

	if (urb->status == 0) {
		spin_lock_irqsave(&dev->rx_lock, flags);
		if (usb_pipeisoc(urb->pipe)) {
			for (i = 0; i < urb->number_of_packets; i++) {
				const struct usb_iso_packet_descriptor *pkt =
					&urb->iso_frame_desc[i];

				if (pkt->status || !pkt->actual_length ||
				    pkt->actual_length > pkt->length ||
				    pkt->actual_length > NRF_TELEMETRY_SIZE)
					continue;
				nrf_queue_put_locked(dev, &dev->telemetry,
						     buf + pkt->offset, pkt->actual_length);
				ready = EPOLLIN;
			}
		} else {
			ready = nrf_bulk_receive_locked(dev, buf, urb->actual_length);
		}
		spin_unlock_irqrestore(&dev->rx_lock, flags);
	} else if (usb_pipebulk(urb->pipe)) {
		dev->bulk_used = 0;
		dev->bulk_size = 0;
	}

	if (urb->status == -EPIPE) {
		dev_warn_ratelimited(&dev->interface->dev, "IN endpoint stalled\n");
	} else {
		ret = usb_submit_urb(urb, GFP_ATOMIC);
		if (ret && ret != -EPERM && ret != -ENODEV)
			dev_warn_ratelimited(&dev->interface->dev,
					     "cannot resubmit IN URB: %d\n", ret);
	}
	if (ready & EPOLLIN)
		wake_up_interruptible_poll(&dev->telemetry.wait, EPOLLIN | EPOLLRDNORM);
	if (ready & EPOLLPRI)
		wake_up_interruptible_poll(&dev->replies.wait, EPOLLPRI);
}

static int nrf_submit_rx_pool(struct nrf_device *dev)
{
	unsigned int i;
	int ret;

	for (i = 0; i < dev->rx_pool_size; i++) {
		ret = usb_submit_urb(dev->rx_pool[i], GFP_KERNEL);
		if (ret)
			return ret;
	}

	return 0;
}

/* ------------------------------------------------------------------ */
/* Char device file operations                                        */
/* ------------------------------------------------------------------ */

static int nrf_open(struct inode *inode, struct file *file)
{
	struct usb_interface *interface;
	struct nrf_device *dev;

	interface = usb_find_interface(&nrf_driver, iminor(inode));
	if (!interface)
		return -ENODEV;

	dev = usb_get_intfdata(interface);
	if (!dev)
		return -ENODEV;

	if (usb_autopm_get_interface(interface))
		return -ENODEV;

	kref_get(&dev->kref);
	file->private_data = dev;
	return 0;
}

static int nrf_release(struct inode *inode, struct file *file)
{
	struct nrf_device *dev = file->private_data;

	if (!dev)
		return -ENODEV;

	usb_autopm_put_interface(dev->interface);
	kref_put(&dev->kref, nrf_delete);
	return 0;
}

static long nrf_read_batch(struct file *file, struct nrf_rx_queue *q, void __user *out)
{
	struct nrf_device *dev = file->private_data;
	struct nrf_batch batch = {};
	unsigned long flags;
	int ret;

	/* Drain queued frames before reporting disconnect. */
	for (;;) {
		bool disconnected;

		spin_lock_irqsave(&dev->rx_lock, flags);
		if (q->overflow && q->tail == q->head) {
			q->overflow = false;
			spin_unlock_irqrestore(&dev->rx_lock, flags);
			return -EOVERFLOW;
		}
		while (batch.count < ARRAY_SIZE(batch.frames) && q->tail != q->head) {
			struct nrf_batch_frame *frame = &batch.frames[batch.count++];
			const struct nrf_batch_frame *slot = &q->frames[q->tail];

			frame->length = slot->length;
			memcpy(frame->data, slot->data, frame->length);
			q->tail = (q->tail + 1) % dev->ringbuf_depth;
		}
		disconnected = dev->disconnected;
		spin_unlock_irqrestore(&dev->rx_lock, flags);
		if (batch.count)
			break;
		if (disconnected)
			return -ENODEV;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;

		ret = wait_event_interruptible(q->wait, nrf_queue_ready(dev, q));
		if (ret)
			return ret;
	}

	if (copy_to_user(out, &batch, offsetof(struct nrf_batch, frames) +
			 batch.count * sizeof(batch.frames[0])))
		return -EFAULT;
	return 0;
}

static __poll_t nrf_poll(struct file *file, struct poll_table_struct *wait)
{
	struct nrf_device *dev = file->private_data;
	__poll_t mask = EPOLLOUT | EPOLLWRNORM;
	unsigned long flags;

	if (!dev)
		return EPOLLERR;

	poll_wait(file, &dev->telemetry.wait, wait);
	poll_wait(file, &dev->replies.wait, wait);

	spin_lock_irqsave(&dev->rx_lock, flags);
	if (nrf_queue_ready_locked(&dev->telemetry))
		mask |= EPOLLIN | EPOLLRDNORM;
	if (nrf_queue_ready_locked(&dev->replies))
		mask |= EPOLLPRI;
	if (dev->disconnected)
		mask |= EPOLLERR | EPOLLHUP;
	spin_unlock_irqrestore(&dev->rx_lock, flags);

	return mask;
}

/* Send one frame over the interrupt OUT endpoint (used by write()). */
static int nrf_int_send(struct nrf_device *dev, const uint8_t __user *data, size_t len)
{
	void *buf;
	int ret;

	buf = memdup_user(data, len);
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	mutex_lock(&dev->io_mutex);

	if (dev->disconnected || !dev->int_pipe) {
		ret = -ENODEV;
		goto out;
	}

	ret = usb_interrupt_msg(dev->udev, dev->int_pipe,
				buf, len, NULL, NRF_IO_TIMEOUT);
out:
	mutex_unlock(&dev->io_mutex);
	kfree(buf);

	return ret;
}

/* Send one frame over the bulk OUT endpoint (used by ioctl NRF_IO_BULK). */
static int nrf_bulk_send(struct nrf_device *dev, const void __user *data, size_t len)
{
	void *buf;
	int ret;

	buf = memdup_user(data, len);
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	mutex_lock(&dev->io_mutex);

	if (dev->disconnected || !dev->bulk_out_pipe) {
		ret = -ENODEV;
		goto out;
	}

	ret = usb_bulk_msg(dev->udev, dev->bulk_out_pipe,
			   buf, len, NULL, NRF_IO_TIMEOUT);
out:
	mutex_unlock(&dev->io_mutex);
	kfree(buf);

	return ret;
}

static ssize_t nrf_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	struct nrf_device *dev = file->private_data;

	if (!dev || count == 0)
		return 0;

	if (nrf_int_send(dev, buf, count) < 0)
		return -EIO;

	return count;
}

static long nrf_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct nrf_device *dev = file->private_data;
	void __user *uarg = (void __user *)arg;
	int ret;

	if (!dev)
		return -ENODEV;

	switch (cmd) {
	case NRF_IO_READ_BATCH:
		return nrf_read_batch(file, &dev->telemetry, uarg);
	case NRF_IO_READ_REPLIES:
		return nrf_read_batch(file, &dev->replies, uarg);
	case NRF_IO_CTRL: {
		struct nrf_ctrl ctrl;
		void *buf = NULL;
		bool in;

		if (copy_from_user(&ctrl, uarg, sizeof(ctrl)))
			return -EFAULT;

		if (ctrl.wLength > sizeof(ctrl.data)) {
			ret = -EINVAL;
			break;
		}

		/*
		 * The control buffer must not live on the kernel stack: with
		 * CONFIG_VMAP_STACK the USB core refuses to DMA-map it and
		 * fails the transfer with -EAGAIN.  Use a DMA-safe kmalloc'd
		 * bounce buffer instead.
		 */
		in = ctrl.bmRequestType & USB_DIR_IN;
		if (ctrl.wLength) {
			buf = kmalloc(ctrl.wLength, GFP_KERNEL);
			if (!buf)
				return -ENOMEM;

			if (!in)
				memcpy(buf, ctrl.data, ctrl.wLength);
		}

		mutex_lock(&dev->io_mutex);

		if (dev->disconnected) {
			mutex_unlock(&dev->io_mutex);
			kfree(buf);
			return -ENODEV;
		}

		/*
		 * Control endpoint 0 is bidirectional; the pipe direction
		 * must match bmRequestType or usb_submit_urb() warns and the
		 * HCD gets a bogus control direction.
		 */
		ret = usb_control_msg(dev->udev,
				      (in && ctrl.wLength) ?
					usb_rcvctrlpipe(dev->udev, 0) :
					usb_sndctrlpipe(dev->udev, 0),
				      ctrl.bRequest, ctrl.bmRequestType,
				      ctrl.wValue, ctrl.wIndex,
				      buf, ctrl.wLength, ctrl.timeout);

		mutex_unlock(&dev->io_mutex);

		/*
		 * The transfer is bidirectional: hand the response buffer
		 * (and status) back to userspace.
		 */
		if (ret > 0 && in)
			memcpy(ctrl.data, buf, min_t(size_t, ret, sizeof(ctrl.data)));

		kfree(buf);

		if (copy_to_user(uarg, &ctrl, sizeof(ctrl)))
			ret = -EFAULT;

		break;
	}
	case NRF_IO_BULK: {
		struct nrf_bulk bulk;

		if (copy_from_user(&bulk, uarg, sizeof(bulk)))
			return -EFAULT;

		if (!bulk.length) {
			ret = 0;
			break;
		}

		ret = nrf_bulk_send(dev, bulk.data, bulk.length);
		break;
	}
	default:
		return -ENOTTY;
	}

	/* Positive values are byte counts — normalize them to zero. */
	return ret < 0 ? ret : 0;
}

static const struct file_operations nrf_fops = {
	.owner		= THIS_MODULE,
	.write		= nrf_write,
	.open		= nrf_open,
	.release	= nrf_release,
	.poll		= nrf_poll,
	.unlocked_ioctl	= nrf_ioctl,
	.llseek		= noop_llseek,
};

static struct usb_class_driver nrf_class = {
	.name		= "nrf%d",
	.fops		= &nrf_fops,
	.minor_base	= 0,	/* dynamic minor allocation */
};

/* ------------------------------------------------------------------ */
/* USB plumbing                                                       */
/* ------------------------------------------------------------------ */

static const struct usb_device_id nrf_id_table[] = {
	{ USB_DEVICE(NRF_VID, NRF_PID) },
	{ }
};
MODULE_DEVICE_TABLE(usb, nrf_id_table);

/* Finds endpoints and fills in the pipe fields. */
static int nrf_find_endpoints(struct nrf_device *dev)
{
	struct usb_interface *interface = dev->interface;
	struct usb_host_interface *alt = interface->cur_altsetting;
	struct usb_endpoint_descriptor *ep_iso_in = NULL;
	struct usb_endpoint_descriptor *ep_int_out = NULL;
	struct usb_endpoint_descriptor *ep_bulk_in = NULL;
	struct usb_endpoint_descriptor *ep_bulk_out = NULL;
	int i;

	for (i = 0; i < alt->desc.bNumEndpoints; i++) {
		struct usb_endpoint_descriptor *ep = &alt->endpoint[i].desc;

		if (usb_endpoint_is_isoc_in(ep))
			ep_iso_in = ep;
		else if (usb_endpoint_is_int_out(ep))
			ep_int_out = ep;
		else if (usb_endpoint_is_bulk_in(ep))
			ep_bulk_in = ep;
		else if (usb_endpoint_is_bulk_out(ep))
			ep_bulk_out = ep;
	}

	if (ep_iso_in) {
		dev->iso_pipe = usb_rcvisocpipe(dev->udev,
						ep_iso_in->bEndpointAddress);
		dev->iso_maxp = usb_endpoint_maxp(ep_iso_in);
		dev->iso_interval = 1U << (clamp_val(ep_iso_in->bInterval, 1, 16) - 1);
	}
	if (ep_bulk_in) {
		dev->bulk_in_pipe = usb_rcvbulkpipe(dev->udev,
						    ep_bulk_in->bEndpointAddress);
		dev->bulk_maxp = usb_endpoint_maxp(ep_bulk_in);
	}
	if (!dev->iso_pipe && !dev->bulk_in_pipe) {
		dev_err(&interface->dev,
			"no ISO IN or bulk IN telemetry endpoint found\n");
		return -ENODEV;
	}

	if (ep_int_out)
		dev->int_pipe = usb_sndintpipe(dev->udev,
					       ep_int_out->bEndpointAddress);
	if (ep_bulk_out)
		dev->bulk_out_pipe = usb_sndbulkpipe(dev->udev,
						     ep_bulk_out->bEndpointAddress);

	if (!dev->int_pipe && !dev->bulk_out_pipe) {
		dev_err(&interface->dev,
			"no interrupt OUT or bulk OUT command endpoint found\n");
		return -ENODEV;
	}

	return 0;
}

/* Allocate all URBs before submitting any. One bulk URB keeps the
 * per-endpoint reassembler in packet order.
 */
static int nrf_setup_rx_pool(struct nrf_device *dev)
{
	unsigned int iso_pkts = clamp(nrf_packets_per_urb, 1, NRF_MAX_PACKETS_PER_URB);
	unsigned int iso_urbs = dev->iso_pipe ? clamp(nrf_pool_size, 1, NRF_MAX_POOL_SIZE) : 0;
	unsigned int total = iso_urbs + !!dev->bulk_in_pipe;
	unsigned int i;

	dev->rx_pool = kcalloc(total, sizeof(*dev->rx_pool), GFP_KERNEL);
	if (!dev->rx_pool)
		return -ENOMEM;

	for (i = 0; i < total; i++) {
		bool iso = i < iso_urbs;
		unsigned int packets = iso ? iso_pkts : 0;
		unsigned int size = iso ? dev->iso_maxp * packets : dev->bulk_maxp;
		struct urb *urb;
		void *buf;
		unsigned int p;

		urb = usb_alloc_urb(packets, GFP_KERNEL);
		if (!urb)
			return -ENOMEM;
		dev->rx_pool[dev->rx_pool_size++] = urb;
		buf = kmalloc(size, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		usb_fill_bulk_urb(urb, dev->udev, iso ? dev->iso_pipe : dev->bulk_in_pipe,
				  buf, size, nrf_rx_complete, dev);
		urb->transfer_flags = URB_FREE_BUFFER;
		if (!iso)
			continue;

		urb->number_of_packets = packets;
		urb->transfer_flags |= URB_ISO_ASAP;
		urb->interval = dev->iso_interval;
		for (p = 0; p < packets; p++) {
			urb->iso_frame_desc[p].offset = p * dev->iso_maxp;
			urb->iso_frame_desc[p].length = dev->iso_maxp;
		}
	}

	return nrf_submit_rx_pool(dev);
}

static int nrf_probe(struct usb_interface *interface,
		     const struct usb_device_id *id)
{
	struct usb_device *udev = interface_to_usbdev(interface);
	struct nrf_device *dev;
	char product[64];
	int ret;

	/*
	 * Only claim the TRIK periphery app interface (iProduct
	 * "periphery-module", interface class 0xFF vendor).  The same chip
	 * can expose other USB functions that must stay with their own
	 * Linux drivers:
	 *   - BT HCI   (class 0xE0/01/01) -> btusb
	 *   - MCUboot  (CDC ACM 0x02/0x0a) -> cdc_acm
	 * Grabbing one of those interfaces would break it for the rightful
	 * driver (e.g. /dev/ttyACM* for firmware updates via
	 * /dev/nrf52833-bl).
	 */
	if (interface->cur_altsetting->desc.bInterfaceClass !=
							USB_CLASS_VENDOR_SPEC)
		return -ENODEV;
	if (usb_string(udev, udev->descriptor.iProduct,
		       product, sizeof(product)) < 0 ||
	    strcmp(product, NRF_PRODUCT) != 0)
		return -ENODEV;

	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;

	kref_init(&dev->kref);
	mutex_init(&dev->io_mutex);
	spin_lock_init(&dev->rx_lock);
	init_waitqueue_head(&dev->telemetry.wait);
	init_waitqueue_head(&dev->replies.wait);

	dev->udev = usb_get_dev(udev);
	dev->interface = usb_get_intf(interface);
	/* Reserve one extra slot to distinguish full from empty. */
	dev->ringbuf_depth = clamp(nrf_ringbuf_depth, 2, NRF_MAX_RINGBUF_DEPTH) + 1;

	dev->telemetry.frames = kmalloc_array(dev->ringbuf_depth,
					      sizeof(*dev->telemetry.frames), GFP_KERNEL);
	if (!dev->telemetry.frames) {
		ret = -ENOMEM;
		goto error;
	}

	dev->replies.frames = kmalloc_array(dev->ringbuf_depth,
					    sizeof(*dev->replies.frames), GFP_KERNEL);
	if (!dev->replies.frames) {
		ret = -ENOMEM;
		goto error;
	}

	ret = nrf_find_endpoints(dev);
	if (ret)
		goto error;

	ret = nrf_setup_rx_pool(dev);
	if (ret)
		goto error;

	usb_set_intfdata(interface, dev);
	ret = usb_register_dev(interface, &nrf_class);
	if (ret) {
		usb_set_intfdata(interface, NULL);
		dev_err(&interface->dev, "usb_register_dev failed: %d\n", ret);
		goto error;
	}

	dev_info(&interface->dev,
		 "nRF52833: telemetry via %s, commands via %s%s\n",
		 dev->iso_pipe && dev->bulk_in_pipe ? "ISO IN + bulk IN" :
		 dev->iso_pipe ? "ISO IN" : "bulk IN",
		 dev->int_pipe ? "interrupt OUT" : "bulk OUT",
		 dev->int_pipe && dev->bulk_out_pipe ? " + bulk OUT" : "");

	return 0;

error:
	kref_put(&dev->kref, nrf_delete);
	return ret;
}

static void nrf_disconnect(struct usb_interface *interface)
{
	struct nrf_device *dev = usb_get_intfdata(interface);
	unsigned long flags;

	usb_deregister_dev(interface, &nrf_class);
	usb_set_intfdata(interface, NULL);

	if (!dev)
		return;

	dev_info(&interface->dev, "nRF52833 disconnected\n");

	mutex_lock(&dev->io_mutex);
	/* Stop frame producers before readers can observe end of stream. */
	nrf_kill_rx_pool(dev);
	spin_lock_irqsave(&dev->rx_lock, flags);
	dev->disconnected = true;
	spin_unlock_irqrestore(&dev->rx_lock, flags);
	mutex_unlock(&dev->io_mutex);

	wake_up_interruptible(&dev->telemetry.wait);
	wake_up_interruptible(&dev->replies.wait);
	kref_put(&dev->kref, nrf_delete);
}

static struct usb_driver nrf_driver = {
	.name			= "nrf-usb",
	.probe			= nrf_probe,
	.disconnect		= nrf_disconnect,
	.id_table		= nrf_id_table,
	.supports_autosuspend	= 1,
};
module_usb_driver(nrf_driver);

MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("nRF52833 USB driver — telemetry in + command out");
MODULE_AUTHOR("CyberTech Labs Ltd.");
