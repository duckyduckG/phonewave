/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Copyright (C) 2026 Aman <duckyduckg65@gmail.com>
 *
 * UFW1/UFF1 userspace worker for Elan capacitive SPI fingerprint sensors
 * backed by a Qualcomm QSEECOM trusted application (/dev/elan_qsee).
 *
 * The kernel driver loads the signed TA, answers QSEE TIME (0x0b), and
 * exposes /dev/elan_qsee (commands, reset, IRQ wait) and
 * /dev/elan_qsee_listener (POSIX FS 0x0a + GPFS 0x7000 callbacks).
 * Template storage is confined under /var/lib/phonewave-fingerprint/elan/.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/elan_qsee.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define ELAN_QSEE_DEVICE	"/dev/elan_qsee"
#define ELAN_LISTENER_DEVICE	"/dev/elan_qsee_listener"

#define ELAN_DB_DIR		"/var/lib/phonewave-fingerprint/elan"
#define ELAN_POSIX_DIR		ELAN_DB_DIR "/posix"
#define ELAN_SFS_DIR		ELAN_DB_DIR "/sfs"
#define ELAN_RUNTIME		"/run/phonewave-fingerprint"
#define ELAN_SOCKET		ELAN_RUNTIME "/worker.sock"

#define ELAN_FS_ID		0x0au
#define ELAN_GPFS_ID		0x7000u
#define ELAN_TIME_ID		0x0bu
#define ELAN_FS_HANDLES		16
#define ELAN_NAME_MAX		256
#define ELAN_GPFS_FILE_MAX	(4u * 1024u * 1024u)
#define ELAN_MAX_SLOTS		10u

/* Elan QSEE TA command opcodes */
#define ELAN_CMD_INIT			0x9001u
#define ELAN_CMD_WOE_MODE		0x9002u
#define ELAN_CMD_SENSING_MODE		0x9003u
#define ELAN_CMD_GET_IMG_ENROLL		0x9004u
#define ELAN_CMD_GET_IMG_VERIFY		0x9005u
#define ELAN_CMD_ENROLL			0x9006u
#define ELAN_CMD_VERIFY			0x9007u
#define ELAN_CMD_GET_RECOG_IDX		0x9008u
#define ELAN_CMD_UPDATE_ALL		0x9009u
#define ELAN_CMD_IS_FINGER_RELEASED	0x9012u
#define ELAN_CMD_RESET_PARAM		0x9013u
#define ELAN_CMD_GET_NEXT_EMPTY_IDX	0x9014u
#define ELAN_CMD_ENROLL_INIT		0x9016u
#define ELAN_CMD_GET_ENROLL_IDX		0x9017u
#define ELAN_CMD_REMOVE_ONE		0x9018u
#define ELAN_CMD_TEMPLATE_INIT		0x9019u
#define ELAN_CMD_GET_ALG_VERSION	0x9022u
#define ELAN_CMD_GET_ENROLL_REMAIN	0x9023u
#define ELAN_CMD_FINE_TUNE_BASE		0x9026u
#define ELAN_CMD_GET_RECOG_FID		0x9030u
#define ELAN_CMD_GET_ENROLL_FID		0x9031u
#define ELAN_CMD_IS_ELAN_IC		0x9045u
#define ELAN_CMD_REK			0x9046u
#define ELAN_CMD_ESD_RESET		0x9050u
#define ELAN_CMD_IC_VENDOR		0x9051u
#define ELAN_CMD_GET_ENROLLED_NUM	0x9053u
#define ELAN_CMD_GET_FID_BY_IDX		0x9055u

static volatile sig_atomic_t worker_stopping;

struct elan_ctx {
	int fp_fd;
	int lst_fd;
	int ctrl_fd;
	pthread_t lst_thread;
	bool lst_started;
	int posix_root;
	int sfs_root;
	int posix_fds[ELAN_FS_HANDLES];
	bool hw_ready;
	bool tpl_loaded;
	bool resident;
	FILE *records;
};

static void on_signal(int sig)
{
	(void)sig;
	worker_stopping = 1;
}

static int64_t monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
		return 0;
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void put32(uint8_t *p, uint32_t v)
{
	memcpy(p, &v, 4);
}

static uint32_t get32(const uint8_t *p)
{
	uint32_t v;
	memcpy(&v, p, 4);
	return v;
}

static int emit_line(struct elan_ctx *e, const char *line)
{
	return fprintf(e->records, "%s\n", line) < 0 || fflush(e->records) ? -EPIPE : 0;
}

static void resident_notify(const char *msg)
{
	const char *path = getenv("NOTIFY_SOCKET");
	struct sockaddr_un addr = { .sun_family = AF_UNIX };

	if (!path || !*path || strlen(path) >= sizeof(addr.sun_path))
		return;
	size_t len = strlen(path);
	memcpy(addr.sun_path, path, len + 1);
	if (path[0] == '@')
		addr.sun_path[0] = '\0';
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd >= 0) {
		sendto(fd, msg, strlen(msg), MSG_NOSIGNAL,
		       (const struct sockaddr *)&addr,
		       (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len +
				   (path[0] != '@')));
		close(fd);
	}
}

static int ensure_dir(const char *path)
{
	if (!mkdir(path, 0700) || errno == EEXIST)
		return 0;
	return -errno;
}

static int open_private_dir(const char *path)
{
	if (ensure_dir("/var/lib/phonewave-fingerprint") || ensure_dir(ELAN_DB_DIR) ||
	    ensure_dir(path))
		return -1;
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	struct stat st;
	if (fstat(fd, &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 077)) {
		close(fd);
		errno = EACCES;
		return -1;
	}
	return fd;
}

static int name_ok_comp(const char *s, size_t n)
{
	if (!n || n >= ELAN_NAME_MAX)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '+' || c == '.')
			continue;
		return 0;
	}
	if (s[0] == '.' && (n == 1 || (n == 2 && s[1] == '.')))
		return 0;
	return 1;
}

/* Confine relative/absolute TA paths under a private directory root. */
static int open_confined_path(int root_fd, const char *raw_path, int flags, mode_t mode,
			      bool create_dirs, bool unlink_leaf)
{
	char tmp[ELAN_NAME_MAX];
	size_t n = strnlen(raw_path, sizeof(tmp));
	if (!n || n >= sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, raw_path, n);
	tmp[n] = '\0';

	int dir = dup(root_fd);
	if (dir < 0)
		return -errno;

	char *save = NULL;
	char *tok = strtok_r(tmp, "/", &save);
	if (!tok) {
		close(dir);
		return -EINVAL;
	}
	while (tok) {
		char *next = strtok_r(NULL, "/", &save);
		if (!name_ok_comp(tok, strlen(tok))) {
			close(dir);
			return -EACCES;
		}
		if (!next) {
			int rc;
			if (unlink_leaf) {
				rc = unlinkat(dir, tok, 0);
				if (rc < 0 && errno != ENOENT)
					rc = -errno;
				else
					rc = 0;
				(void)fsync(dir);
			} else {
				rc = openat(dir, tok, flags | O_CLOEXEC | O_NOFOLLOW, mode);
				if (rc < 0)
					rc = -errno;
			}
			close(dir);
			return rc;
		}
		if (create_dirs)
			(void)mkdirat(dir, tok, 0700);
		int nd = openat(dir, tok, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		close(dir);
		if (nd < 0)
			return -errno;
		dir = nd;
		tok = next;
	}
	close(dir);
	return -EINVAL;
}

static int gpfs_dispatch(struct elan_ctx *e, uint8_t *b, uint32_t size)
{
	if (size < 16)
		return -EINVAL;
	uint32_t cmd = get32(b);
	if (cmd == 12) { /* TZ_GPFS_MSG_CMD_GPFS_VERSION */
		memset(b, 0, size);
		put32(b, cmd);
		put32(b + 4, 2);
		return 0;
	}
	if (cmd > 11) {
		memset(b, 0, size);
		put32(b, cmd);
		put32(b + 4, ENOSYS);
		return 0;
	}

	uint8_t *req = malloc(size);
	if (!req)
		return -ENOMEM;
	memcpy(req, b, size);
	memset(b, 0, size);
	put32(b, cmd);

	const char *path = (const char *)(req + 4);
	uint32_t op = cmd % 4u; /* 0=READ, 1=WRITE, 2=REMOVE, 3=RENAME */
	int err = ENOSYS;
	uint32_t moved = 0;
	int fd = -1;

	if (op == 2) { /* REMOVE (cmd 2, 6, 10) */
		int rc = open_confined_path(e->sfs_root, path, 0, 0, false, true);
		err = rc < 0 ? -rc : 0;
	} else if (op == 3) { /* RENAME (cmd 3, 7, 11) */
		const char *dst = (const char *)(req + 4 + ELAN_NAME_MAX);
		int src_fd = open_confined_path(e->sfs_root, path, O_RDONLY, 0, false, false);
		if (src_fd < 0) {
			err = -src_fd;
			goto done;
		}
		int dst_fd = open_confined_path(e->sfs_root, dst,
						O_RDWR | O_CREAT | O_TRUNC, 0600, true, false);
		if (dst_fd < 0) {
			close(src_fd);
			err = -dst_fd;
			goto done;
		}
		uint8_t tmp[4096];
		ssize_t r;
		err = 0;
		while ((r = read(src_fd, tmp, sizeof(tmp))) > 0) {
			ssize_t off = 0;
			while (off < r) {
				ssize_t w = write(dst_fd, tmp + off, (size_t)(r - off));
				if (w < 0) {
					err = errno;
					break;
				}
				off += w;
			}
			if (err)
				break;
		}
		if (r < 0)
			err = errno;
		if (!err)
			(void)fsync(dst_fd);
		close(src_fd);
		close(dst_fd);
		if (!err)
			(void)open_confined_path(e->sfs_root, path, 0, 0, false, true);
	} else { /* READ (cmd 0, 4, 8) / WRITE (cmd 1, 5, 9) */
		bool is_write = (op == 1);
		int32_t offset = (int32_t)get32(req + 4 + ELAN_NAME_MAX);
		uint32_t count = get32(req + 4 + ELAN_NAME_MAX + 4);
		/* Write req has an extra 4-byte backup flag before buf (offset 272). */
		uint32_t hdr_len = is_write ? (4u + ELAN_NAME_MAX + 12u) : 12u;

		if (offset < 0 || (uint64_t)offset + count > ELAN_GPFS_FILE_MAX ||
		    hdr_len + count > size) {
			err = EINVAL;
			goto done;
		}
		fd = open_confined_path(e->sfs_root, path,
					is_write ? (O_RDWR | O_CREAT) : O_RDONLY,
					0600, is_write, false);
		if (fd < 0) {
			err = -fd;
			goto done;
		}
		if (is_write) {
			size_t left = count;
			off_t off = offset;
			const uint8_t *p = req + hdr_len;
			err = 0;
			while (left) {
				ssize_t w = pwrite(fd, p, left, off);
				if (w < 0 && errno == EINTR)
					continue;
				if (w <= 0) {
					err = w < 0 ? errno : EIO;
					break;
				}
				p += (size_t)w;
				off += w;
				left -= (size_t)w;
				moved += (uint32_t)w;
			}
			if (!err)
				(void)fsync(fd);
		} else {
			err = 0;
			while (moved < count) {
				ssize_t r = pread(fd, b + 12 + moved, count - moved,
						  (off_t)offset + moved);
				if (r < 0 && errno == EINTR)
					continue;
				if (r < 0) {
					err = errno;
					break;
				}
				if (!r)
					break;
				moved += (uint32_t)r;
			}
		}
		close(fd);
	}

done:
	put32(b + 4, (uint32_t)err);
	put32(b + 8, moved);
	free(req);
	return 0;
}

static int posix_slot(struct elan_ctx *e)
{
	for (int i = 0; i < ELAN_FS_HANDLES; i++)
		if (e->posix_fds[i] < 0)
			return i;
	return -1;
}

static int posix_fd(struct elan_ctx *e, int handle)
{
	int idx = handle - 100;
	if (idx < 0 || idx >= ELAN_FS_HANDLES || e->posix_fds[idx] < 0)
		return -1;
	return e->posix_fds[idx];
}

static int fs_dispatch(struct elan_ctx *e, uint8_t *b, uint32_t size)
{
	if (size < 8)
		return -EINVAL;
	uint32_t cmd = get32(b);
	int ret = -1;
	size_t result_off = 4;

	uint8_t *req = malloc(size);
	if (!req)
		return -ENOMEM;
	memcpy(req, b, size);
	memset(b, 0, size);
	put32(b, cmd);

	switch (cmd) {
	case 0x202: { /* OPEN */
		const char *path = (const char *)(req + 4);
		int flags = (int)get32(req + 4 + ELAN_NAME_MAX);
		int slot = posix_slot(e);
		if (slot >= 0) {
			int fd = open_confined_path(e->posix_root, path, flags, 0600,
						    (flags & O_CREAT) != 0, false);
			if (fd >= 0) {
				e->posix_fds[slot] = fd;
				ret = slot + 100;
			}
		}
		break;
	}
	case 0x204: { /* CREAT */
		const char *path = (const char *)(req + 4);
		int slot = posix_slot(e);
		if (slot >= 0) {
			int fd = open_confined_path(e->posix_root, path,
						    O_CREAT | O_WRONLY | O_TRUNC, 0600,
						    true, false);
			if (fd >= 0) {
				e->posix_fds[slot] = fd;
				ret = slot + 100;
			}
		}
		break;
	}
	case 0x205: { /* READ */
		int fd = posix_fd(e, (int)get32(req + 4));
		uint32_t count = get32(req + 8);
		result_off = 4 + 20000;
		if (result_off + 4 > size)
			result_off = size - 4;
		if (fd >= 0) {
			if (count > size - 8)
				count = size - 8;
			ret = (int)read(fd, b + 4, count);
		}
		break;
	}
	case 0x206: { /* WRITE */
		int fd = posix_fd(e, (int)get32(req + 4));
		if (fd >= 0) {
			uint32_t count = get32(req + size - 4);
			if (count > 20000)
				count = 20000;
			if (8 + count > size)
				count = size > 8 ? size - 8 : 0;
			ret = (int)write(fd, req + 8, count);
		}
		break;
	}
	case 0x207: { /* CLOSE */
		int handle = (int)get32(req + 4);
		int fd = posix_fd(e, handle);
		if (fd >= 0) {
			ret = close(fd);
			e->posix_fds[handle - 100] = -1;
		}
		break;
	}
	case 0x208: { /* LSEEK */
		int fd = posix_fd(e, (int)get32(req + 4));
		int32_t off = (int32_t)get32(req + 8);
		int whence = (int)get32(req + 12);
		if (fd >= 0)
			ret = (int)lseek(fd, off, whence);
		break;
	}
	case 0x20a: { /* UNLINK */
		const char *path = (const char *)(req + 4);
		ret = open_confined_path(e->posix_root, path, 0, 0, false, true);
		break;
	}
	case 0x20c: { /* FSTAT */
		int fd = posix_fd(e, (int)get32(req + 4));
		struct stat st;
		if (fd >= 0 && fstat(fd, &st) == 0) {
			ret = 0;
			put32(b + 8, st.st_mode);
			put32(b + 12, 1);
			memcpy(b + 24, &st.st_size, 8);
		}
		break;
	}
	case 0x20d: { /* LSTAT */
		const char *path = (const char *)(req + 4);
		int fd = open_confined_path(e->posix_root, path, O_RDONLY, 0, false, false);
		struct stat st;
		if (fd >= 0) {
			if (fstat(fd, &st) == 0) {
				ret = 0;
				put32(b + 8, st.st_mode);
				put32(b + 12, 1);
				memcpy(b + 24, &st.st_size, 8);
			}
			close(fd);
		}
		break;
	}
	default:
		ret = -1;
		break;
	}

	put32(b + result_off, (uint32_t)ret);
	free(req);
	return 0;
}

static void *listener_loop(void *arg)
{
	struct elan_ctx *e = arg;
	size_t max_buf = sizeof(struct elan_qsee_listener_hdr) + (504u * 1024u);
	uint8_t *buf = malloc(max_buf);
	if (!buf)
		return NULL;

	while (!worker_stopping) {
		struct pollfd p = { .fd = e->lst_fd, .events = POLLIN };
		int r = poll(&p, 1, 250);
		if (r <= 0)
			continue;
		ssize_t n = read(e->lst_fd, buf, max_buf);
		if (n < (ssize_t)sizeof(struct elan_qsee_listener_hdr))
			break;
		struct elan_qsee_listener_hdr hdr;
		memcpy(&hdr, buf, sizeof(hdr));
		uint8_t *payload = buf + sizeof(hdr);
		uint32_t plen = (uint32_t)((size_t)n - sizeof(hdr));
		if (plen > hdr.size)
			plen = hdr.size;

		int status = -ENOSYS;
		if (hdr.id == ELAN_FS_ID)
			status = fs_dispatch(e, payload, plen);
		else if (hdr.id == ELAN_GPFS_ID)
			status = gpfs_dispatch(e, payload, plen);

		struct elan_qsee_listener_reply rep = {
			.id = hdr.id,
			.status = status,
		};
		memcpy(buf, &rep, sizeof(rep));
		if (write(e->lst_fd, buf, sizeof(rep) + plen) < 0)
			break;
	}
	free(buf);
	return NULL;
}

static int elan_send_cmd(struct elan_ctx *e, uint32_t cmd_id,
			 uint32_t param1, uint32_t param2, int32_t *out_status)
{
	struct elan_qsee_cmd *c = calloc(1, sizeof(*c));
	if (!c)
		return -ENOMEM;
	c->cmd_id = cmd_id;
	c->data_len = ELAN_QSEE_MAX_DATA;
	c->param1 = param1;
	c->param2 = param2;

	int ret = ioctl(e->fp_fd, ELAN_QSEE_IOC_CMD, c);
	if (ret < 0) {
		int err = -errno;
		free(c);
		return err;
	}
	if (out_status)
		*out_status = c->status;
	free(c);
	return 0;
}

static int elan_hw_reset(struct elan_ctx *e)
{
	struct elan_qsee_reset r = {
		.pulse_low_ms = 5,
		.wait_high_ms = 50,
	};
	return ioctl(e->fp_fd, ELAN_QSEE_IOC_RESET, &r) < 0 ? -errno : 0;
}

static int elan_ensure_ready(struct elan_ctx *e, bool load_templates)
{
	int32_t st = 0;
	int rc;

	if (!e->hw_ready) {
		rc = elan_hw_reset(e);
		if (rc)
			return rc;
		rc = elan_send_cmd(e, ELAN_CMD_INIT, 0, 0, &st);
		if (rc || st == -1) {
			fprintf(stderr, "elan-qsee-worker: init failed rc=%d st=%d\n", rc, st);
			return rc ? rc : -EIO;
		}
		e->hw_ready = true;
	}
	if (load_templates && !e->tpl_loaded) {
		rc = elan_send_cmd(e, ELAN_CMD_TEMPLATE_INIT, 0, 0, &st);
		if (rc)
			return rc;
		e->tpl_loaded = true;
	}
	return 0;
}

static int elan_capture_image(struct elan_ctx *e, uint32_t cmd_id,
			      int32_t *out_img_rc, const char *op_name)
{
	int32_t img_rc = -1;
	int tries = 0;

	/*
	 * Mirror stock Elan HAL get_retry_BadImageMax() (10): right after WOE
	 * wakes on initial contact, early frames frequently return -3 (wait for
	 * finger on), -5 (area not enough), -4 (finger move), -1 (unstable or
	 * quality NG), or -9/-10 (dirty/water). Retry briefly while the finger
	 * settles so capture succeeds on the first touch instead of forcing a
	 * lift and re-tap.
	 */
	for (tries = 1; tries <= 10 && !worker_stopping; tries++) {
		int rc = elan_send_cmd(e, cmd_id, 0, 0, &img_rc);
		if (rc)
			return rc;
		if (img_rc >= 0 || img_rc == -8 || img_rc == -2 ||
		    img_rc == -66 || img_rc == -99)
			break;
		if (img_rc == -1 || img_rc == -3 || img_rc == -4 ||
		    img_rc == -5 || img_rc == -9 || img_rc == -10) {
			usleep(35000);
			continue;
		}
		break;
	}

	if (out_img_rc)
		*out_img_rc = img_rc;
	fprintf(stderr, "elan-qsee-worker: %s img_rc=%d tries=%d\n",
		op_name, img_rc, tries > 10 ? 10 : tries);
	return 0;
}

static int read_control_line(struct elan_ctx *e, char *buf, size_t len, int timeout_ms)
{
	size_t used = 0;
	int64_t deadline = timeout_ms > 0 ? monotonic_ms() + timeout_ms : INT64_MAX;

	while (used + 1 < len) {
		int wait = 100;
		if (timeout_ms > 0) {
			int64_t rem = deadline - monotonic_ms();
			if (rem <= 0)
				return -ETIMEDOUT;
			if (rem < wait)
				wait = (int)rem;
		}
		struct pollfd p = { .fd = e->ctrl_fd, .events = POLLIN };
		int r = poll(&p, 1, wait);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return -errno;
		if (worker_stopping)
			return -ECANCELED;
		if (!r)
			continue;
		if (p.revents & (POLLHUP | POLLERR | POLLNVAL))
			return -ECANCELED;
		char ch;
		ssize_t n = read(e->ctrl_fd, &ch, 1);
		if (n <= 0)
			return -ECANCELED;
		if (ch == '\n') {
			buf[used] = '\0';
			return 0;
		}
		buf[used++] = ch;
	}
	return -EOVERFLOW;
}

static bool elan_drain_irq(struct elan_ctx *e)
{
	struct elan_qsee_irq q = { .timeout_ms = 0, .pending = 0 };

	for (int i = 0; i < 5 && !worker_stopping; i++) {
		q.timeout_ms = 0;
		q.pending = 0;
		(void)ioctl(e->fp_fd, ELAN_QSEE_IOC_WAIT_IRQ, &q);
		if (!q.pending)
			return false;
		usleep(10000);
	}
	return q.pending != 0;
}

static int elan_arm_woe(struct elan_ctx *e)
{
	int32_t st = 0;
	int rc = elan_send_cmd(e, ELAN_CMD_WOE_MODE, 0, 0, &st);
	if (rc)
		return rc;

	/*
	 * Drain any stale IRQ or brief level glitch while WOE mode settles so
	 * the first WAIT_IRQ does not return immediately before a real touch.
	 * The Elan IRQ pin is edge-triggered rising and latches high if a touch
	 * fired while idle/suspended; if it stays high after WOE_MODE, pulse
	 * SENSING_MODE (and fall back to HW reset + INIT) so the line drops low
	 * and can generate a fresh rising edge.
	 */
	if (!elan_drain_irq(e))
		return 0;

	(void)elan_send_cmd(e, ELAN_CMD_SENSING_MODE, 0, 0, &st);
	rc = elan_send_cmd(e, ELAN_CMD_WOE_MODE, 0, 0, &st);
	if (rc)
		return rc;
	if (!elan_drain_irq(e))
		return 0;

	fprintf(stderr, "elan-qsee-worker: IRQ line latched high in WOE, resetting sensor\n");
	rc = elan_hw_reset(e);
	if (rc)
		return rc;
	rc = elan_send_cmd(e, ELAN_CMD_INIT, 0, 0, &st);
	if (rc)
		return rc;
	rc = elan_send_cmd(e, ELAN_CMD_WOE_MODE, 0, 0, &st);
	if (rc)
		return rc;
	(void)elan_drain_irq(e);
	return 0;
}

static int elan_wait_finger_down(struct elan_ctx *e)
{
	int rc = elan_arm_woe(e);
	if (rc)
		return rc;

	int64_t last_wd = monotonic_ms();
	bool use_poll = true;
	bool suspended = false;
	while (!worker_stopping) {
		if (e->resident) {
			int64_t now = monotonic_ms();
			if (now - last_wd >= 10000) {
				resident_notify("WATCHDOG=1");
				last_wd = now;
			}
		}

		if (use_poll) {
			struct pollfd pfds[2] = {
				{ .fd = e->ctrl_fd, .events = POLLIN | POLLRDHUP },
				{ .fd = suspended ? -1 : e->fp_fd, .events = POLLIN },
			};
			int r = poll(pfds, 2, 10000);
			if (r < 0) {
				if (errno == EINTR)
					continue;
				return -errno;
			}
			if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL))
				return -ECANCELED;
			if (pfds[0].revents & (POLLIN | POLLRDHUP)) {
				char cmd[64];
				int crc = read_control_line(e, cmd, sizeof(cmd), 0);
				if (crc < 0)
					return -ECANCELED;
				if (!strcmp(cmd, "suspend")) {
					suspended = true;
					(void)emit_line(e, "UFW1 suspended");
					continue;
				}
				if (!strcmp(cmd, "resume")) {
					suspended = false;
					(void)elan_arm_woe(e);
					(void)emit_line(e, "UFW1 resumed");
					continue;
				}
				return -ECANCELED;
			}
			if (!suspended && (pfds[1].revents & (POLLERR | POLLNVAL))) {
				use_poll = false;
				continue;
			}
			if (!suspended && (pfds[1].revents & POLLIN)) {
				struct elan_qsee_irq q = { .timeout_ms = 0, .pending = 0 };
				if (ioctl(e->fp_fd, ELAN_QSEE_IOC_WAIT_IRQ, &q) < 0) {
					if (errno == EINTR)
						continue;
					return -errno;
				}
				if (q.pending)
					return 0;
			}
			continue;
		}

		struct pollfd p = { .fd = e->ctrl_fd, .events = POLLIN };
		if (poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR)))
			return -ECANCELED;

		struct elan_qsee_irq q = { .timeout_ms = 250, .pending = 0 };
		if (ioctl(e->fp_fd, ELAN_QSEE_IOC_WAIT_IRQ, &q) < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (q.pending)
			return 0;
	}
	return -ECANCELED;
}

static int elan_wait_finger_up(struct elan_ctx *e, int timeout_ms)
{
	int64_t deadline = timeout_ms > 0 ? monotonic_ms() + timeout_ms : INT64_MAX;
	while (!worker_stopping && monotonic_ms() < deadline) {
		int32_t st = 0;
		int rc = elan_send_cmd(e, ELAN_CMD_IS_FINGER_RELEASED, 0, 0, &st);
		if (rc)
			return rc;
		if (st == 1)
			return 0;
		usleep(30000);
	}
	return worker_stopping ? -ECANCELED : 0;
}

static int do_enroll(struct elan_ctx *e)
{
	int32_t st = 0;
	int rc = elan_ensure_ready(e, true);
	if (rc)
		return rc;

	rc = elan_send_cmd(e, ELAN_CMD_GET_NEXT_EMPTY_IDX, 0, 0, &st);
	if (rc || st < 0)
		return rc ? rc : -ENOSPC;
	uint32_t slot_idx = (uint32_t)st;

	rc = elan_send_cmd(e, ELAN_CMD_ENROLL_INIT, slot_idx, 0, &st);
	if (rc)
		return rc;

	rc = emit_line(e, "UFW1 prepared");
	if (rc)
		goto abort_enroll;

	uint32_t total = 0;
	uint32_t last_rem = 1;
	uint32_t fid = 0;

	while (!worker_stopping) {
		char cmd[64];
		rc = read_control_line(e, cmd, sizeof(cmd), 120000);
		if (rc)
			goto abort_enroll;
		if (strcmp(cmd, "capture")) {
			rc = -EPROTO;
			goto abort_enroll;
		}

		rc = elan_wait_finger_down(e);
		if (rc)
			goto abort_enroll;

		(void)elan_send_cmd(e, ELAN_CMD_SENSING_MODE, 0, 0, &st);
		int32_t img_rc = -1;
		rc = elan_capture_image(e, ELAN_CMD_GET_IMG_ENROLL, &img_rc, "enroll");
		if (rc)
			goto abort_enroll;

		rc = emit_line(e, "UFW1 captured");
		if (rc)
			goto abort_enroll;

		uint32_t sample_code = 3; /* retry/partial */
		uint32_t rem = last_rem;
		if (img_rc >= 0 || img_rc == -8) {
			int32_t en_rc = 0;
			rc = elan_send_cmd(e, ELAN_CMD_ENROLL, 0, 0, &en_rc);
			if (rc)
				goto abort_enroll;
			int32_t rem_s = 0;
			(void)elan_send_cmd(e, ELAN_CMD_GET_ENROLL_REMAIN, 0, 0, &rem_s);
			rem = rem_s > 0 ? (uint32_t)rem_s : 0u;
			last_rem = rem;
			if (!total && rem > 0)
				total = rem + 1;
			if (en_rc >= 0)
				sample_code = 0;
			else
				sample_code = 3; /* retry (partial / too similar) */
			fprintf(stderr, "elan-qsee-worker: enroll en_rc=%d rem=%u total=%u\n",
				en_rc, rem, total);
		} else if (img_rc == -2 || img_rc == -66) {
			(void)elan_hw_reset(e);
			if (img_rc == -66)
				(void)elan_send_cmd(e, ELAN_CMD_REK, 0, 0, &st);
			(void)elan_send_cmd(e, ELAN_CMD_ESD_RESET, 0, 0, &st);
		}
		if (!total)
			total = 8;

		if (fprintf(e->records, "UFW1 sample %u %u 0 %u\n",
			    sample_code, rem, total) < 0 || fflush(e->records)) {
			rc = -EPIPE;
			goto abort_enroll;
		}

		rc = read_control_line(e, cmd, sizeof(cmd), 10000);
		if (rc)
			goto abort_enroll;
		if (strcmp(cmd, "finish")) {
			rc = -EPROTO;
			goto abort_enroll;
		}

		if (sample_code == 0 && rem == 0) {
			int32_t fid_s = 0;
			(void)elan_send_cmd(e, ELAN_CMD_GET_ENROLL_FID, 0, 0, &fid_s);
			fid = (uint32_t)fid_s;
			(void)elan_send_cmd(e, ELAN_CMD_RESET_PARAM, 0, 0, &st);
			rc = emit_line(e, "UFW1 cleaned");
			if (rc)
				return rc;
			if (fprintf(e->records, "UFF1 result 0 %u\n", fid) < 0 ||
			    fflush(e->records))
				return -EPIPE;
			return 0;
		}

		rc = elan_wait_finger_up(e, 5000);
		if (rc)
			goto abort_enroll;
		rc = emit_line(e, "UFW1 idle");
		if (rc)
			goto abort_enroll;
	}
	rc = -ECANCELED;

abort_enroll:
	if (fid == 0) {
		int32_t efid = 0;
		if (!elan_send_cmd(e, ELAN_CMD_GET_ENROLL_FID, 0, 0, &efid) && efid != 0)
			(void)elan_send_cmd(e, ELAN_CMD_REMOVE_ONE, 0, (uint32_t)efid, &st);
	}
	(void)elan_send_cmd(e, ELAN_CMD_RESET_PARAM, 0, 0, &st);
	return rc;
}

static int do_verify(struct elan_ctx *e)
{
	int32_t st = 0;
	int rc = elan_ensure_ready(e, true);
	if (rc)
		return rc;

	rc = emit_line(e, "UFW1 standby");
	if (rc)
		return rc;

	rc = elan_wait_finger_down(e);
	if (rc) {
		(void)elan_send_cmd(e, ELAN_CMD_RESET_PARAM, 0, 0, &st);
		return rc;
	}

	rc = emit_line(e, "UFW1 down");
	if (rc)
		return rc;

	char cmd[64];
	for (;;) {
		rc = read_control_line(e, cmd, sizeof(cmd), 15000);
		if (rc)
			return rc;
		if (!strcmp(cmd, "suspend")) {
			rc = emit_line(e, "UFW1 suspend-busy");
			if (rc)
				return rc;
			continue;
		}
		if (strcmp(cmd, "capture"))
			return -EPROTO;
		break;
	}

	(void)elan_send_cmd(e, ELAN_CMD_SENSING_MODE, 0, 0, &st);
	int32_t img_rc = -1;
	rc = elan_capture_image(e, ELAN_CMD_GET_IMG_VERIFY, &img_rc, "verify");
	if (rc)
		return rc;

	rc = emit_line(e, "UFW1 captured");
	if (rc)
		return rc;

	uint32_t code = 1; /* no match */
	uint32_t fid = 0;
	if (img_rc >= 0 || img_rc == -8) {
		int32_t v_rc = 0;
		int32_t idx = -1;
		(void)elan_send_cmd(e, ELAN_CMD_VERIFY, 1, 0, &v_rc);
		(void)elan_send_cmd(e, ELAN_CMD_GET_RECOG_IDX, 0, 0, &idx);
		if (idx >= 0) {
			int32_t rfid = 0;
			(void)elan_send_cmd(e, ELAN_CMD_GET_RECOG_FID, 0, 0, &rfid);
			fid = (uint32_t)rfid;
			code = 0;
			(void)elan_send_cmd(e, ELAN_CMD_UPDATE_ALL, 0, 0, &st);
		}
		fprintf(stderr, "elan-qsee-worker: verify v_rc=%d idx=%d fid=%u code=%u\n",
			v_rc, idx, fid, code);
	} else {
		code = 3; /* bad image */
		if (img_rc == -2 || img_rc == -66) {
			(void)elan_hw_reset(e);
			if (img_rc == -66)
				(void)elan_send_cmd(e, ELAN_CMD_REK, 0, 0, &st);
			(void)elan_send_cmd(e, ELAN_CMD_ESD_RESET, 0, 0, &st);
		}
	}

	if (fprintf(e->records, "UFW1 sample %u 0 %u 0\n", code, fid) < 0 ||
	    fflush(e->records))
		return -EPIPE;

	rc = read_control_line(e, cmd, sizeof(cmd), 10000);
	if (rc)
		return rc;
	if (strcmp(cmd, "finish"))
		return -EPROTO;

	if (code != 0 && !worker_stopping)
		(void)elan_wait_finger_up(e, 2500);

	(void)elan_send_cmd(e, ELAN_CMD_RESET_PARAM, 0, 0, &st);
	rc = emit_line(e, "UFW1 cleaned");
	if (rc)
		return rc;
	if (fprintf(e->records, "UFF1 result %u %u\n", code, fid) < 0 ||
	    fflush(e->records))
		return -EPIPE;
	return 0;
}

static int elan_operate(struct elan_ctx *e, const char *op, uint32_t id)
{
	int32_t st = 0;
	int rc = 0;

	if (!strcmp(op, "probe") || !strcmp(op, "open")) {
		rc = elan_ensure_ready(e, !strcmp(op, "open"));
		if (!rc)
			rc = emit_line(e, "UFF1 result 0 0");
	} else if (!strcmp(op, "list")) {
		rc = elan_ensure_ready(e, true);
		for (uint32_t i = 0; !rc && i < ELAN_MAX_SLOTS; i++) {
			int32_t fid = 0;
			if (!elan_send_cmd(e, ELAN_CMD_GET_FID_BY_IDX, i, 0, &fid) && fid != 0) {
				if (fprintf(e->records, "UFF1 item %u\n", (uint32_t)fid) < 0)
					rc = -EPIPE;
			}
		}
		if (!rc)
			rc = emit_line(e, "UFF1 result 0 0");
	} else if (!strcmp(op, "delete")) {
		if (!id)
			return -EINVAL;
		rc = elan_ensure_ready(e, true);
		if (!rc)
			rc = elan_send_cmd(e, ELAN_CMD_REMOVE_ONE, 0, id, &st);
		if (!rc)
			rc = emit_line(e, "UFF1 result 0 0");
	} else if (!strcmp(op, "enroll")) {
		rc = do_enroll(e);
	} else if (!strcmp(op, "verify")) {
		rc = do_verify(e);
	} else {
		fprintf(stderr, "elan-qsee-worker: unknown op '%s'\n", op);
		rc = -EINVAL;
	}
	return rc;
}

static int elan_open_session(struct elan_ctx *e)
{
	for (int i = 0; i < ELAN_FS_HANDLES; i++)
		e->posix_fds[i] = -1;

	e->posix_root = open_private_dir(ELAN_POSIX_DIR);
	e->sfs_root = open_private_dir(ELAN_SFS_DIR);
	if (e->posix_root < 0 || e->sfs_root < 0)
		return -errno;

	e->fp_fd = open(ELAN_QSEE_DEVICE, O_RDWR | O_CLOEXEC);
	if (e->fp_fd < 0)
		return -errno;

	e->lst_fd = open(ELAN_LISTENER_DEVICE, O_RDWR | O_CLOEXEC);
	if (e->lst_fd < 0)
		return -errno;

	if (pthread_create(&e->lst_thread, NULL, listener_loop, e) != 0)
		return -EAGAIN;
	e->lst_started = true;
	return 0;
}

static void elan_close_session(struct elan_ctx *e)
{
	worker_stopping = 1;
	if (e->lst_started) {
		pthread_join(e->lst_thread, NULL);
		e->lst_started = false;
	}
	for (int i = 0; i < ELAN_FS_HANDLES; i++) {
		if (e->posix_fds[i] >= 0) {
			close(e->posix_fds[i]);
			e->posix_fds[i] = -1;
		}
	}
	if (e->lst_fd >= 0) {
		close(e->lst_fd);
		e->lst_fd = -1;
	}
	if (e->fp_fd >= 0) {
		close(e->fp_fd);
		e->fp_fd = -1;
	}
	if (e->sfs_root >= 0) {
		close(e->sfs_root);
		e->sfs_root = -1;
	}
	if (e->posix_root >= 0) {
		close(e->posix_root);
		e->posix_root = -1;
	}
}

static int resident_parse_request(const char *line, char op[16], uint32_t *id)
{
	unsigned long v = 0;
	*id = 0;
	if (sscanf(line, "UFFC1 %15s %lu", op, &v) >= 1) {
		*id = (uint32_t)v;
		return 0;
	}
	return -EINVAL;
}

static int resident_serve(void)
{
	struct elan_ctx e = {
		.fp_fd = -1,
		.lst_fd = -1,
		.ctrl_fd = -1,
		.posix_root = -1,
		.sfs_root = -1,
		.resident = true,
	};

	if (ensure_dir(ELAN_RUNTIME))
		return 1;
	if (elan_open_session(&e) < 0 || elan_ensure_ready(&e, true) < 0) {
		elan_close_session(&e);
		return 1;
	}

	int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (listener < 0) {
		elan_close_session(&e);
		return 1;
	}

	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	memcpy(addr.sun_path, ELAN_SOCKET, sizeof(ELAN_SOCKET));
	unlink(ELAN_SOCKET);
	if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ||
	    chmod(ELAN_SOCKET, 0600) || listen(listener, 4)) {
		close(listener);
		elan_close_session(&e);
		return 1;
	}

	resident_notify("READY=1\nSTATUS=Elan QSEE fingerprint session ready");

	while (!worker_stopping) {
		resident_notify("WATCHDOG=1");
		struct pollfd p = { .fd = listener, .events = POLLIN };
		int r = poll(&p, 1, 1000);
		if (r <= 0)
			continue;

		int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
		if (client < 0)
			continue;
		struct ucred peer;
		socklen_t psz = sizeof(peer);
		if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &psz) ||
		    psz != sizeof(peer) || peer.uid != 0) {
			close(client);
			continue;
		}

		e.ctrl_fd = client;
		char line[80], op[16];
		uint32_t id = 0;
		if (!read_control_line(&e, line, sizeof(line), 2000) &&
		    !resident_parse_request(line, op, &id)) {
			int dup_fd = dup(client);
			if (dup_fd >= 0) {
				FILE *records = fdopen(dup_fd, "w");
				if (records) {
					e.records = records;
					(void)elan_operate(&e, op, id);
					fclose(records);
					e.records = NULL;
				} else {
					close(dup_fd);
				}
			}
		}
		close(client);
		e.ctrl_fd = -1;
	}

	close(listener);
	unlink(ELAN_SOCKET);
	elan_close_session(&e);
	return 0;
}

static int resident_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	while (len) {
		ssize_t n = write(fd, p, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

/* Returns >= 0 (exit code) if resident socket handled the request, or -1 if no resident server. */
static int resident_proxy(int rec_fd, const char *op, uint32_t id, bool has_id)
{
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;

	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	memcpy(addr.sun_path, ELAN_SOCKET, sizeof(ELAN_SOCKET));
	if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(fd);
		return -1;
	}

	char req[64];
	int n = has_id ? snprintf(req, sizeof(req), "UFFC1 %s %u\n", op, id)
		       : snprintf(req, sizeof(req), "UFFC1 %s\n", op);
	if (n <= 0 || n >= (int)sizeof(req) || resident_write_all(fd, req, (size_t)n)) {
		close(fd);
		return 1;
	}

	bool stdin_closed = false;
	bool saw_result = false;
	char buf[4096];

	while (true) {
		if (worker_stopping && !stdin_closed) {
			shutdown(fd, SHUT_WR);
			stdin_closed = true;
		}
		struct pollfd fds[2] = {
			{ .fd = fd, .events = POLLIN },
			{ .fd = stdin_closed ? -1 : STDIN_FILENO, .events = POLLIN },
		};
		int r = poll(fds, 2, 100);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			break;
		if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t k = read(STDIN_FILENO, buf, sizeof(buf));
			if (k <= 0) {
				shutdown(fd, SHUT_WR);
				stdin_closed = true;
			} else if (resident_write_all(fd, buf, (size_t)k)) {
				break;
			}
		}
		if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t k = read(fd, buf, sizeof(buf) - 1);
			if (k <= 0)
				break;
			buf[k] = '\0';
			if (strstr(buf, "UFF1 result "))
				saw_result = true;
			if (resident_write_all(rec_fd, buf, (size_t)k))
				break;
		}
	}

	close(fd);
	return saw_result ? 0 : 1;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: elan-qsee-worker <probe|open|list|delete|enroll|verify|serve> [id]\n");
		return 1;
	}
	(void)prctl(PR_SET_DUMPABLE, 0);
	struct sigaction sa = { 0 };
	sa.sa_handler = on_signal;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	const char *op = argv[1];
	if (!strcmp(op, "serve"))
		return resident_serve();

	int rec_fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 4);
	if (rec_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0)
		return 2;

	uint32_t id = 0;
	bool has_id = false;
	if (!strcmp(op, "delete")) {
		if (argc < 3) {
			close(rec_fd);
			return 1;
		}
		id = (uint32_t)strtoul(argv[argc - 1], NULL, 10);
		has_id = true;
	}

	int proxy_rc = resident_proxy(rec_fd, op, id, has_id);
	if (proxy_rc >= 0) {
		close(rec_fd);
		return proxy_rc;
	}

	FILE *records = fdopen(rec_fd, "w");
	if (!records) {
		close(rec_fd);
		return 2;
	}

	struct elan_ctx e = {
		.fp_fd = -1,
		.lst_fd = -1,
		.ctrl_fd = STDIN_FILENO,
		.posix_root = -1,
		.sfs_root = -1,
		.records = records,
	};

	int rc = elan_open_session(&e);
	if (!rc)
		rc = elan_operate(&e, op, id);
	elan_close_session(&e);
	if (fclose(records))
		rc = -EPIPE;
	return rc ? 1 : 0;
}
