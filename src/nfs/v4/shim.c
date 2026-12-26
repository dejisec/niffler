/*
 * The only code that calls libnfs (8.0 or later, checked by build.rs).
 *
 * Every call uses the *_async API with heap-owned call state: no libnfs callback ever holds a
 * pointer into a C or Rust stack frame. A call abandoned at its deadline stays owned by libnfs and
 * is freed by its callback, at the latest when nfs_destroy_context cancels it.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#if defined(__linux__)
#include <sys/sysmacros.h>
#endif

#include <nfsc/libnfs.h>
#include <nfsc/libnfs-raw.h>

#include "shim.h"

#pragma GCC poison nfs_mount nfs_umount nfs_stat nfs_stat64 nfs_lstat64 nfs_fstat nfs_fstat64
#pragma GCC poison nfs_open nfs_open2 nfs_close nfs_pread nfs_pwrite nfs_read nfs_write nfs_opendir
#pragma GCC poison nfs_readlink nfs_readlink2 nfs_mkdir nfs_mkdir2 nfs_rmdir nfs_unlink nfs_rename
#pragma GCC poison nfs_link nfs_symlink nfs_mknod nfs_chmod nfs_lchmod nfs_fchmod nfs_chown nfs_lchown
#pragma GCC poison nfs_fchown nfs_truncate nfs_ftruncate nfs_utimes nfs_lutimes nfs_statvfs
#pragma GCC poison nfs_statvfs64 nfs_access nfs_access2 nfs_fsync nfs_lseek nfs_creat nfs_create
#pragma GCC poison nfs_chdir

#ifndef NFS_V4
#define NFS_V4 4
#endif

/* libnfs rejects incoming PDUs over NFS_MAX_XFER_SIZE + 4 KiB; a read buffer of at least that size
 * cannot be overrun by any reply libnfs accepts. */
#define READ_ALLOC_MIN ((1u << 20) + 4096u)
#define ERR_LEN 1024
#define POLL_SLICE_MS 100

enum kind { K_NONE, K_STAT, K_STATVFS, K_FH, K_DIR, K_READ, K_READLINK, K_WRITE, K_ACCESS };

struct call {
    int kind, done, abandoned, status, overflow;
    char err[ERR_LEN];
    uint8_t *buf;
    uint32_t cap, len;
    char *path, *path2;
    struct timeval tv[2];
    void *obj; /* struct nfsfh * or struct nfsdir * delivered by the callback */
    struct nfs_stat_64 st;
    struct nfs_statvfs_64 svfs;
};

struct niffler_ctx {
    struct nfs_context *nfs;
    int poisoned, broken;
    struct call *pending; /* the mount, between submit and finish */
    char err[ERR_LEN];
};

struct niffler_fh {
    struct nfsfh *p;
};

struct niffler_dir {
    struct nfs_context *nfs;
    struct nfsdir *d;
};

static _Thread_local struct {
    uint64_t allocs, frees, late;
} counters;

uint32_t niffler_caps(void) {
    uint32_t caps = 0;
#ifdef NFS_V4_1
    caps |= NIFFLER_CAP_NFS4_1;
#endif
#ifdef NFS_V4_2
    caps |= NIFFLER_CAP_NFS4_2;
#endif
    return caps;
}

uint64_t niffler_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void copy_text(char *dst, const char *src) {
    size_t n = src ? strnlen(src, ERR_LEN - 1) : 0;
    if (n) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static struct call *call_new(int kind) {
    struct call *k = calloc(1, sizeof(*k));
    if (k) {
        k->kind = kind;
        counters.allocs++;
    }
    return k;
}

static void call_free(struct call *k) {
    free(k->buf);
    free(k->path);
    free(k->path2);
    free(k);
    counters.frees++;
}

static void noop_cb(int status, struct nfs_context *nfs, void *data, void *private_data) {
    (void)status;
    (void)nfs;
    (void)data;
    (void)private_data;
}

static void late_release(struct nfs_context *nfs, struct call *k, int status, void *data) {
    if (status >= 0 && data && nfs) {
        if (k->kind == K_FH) {
            nfs_close_async(nfs, data, noop_cb, NULL);
        } else if (k->kind == K_DIR) {
            nfs_closedir(nfs, data);
        }
    }
    counters.late++;
    call_free(k);
}

static void error_text(struct call *k, struct nfs_context *nfs, const char *data) {
    if (data && *data) {
        copy_text(k->err, data);
    } else if (nfs && *nfs_get_error(nfs)) {
        copy_text(k->err, nfs_get_error(nfs));
    } else if (nfs) {
        copy_text(k->err, rpc_get_error(nfs_get_rpc_context(nfs)));
    } else {
        k->err[0] = '\0';
    }
}

static void on_done(int status, struct nfs_context *nfs, void *data, void *private_data) {
    struct call *k = private_data;
    if (k->abandoned) {
        late_release(nfs, k, status, data);
        return;
    }
    k->status = status;
    k->done = 1;
    if (status < 0) {
        error_text(k, nfs, data);
        return;
    }
    switch (k->kind) {
    case K_STAT:
        if (data) {
            memcpy(&k->st, data, sizeof(k->st));
        }
        break;
    case K_STATVFS:
        if (data) {
            memcpy(&k->svfs, data, sizeof(k->svfs));
        }
        break;
    case K_FH:
    case K_DIR:
        k->obj = data;
        break;
    case K_READ:
        if ((uint32_t)status > k->cap) {
            k->overflow = 1;
        }
        k->len = k->overflow ? 0 : (uint32_t)status;
        break;
    case K_READLINK: {
        size_t n = data ? strnlen(data, (size_t)k->cap + 1) : 0;
        if (n > k->cap) {
            k->overflow = 1;
        } else {
            if (n) {
                memcpy(k->buf, data, n);
            }
            k->len = (uint32_t)n;
        }
        break;
    }
    case K_WRITE:
        if ((uint32_t)status > k->cap) {
            k->overflow = 1;
        }
        break;
    default:
        break;
    }
}

static int fail(niffler_ctx *c, int rc, const char *text) {
    copy_text(c->err, text);
    return rc;
}

static int usable(niffler_ctx *c) {
    if (c->poisoned || c->broken) {
        return fail(c, NIFFLER_E_DISCONN, "the NFSv4 session is unusable after an earlier failure");
    }
    return 0;
}

static int submit_failed(niffler_ctx *c, struct call *k) {
    char text[ERR_LEN];
    copy_text(text, nfs_get_error(c->nfs));
    call_free(k);
    c->poisoned = 1;
    return fail(c, NIFFLER_E_SUBMIT, text);
}

static void disconnected(niffler_ctx *c) {
    const char *e = nfs_get_error(c->nfs);
    if (!*e) {
        e = rpc_get_error(nfs_get_rpc_context(c->nfs));
    }
    copy_text(c->err, *e ? e : "connection closed");
}

/* Drives libnfs until the call completes. On a non-zero return the call is abandoned and belongs
 * to libnfs; on zero the caller must finish() it. */
static int run(niffler_ctx *c, struct call *k, uint64_t deadline_ms) {
    while (!k->done) {
        uint64_t now = niffler_now_ms();
        if (now >= deadline_ms) {
            k->abandoned = 1;
            c->poisoned = 1;
            return fail(c, NIFFLER_E_DEADLINE, "the call's deadline passed");
        }
        int fd = nfs_get_fd(c->nfs);
        if (fd < 0) {
            k->abandoned = 1;
            c->broken = 1;
            disconnected(c);
            return NIFFLER_E_DISCONN;
        }
        uint64_t wait = deadline_ms - now;
        struct pollfd p = { .fd = fd, .events = (short)nfs_which_events(c->nfs), .revents = 0 };
        int r = poll(&p, 1, (int)(wait < POLL_SLICE_MS ? wait : POLL_SLICE_MS));
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            k->abandoned = 1;
            c->broken = 1;
            return fail(c, NIFFLER_E_DISCONN, strerror(errno));
        }
        if (nfs_service(c->nfs, r > 0 ? p.revents : 0) < 0) {
            if (k->done) {
                break;
            }
            k->abandoned = 1;
            c->broken = 1;
            disconnected(c);
            return NIFFLER_E_DISCONN;
        }
    }
    return 0;
}

/* The completed call's result: 0, a libnfs -errno, or a shim code. Leaves k for the caller. */
static int result(niffler_ctx *c, struct call *k) {
    if (k->overflow && k->kind == K_READLINK) {
        return fail(c, NIFFLER_E_TOOLONG, "symlink target longer than the buffer");
    }
    if (k->overflow) {
        c->poisoned = 1;
        return fail(c, NIFFLER_E_OVERFLOW, "reply larger than requested");
    }
    if (k->status < 0) {
        copy_text(c->err, k->err);
        return k->status;
    }
    c->err[0] = '\0';
    return 0;
}

/* submit, drive and finish a call whose result needs no copying out */
static int simple(niffler_ctx *c, struct call *k, int submitted, uint64_t deadline_ms) {
    if (submitted != 0) {
        return submit_failed(c, k);
    }
    int rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    call_free(k);
    return rc;
}

static struct call *path_call(niffler_ctx *c, int kind, const char *path, const char *path2, int *rc) {
    *rc = usable(c);
    if (*rc) {
        return NULL;
    }
    struct call *k = call_new(kind);
    if (k) {
        k->path = strdup(path);
        k->path2 = path2 ? strdup(path2) : NULL;
        if (k->path && (!path2 || k->path2)) {
            return k;
        }
        call_free(k);
    }
    *rc = fail(c, NIFFLER_E_NOMEM, "out of memory");
    return NULL;
}

static void to_attr(const struct nfs_stat_64 *st, niffler_attr *out) {
    memset(out, 0, sizeof(*out));
    mode_t m = (mode_t)st->nfs_mode;
    out->type = S_ISREG(m)    ? NIFFLER_T_REG
                : S_ISDIR(m)  ? NIFFLER_T_DIR
                : S_ISLNK(m)  ? NIFFLER_T_LNK
                : S_ISBLK(m)  ? NIFFLER_T_BLK
                : S_ISCHR(m)  ? NIFFLER_T_CHR
                : S_ISFIFO(m) ? NIFFLER_T_FIFO
                : S_ISSOCK(m) ? NIFFLER_T_SOCK
                              : NIFFLER_T_OTHER;
    out->mode = (uint32_t)(st->nfs_mode & 07777);
    out->uid = (uint32_t)st->nfs_uid;
    out->gid = (uint32_t)st->nfs_gid;
    out->size = st->nfs_size;
    out->fileid = st->nfs_ino;
    out->mtime = st->nfs_mtime > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)st->nfs_mtime;
    out->fsid = st->nfs_dev; /* zero is a value: a knfsd fsid=0 root really is (0, 0) */
}

niffler_ctx *niffler_new(void) {
    niffler_ctx *c = calloc(1, sizeof(*c));
    if (!c) {
        return NULL;
    }
    c->nfs = nfs_init_context();
    if (!c->nfs) {
        free(c);
        return NULL;
    }
    return c;
}

static int tcp_syncnt(uint32_t connect_timeout_s) {
    /* SYN retransmits back off 1 s, 2 s, 4 s ...: n retries take about 2^(n+1) - 1 seconds. */
    int n = 1;
    while (n < 6 && (1u << (n + 2)) - 1 <= connect_timeout_s) {
        n++;
    }
    return n;
}

int niffler_configure(niffler_ctx *c, int minor, uint32_t rpc_timeout_ms, uint32_t connect_timeout_s, int port,
                      const char *client_id, const uint8_t verifier[8]) {
    int version;
    switch (minor) {
    case 0:
        version = NFS_V4;
        break;
#ifdef NFS_V4_1
    case 1:
        version = NFS_V4_1;
        break;
#endif
#ifdef NFS_V4_2
    case 2:
        version = NFS_V4_2;
        break;
#endif
    default:
        return fail(c, NIFFLER_E_VERSION, "this libnfs does not support the NFSv4 minor version");
    }
    if (nfs_set_version(c->nfs, version) != 0) {
        return fail(c, NIFFLER_E_VERSION, nfs_get_error(c->nfs));
    }
    nfs_set_autoreconnect(c->nfs, 0);
    nfs_set_dircache(c->nfs, 0);
    nfs_set_timeout(c->nfs, rpc_timeout_ms > INT_MAX ? INT_MAX : (int)rpc_timeout_ms);
    nfs_set_tcp_syncnt(c->nfs, tcp_syncnt(connect_timeout_s));
    nfs_set_retrans(c->nfs, 0);
    nfs4_set_client_name(c->nfs, client_id);
    char v[8];
    memcpy(v, verifier, sizeof(v));
    nfs4_set_verifier(c->nfs, v);
    if (port > 0) {
        nfs_set_nfsport(c->nfs, port);
    }
    return 0;
}

int niffler_set_identity(niffler_ctx *c, const char *machine, uint32_t uid, uint32_t gid, const uint32_t *aux,
                         uint32_t naux) {
    uint32_t gids[16];
    if (naux > 16) {
        naux = 16;
    }
    if (naux) {
        memcpy(gids, aux, naux * sizeof(uint32_t));
    }
    nfs_set_uid(c->nfs, (int)uid);
    nfs_set_gid(c->nfs, (int)gid);
    nfs_set_auxiliary_gids(c->nfs, naux, gids);
    /* libnfs's own AUTH carries the machinename "libnfs"; rpc_set_auth frees it. */
    struct AUTH *auth = libnfs_authunix_create(machine, uid, gid, naux, gids);
    if (!auth) {
        return fail(c, NIFFLER_E_NOMEM, "cannot build the AUTH_SYS credential");
    }
    rpc_set_auth(nfs_get_rpc_context(c->nfs), auth);
    return 0;
}

int niffler_mount_submit(niffler_ctx *c, const char *server_ip, const char *export_path, uint16_t *local_port) {
    int rc;
    *local_port = 0;
    if (c->pending) {
        return fail(c, NIFFLER_E_INVAL, "a mount is already pending");
    }
    struct call *k = path_call(c, K_NONE, export_path, server_ip, &rc);
    if (!k) {
        return rc;
    }
    if (nfs_mount_async(c->nfs, k->path2, k->path, on_done, k) != 0) {
        return submit_failed(c, k);
    }
    c->pending = k;
    int fd = nfs_get_fd(c->nfs);
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (fd >= 0 && getsockname(fd, (struct sockaddr *)&ss, &len) == 0) {
        if (ss.ss_family == AF_INET) {
            *local_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
        } else if (ss.ss_family == AF_INET6) {
            *local_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
        }
    }
    return 0;
}

int niffler_mount_finish(niffler_ctx *c, uint64_t deadline_ms) {
    struct call *k = c->pending;
    if (!k) {
        return fail(c, NIFFLER_E_INVAL, "no mount is pending");
    }
    c->pending = NULL;
    int rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    call_free(k);
    return rc;
}

uint64_t niffler_readmax(niffler_ctx *c) {
    return (uint64_t)nfs_get_readmax(c->nfs);
}

uint64_t niffler_writemax(niffler_ctx *c) {
    return (uint64_t)nfs_get_writemax(c->nfs);
}

int niffler_lstat(niffler_ctx *c, const char *path, niffler_attr *out, uint64_t deadline_ms) {
    int rc;
    struct call *k = path_call(c, K_STAT, path, NULL, &rc);
    if (!k) {
        return rc;
    }
    if (nfs_lstat64_async(c->nfs, k->path, on_done, k) != 0) {
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    if (rc == 0) {
        to_attr(&k->st, out);
    }
    call_free(k);
    return rc;
}

int niffler_open(niffler_ctx *c, const char *path, int flags, int mode, niffler_fh **out, uint64_t deadline_ms) {
    int rc;
    *out = NULL;
    int f = (flags & NIFFLER_O_WRONLY) ? O_WRONLY : O_RDONLY;
    if (flags & NIFFLER_O_CREAT) {
        f |= O_CREAT | O_EXCL;
    }
    if (flags & NIFFLER_O_TRUNC) {
        f |= O_TRUNC;
    }
    if (flags & NIFFLER_O_SYNC) {
        f |= O_SYNC;
    }
    niffler_fh *h = malloc(sizeof(*h));
    if (!h) {
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    struct call *k = path_call(c, K_FH, path, NULL, &rc);
    if (!k) {
        free(h);
        return rc;
    }
    if (nfs_open2_async(c->nfs, k->path, f, mode, on_done, k) != 0) {
        free(h);
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        free(h);
        return rc;
    }
    rc = result(c, k);
    if (rc == 0 && !k->obj) {
        rc = fail(c, NIFFLER_E_DISCONN, "OPEN returned no file handle");
        c->poisoned = 1;
    }
    if (rc == 0) {
        h->p = k->obj;
        *out = h;
    } else {
        free(h);
    }
    call_free(k);
    return rc;
}

int niffler_fstat(niffler_ctx *c, niffler_fh *fh, niffler_attr *out, uint64_t deadline_ms) {
    int rc = usable(c);
    if (rc) {
        return rc;
    }
    struct call *k = call_new(K_STAT);
    if (!k) {
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    if (nfs_fstat64_async(c->nfs, fh->p, on_done, k) != 0) {
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    if (rc == 0) {
        to_attr(&k->st, out);
    }
    call_free(k);
    return rc;
}

static struct call *read_call(uint32_t count) {
    struct call *k = call_new(K_READ);
    if (!k) {
        return NULL;
    }
    size_t alloc = count > READ_ALLOC_MIN ? count : READ_ALLOC_MIN;
    k->buf = malloc(alloc);
    if (!k->buf) {
        call_free(k);
        return NULL;
    }
    k->cap = count;
    return k;
}

static int read_finish(niffler_ctx *c, struct call *k, uint8_t *dst, uint32_t *nread) {
    int rc = result(c, k);
    *nread = 0;
    if (rc == 0) {
        if (k->len) {
            memcpy(dst, k->buf, k->len);
        }
        *nread = k->len;
    }
    call_free(k);
    return rc;
}

int niffler_pread(niffler_ctx *c, niffler_fh *fh, uint64_t off, uint32_t count, uint8_t *dst, uint32_t *nread,
                  uint64_t deadline_ms) {
    int rc = usable(c);
    *nread = 0;
    if (rc) {
        return rc;
    }
    if (count > (1u << 20)) {
        return fail(c, NIFFLER_E_INVAL, "read count over 1 MiB");
    }
    struct call *k = read_call(count);
    if (!k) {
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    rc = nfs_pread_async(c->nfs, fh->p, k->buf, count, off, on_done, k);
    if (rc != 0) {
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    return read_finish(c, k, dst, nread);
}

int niffler_pwrite(niffler_ctx *c, niffler_fh *fh, uint64_t off, const uint8_t *src, uint32_t count,
                   uint32_t *nwritten, uint64_t deadline_ms) {
    int rc = usable(c);
    *nwritten = 0;
    if (rc) {
        return rc;
    }
    if (count > (1u << 20)) {
        return fail(c, NIFFLER_E_INVAL, "write count over 1 MiB");
    }
    struct call *k = call_new(K_WRITE);
    if (!k) {
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    k->buf = malloc(count ? count : 1);
    if (!k->buf) {
        call_free(k);
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    if (count) {
        memcpy(k->buf, src, count);
    }
    k->cap = count;
    rc = nfs_pwrite_async(c->nfs, fh->p, k->buf, count, off, on_done, k);
    if (rc != 0) {
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    if (rc == 0) {
        *nwritten = (uint32_t)k->status;
    }
    call_free(k);
    return rc;
}

int niffler_close(niffler_ctx *c, niffler_fh *fh, uint64_t deadline_ms) {
    struct nfsfh *p = fh->p;
    free(fh);
    int rc = usable(c);
    if (rc || deadline_ms == 0) {
        /* With the socket disabled the CLOSE stays queued until nfs_destroy_context cancels it, which
         * frees the nfsfh. Otherwise libnfs writes to an empty queue's socket at once. */
        c->poisoned = 1;
        rpc_disable_socket(nfs_get_rpc_context(c->nfs), 1);
        nfs_close_async(c->nfs, p, noop_cb, NULL);
        return rc;
    }
    struct call *k = call_new(K_NONE);
    if (!k) {
        nfs_close_async(c->nfs, p, noop_cb, NULL);
        c->poisoned = 1;
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    return simple(c, k, nfs_close_async(c->nfs, p, on_done, k), deadline_ms);
}

int niffler_readlink(niffler_ctx *c, const char *path, uint8_t *dst, uint32_t cap, uint32_t *len,
                     uint64_t deadline_ms) {
    int rc;
    *len = 0;
    struct call *k = path_call(c, K_READLINK, path, NULL, &rc);
    if (!k) {
        return rc;
    }
    k->buf = malloc(cap ? cap : 1);
    if (!k->buf) {
        call_free(k);
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    k->cap = cap;
    if (nfs_readlink_async(c->nfs, k->path, on_done, k) != 0) {
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    if (rc == 0) {
        if (k->len) {
            memcpy(dst, k->buf, k->len);
        }
        *len = k->len;
    }
    call_free(k);
    return rc;
}

#define PATH_OP(expr)                                                                                     \
    int rc;                                                                                                     \
    struct call *k = path_call(c, K_NONE, path, NULL, &rc);                                                     \
    if (!k) {                                                                                                   \
        return rc;                                                                                              \
    }                                                                                                           \
    return simple(c, k, (expr), deadline_ms)

int niffler_mkdir(niffler_ctx *c, const char *path, int mode, uint64_t deadline_ms) {
    PATH_OP(nfs_mkdir2_async(c->nfs, k->path, mode, on_done, k));
}

int niffler_rmdir(niffler_ctx *c, const char *path, uint64_t deadline_ms) {
    PATH_OP(nfs_rmdir_async(c->nfs, k->path, on_done, k));
}

int niffler_unlink(niffler_ctx *c, const char *path, uint64_t deadline_ms) {
    PATH_OP(nfs_unlink_async(c->nfs, k->path, on_done, k));
}

int niffler_lchmod(niffler_ctx *c, const char *path, int mode, uint64_t deadline_ms) {
    PATH_OP(nfs_lchmod_async(c->nfs, k->path, mode, on_done, k));
}

int niffler_lchown(niffler_ctx *c, const char *path, uint32_t uid, uint32_t gid, uint64_t deadline_ms) {
    PATH_OP(nfs_lchown_async(c->nfs, k->path, (int)uid, (int)gid, on_done, k));
}

int niffler_truncate(niffler_ctx *c, const char *path, uint64_t size, uint64_t deadline_ms) {
    PATH_OP(nfs_truncate_async(c->nfs, k->path, size, on_done, k));
}

static int two_paths(niffler_ctx *c, const char *a, const char *b, int op, uint64_t deadline_ms) {
    int rc;
    struct call *k = path_call(c, K_NONE, a, b, &rc);
    if (!k) {
        return rc;
    }
    switch (op) {
    case 0:
        rc = nfs_rename_async(c->nfs, k->path, k->path2, on_done, k);
        break;
    case 1:
        rc = nfs_link_async(c->nfs, k->path, k->path2, on_done, k);
        break;
    default:
        rc = nfs_symlink_async(c->nfs, k->path, k->path2, on_done, k);
        break;
    }
    return simple(c, k, rc, deadline_ms);
}

int niffler_rename(niffler_ctx *c, const char *from, const char *to, uint64_t deadline_ms) {
    return two_paths(c, from, to, 0, deadline_ms);
}

int niffler_link(niffler_ctx *c, const char *target, const char *path, uint64_t deadline_ms) {
    return two_paths(c, target, path, 1, deadline_ms);
}

int niffler_symlink(niffler_ctx *c, const char *target, const char *path, uint64_t deadline_ms) {
    return two_paths(c, target, path, 2, deadline_ms);
}

int niffler_mknod(niffler_ctx *c, const char *path, uint32_t type, int mode, uint32_t maj, uint32_t min,
                  uint64_t deadline_ms) {
    int ifmt;
    if (type == NIFFLER_T_BLK) {
        ifmt = S_IFBLK;
    } else if (type == NIFFLER_T_CHR) {
        ifmt = S_IFCHR;
    } else {
        return fail(c, NIFFLER_E_INVAL, "NFSv4 MKNOD creates only block and character devices");
    }
    dev_t dev = makedev(maj, min);
    if ((uint32_t)major(dev) != maj || (uint32_t)minor(dev) != min || (uint64_t)dev > (uint64_t)INT_MAX) {
        return fail(c, NIFFLER_E_INVAL, "device numbers out of range");
    }
    PATH_OP(nfs_mknod_async(c->nfs, k->path, ifmt | (mode & 07777), (int)dev, on_done, k));
}

int niffler_lutimes(niffler_ctx *c, const char *path, int64_t mtime, uint64_t deadline_ms) {
    int rc;
    struct call *k = path_call(c, K_NONE, path, NULL, &rc);
    if (!k) {
        return rc;
    }
    if (mtime < 0) {
        gettimeofday(&k->tv[1], NULL);
    } else {
        k->tv[1].tv_sec = (time_t)mtime;
        k->tv[1].tv_usec = 0;
    }
    k->tv[0] = k->tv[1];
    return simple(c, k, nfs_lutimes_async(c->nfs, k->path, k->tv, on_done, k), deadline_ms);
}

static uint64_t mul_sat(uint64_t a, uint64_t b) {
    return (b && a > UINT64_MAX / b) ? UINT64_MAX : a * b;
}

int niffler_statvfs(niffler_ctx *c, const char *path, niffler_statfs *out, uint64_t deadline_ms) {
    int rc;
    struct call *k = path_call(c, K_STATVFS, path, NULL, &rc);
    if (!k) {
        return rc;
    }
    if (nfs_statvfs64_async(c->nfs, k->path, on_done, k) != 0) {
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    if (rc == 0) {
        const struct nfs_statvfs_64 *s = &k->svfs;
        uint64_t unit = s->f_frsize ? s->f_frsize : s->f_bsize;
        memset(out, 0, sizeof(*out));
        out->total = mul_sat(s->f_blocks, unit);
        out->free = mul_sat(s->f_bfree, unit);
        out->avail = mul_sat(s->f_bavail, unit);
        out->files = s->f_files;
        out->ffree = s->f_ffree;
        out->favail = s->f_favail;
        out->bsize = s->f_bsize > UINT32_MAX ? UINT32_MAX : (uint32_t)s->f_bsize;
        out->namemax = s->f_namemax > UINT32_MAX ? UINT32_MAX : (uint32_t)s->f_namemax;
    }
    call_free(k);
    return rc;
}

int niffler_access(niffler_ctx *c, const char *path, int *granted, uint64_t deadline_ms) {
    int rc;
    *granted = 0;
    struct call *k = path_call(c, K_ACCESS, path, NULL, &rc);
    if (!k) {
        return rc;
    }
    if (nfs_access2_async(c->nfs, k->path, on_done, k) != 0) {
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        return rc;
    }
    rc = result(c, k);
    if (rc == 0) {
        int s = k->status;
        *granted = ((s & R_OK) ? NIFFLER_ACC_R : 0) | ((s & W_OK) ? NIFFLER_ACC_W : 0) |
                   ((s & X_OK) ? NIFFLER_ACC_X : 0);
    }
    call_free(k);
    return rc;
}

int niffler_list(niffler_ctx *c, const char *path, niffler_dir **out, uint64_t deadline_ms) {
    int rc;
    *out = NULL;
    niffler_dir *d = malloc(sizeof(*d));
    if (!d) {
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    struct call *k = path_call(c, K_DIR, path, NULL, &rc);
    if (!k) {
        free(d);
        return rc;
    }
    if (nfs_opendir_async(c->nfs, k->path, on_done, k) != 0) {
        free(d);
        return submit_failed(c, k);
    }
    rc = run(c, k, deadline_ms);
    if (rc) {
        free(d);
        return rc;
    }
    rc = result(c, k);
    if (rc == 0 && !k->obj) {
        c->poisoned = 1;
        rc = fail(c, NIFFLER_E_DISCONN, "OPENDIR returned no directory");
    }
    if (rc == 0) {
        d->nfs = c->nfs;
        d->d = k->obj;
        *out = d;
    } else {
        free(d);
    }
    call_free(k);
    return rc;
}

int niffler_dir_next(niffler_dir *d, const uint8_t **name, uint32_t *name_len, niffler_attr *out) {
    struct nfsdirent *e = nfs_readdir(d->nfs, d->d);
    if (!e) {
        return 0;
    }
    size_t n = e->name ? strnlen(e->name, 4096) : 0;
    *name = (const uint8_t *)(e->name ? e->name : "");
    *name_len = (uint32_t)n;
    struct nfs_stat_64 st;
    memset(&st, 0, sizeof(st));
    st.nfs_mode = e->mode;
    st.nfs_uid = e->uid;
    st.nfs_gid = e->gid;
    st.nfs_size = e->size;
    st.nfs_ino = e->inode;
    st.nfs_dev = e->dev;
    st.nfs_mtime = e->mtime.tv_sec < 0 ? 0 : (uint64_t)e->mtime.tv_sec;
    to_attr(&st, out);
    return 1;
}

void niffler_dir_free(niffler_ctx *c, niffler_dir *d) {
    nfs_closedir(c->nfs, d->d);
    free(d);
}

int niffler_umount(niffler_ctx *c, uint64_t deadline_ms) {
    int rc = usable(c);
    if (rc) {
        return rc;
    }
    struct call *k = call_new(K_NONE);
    if (!k) {
        return fail(c, NIFFLER_E_NOMEM, "out of memory");
    }
    return simple(c, k, nfs_umount_async(c->nfs, on_done, k), deadline_ms);
}

void niffler_destroy(niffler_ctx *c) {
    if (c->pending) {
        if (c->pending->done) {
            call_free(c->pending);
        } else {
            c->pending->abandoned = 1;
        }
    }
    nfs_destroy_context(c->nfs);
    free(c);
}

const char *niffler_last_error(const niffler_ctx *c) {
    return c->err;
}

void niffler_test_sizes(uint32_t *attr_size, uint32_t *attr_align, uint32_t *statfs_size, uint32_t *statfs_align) {
    *attr_size = (uint32_t)sizeof(niffler_attr);
    *attr_align = (uint32_t)_Alignof(niffler_attr);
    *statfs_size = (uint32_t)sizeof(niffler_statfs);
    *statfs_align = (uint32_t)_Alignof(niffler_statfs);
}

/* Drives the real read callback with a fabricated reply of `delivered` bytes and status `status`,
 * delivered the way this libnfs API delivers it. */
int niffler_test_pread_cb(int status, uint32_t requested, uint32_t delivered, int abandoned, uint8_t *dst,
                          uint32_t *nread) {
    static _Thread_local niffler_ctx scratch;
    *nread = 0;
    struct call *k = read_call(requested);
    if (!k) {
        return NIFFLER_E_NOMEM;
    }
    size_t alloc = requested > READ_ALLOC_MIN ? requested : READ_ALLOC_MIN;
    memset(k->buf, 0xAB, delivered < alloc ? delivered : alloc);
    k->abandoned = abandoned;
    on_done(status, NULL, status < 0 ? "Command timed out" : NULL, k);
    if (abandoned) {
        return 0;
    }
    scratch.poisoned = 0;
    return read_finish(&scratch, k, dst, nread);
}

void niffler_test_counters(uint64_t *allocs, uint64_t *frees, uint64_t *late) {
    *allocs = counters.allocs;
    *frees = counters.frees;
    *late = counters.late;
}
