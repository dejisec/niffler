/* The C ABI between Niffler and its libnfs shim. Only shim.c includes libnfs headers. */
#ifndef NIFFLER_SHIM_H
#define NIFFLER_SHIM_H

#include <stdint.h>

typedef struct niffler_ctx niffler_ctx;
typedef struct niffler_fh niffler_fh;
typedef struct niffler_dir niffler_dir;

#define NIFFLER_E_SUBMIT   (-10001) /* libnfs refused to queue the call */
#define NIFFLER_E_DISCONN  (-10002) /* nfs_service() < 0: socket error or hang-up */
#define NIFFLER_E_OVERFLOW (-10003) /* reply larger than requested */
#define NIFFLER_E_DEADLINE (-10004) /* shim deadline passed; call abandoned, context poisoned */
#define NIFFLER_E_NOMEM    (-10005)
#define NIFFLER_E_TOOLONG  (-10006) /* path, name or argument over limit */
#define NIFFLER_E_INVAL    (-10007) /* argument rejected by the shim (device numbers, NUL) */
#define NIFFLER_E_VERSION  (-10008) /* nfs_set_version refused the minor version */

#define NIFFLER_CAP_NFS4_1 0x01u
#define NIFFLER_CAP_NFS4_2 0x02u

/* open flags, translated to the host's O_* by the shim */
#define NIFFLER_O_RDONLY 0x01
#define NIFFLER_O_WRONLY 0x02
#define NIFFLER_O_CREAT  0x04 /* always with O_EXCL */
#define NIFFLER_O_TRUNC  0x08
#define NIFFLER_O_SYNC   0x10

#define NIFFLER_ACC_R 0x4
#define NIFFLER_ACC_W 0x2
#define NIFFLER_ACC_X 0x1

enum { NIFFLER_T_OTHER, NIFFLER_T_REG, NIFFLER_T_DIR, NIFFLER_T_LNK, NIFFLER_T_BLK, NIFFLER_T_CHR, NIFFLER_T_FIFO, NIFFLER_T_SOCK };

typedef struct {
    uint64_t size, fileid, fsid;
    int64_t mtime;
    uint32_t mode, uid, gid, type;
} niffler_attr; /* 48 bytes */

typedef struct {
    uint64_t total, free, avail, files, ffree, favail; /* bytes / inodes */
    uint32_t bsize, namemax;
} niffler_statfs; /* 56 bytes */

uint32_t niffler_caps(void);
uint64_t niffler_now_ms(void); /* CLOCK_MONOTONIC */

niffler_ctx *niffler_new(void);
int niffler_configure(niffler_ctx *, int minor, uint32_t rpc_timeout_ms, uint32_t connect_timeout_s, int port,
                      const char *client_id, const uint8_t verifier[8]);
int niffler_set_identity(niffler_ctx *, const char *machine, uint32_t uid, uint32_t gid, const uint32_t *aux,
                         uint32_t naux);
int niffler_mount_submit(niffler_ctx *, const char *server_ip, const char *export_path, uint16_t *local_port);
int niffler_mount_finish(niffler_ctx *, uint64_t deadline_ms);
uint64_t niffler_readmax(niffler_ctx *);
uint64_t niffler_writemax(niffler_ctx *);

int niffler_lstat(niffler_ctx *, const char *path, niffler_attr *out, uint64_t deadline_ms);
int niffler_open(niffler_ctx *, const char *path, int flags, int mode, niffler_fh **out, uint64_t deadline_ms);
int niffler_fstat(niffler_ctx *, niffler_fh *, niffler_attr *out, uint64_t deadline_ms);
int niffler_pread(niffler_ctx *, niffler_fh *, uint64_t off, uint32_t count, uint8_t *dst, uint32_t *nread,
                  uint64_t deadline_ms);
int niffler_pwrite(niffler_ctx *, niffler_fh *, uint64_t off, const uint8_t *src, uint32_t count,
                   uint32_t *nwritten, uint64_t deadline_ms);
/* Always consumes the handle. Deadline 0 sends nothing and leaves the context unusable. */
int niffler_close(niffler_ctx *, niffler_fh *, uint64_t deadline_ms);
int niffler_readlink(niffler_ctx *, const char *path, uint8_t *dst, uint32_t cap, uint32_t *len,
                     uint64_t deadline_ms);
int niffler_mkdir(niffler_ctx *, const char *path, int mode, uint64_t deadline_ms);
int niffler_rmdir(niffler_ctx *, const char *path, uint64_t deadline_ms);
int niffler_unlink(niffler_ctx *, const char *path, uint64_t deadline_ms);
int niffler_rename(niffler_ctx *, const char *from, const char *to, uint64_t deadline_ms);
int niffler_link(niffler_ctx *, const char *target, const char *path, uint64_t deadline_ms);
int niffler_symlink(niffler_ctx *, const char *target, const char *path, uint64_t deadline_ms);
int niffler_mknod(niffler_ctx *, const char *path, uint32_t type /* NIFFLER_T_BLK or _CHR */, int mode,
                  uint32_t major, uint32_t minor, uint64_t deadline_ms);
int niffler_lchmod(niffler_ctx *, const char *path, int mode, uint64_t deadline_ms);
int niffler_lchown(niffler_ctx *, const char *path, uint32_t uid, uint32_t gid, uint64_t deadline_ms);
int niffler_truncate(niffler_ctx *, const char *path, uint64_t size, uint64_t deadline_ms);
int niffler_lutimes(niffler_ctx *, const char *path, int64_t mtime /* < 0: now */, uint64_t deadline_ms);
int niffler_statvfs(niffler_ctx *, const char *path, niffler_statfs *out, uint64_t deadline_ms);
int niffler_access(niffler_ctx *, const char *path, int *granted, uint64_t deadline_ms);
int niffler_list(niffler_ctx *, const char *path, niffler_dir **out, uint64_t deadline_ms);
int niffler_dir_next(niffler_dir *, const uint8_t **name, uint32_t *name_len, niffler_attr *out); /* 1 entry, 0 end */
void niffler_dir_free(niffler_ctx *, niffler_dir *);
int niffler_umount(niffler_ctx *, uint64_t deadline_ms);
void niffler_destroy(niffler_ctx *);
const char *niffler_last_error(const niffler_ctx *); /* NUL-terminated, <= 1023 bytes, valid until the next call */

/* Test hooks: always compiled, declared in Rust only under cfg(test). */
void niffler_test_sizes(uint32_t *attr_size, uint32_t *attr_align, uint32_t *statfs_size, uint32_t *statfs_align);
int niffler_test_pread_cb(int status, uint32_t requested, uint32_t delivered, int abandoned, uint8_t *dst,
                          uint32_t *nread);
void niffler_test_counters(uint64_t *allocs, uint64_t *frees, uint64_t *late);

#endif
