//! The `niffler_*` shim ABI (`shim.h`) and a safe owner for its context. Nothing here declares a
//! libnfs symbol, and nothing outside this module touches a raw pointer.

use std::ffi::{CStr, c_char, c_int};
use std::marker::{PhantomData, PhantomPinned};
use std::ptr::NonNull;

pub(crate) const E_SUBMIT: i32 = -10_001;
pub(crate) const E_DISCONN: i32 = -10_002;
pub(crate) const E_OVERFLOW: i32 = -10_003;
pub(crate) const E_DEADLINE: i32 = -10_004;
pub(crate) const E_NOMEM: i32 = -10_005;
pub(crate) const E_TOOLONG: i32 = -10_006;
pub(crate) const E_INVAL: i32 = -10_007;
pub(crate) const E_VERSION: i32 = -10_008;

pub(crate) const CAP_NFS4_1: u32 = 0x01;
pub(crate) const CAP_NFS4_2: u32 = 0x02;

pub(crate) const O_RDONLY: c_int = 0x01;
pub(crate) const O_WRONLY: c_int = 0x02;
pub(crate) const O_CREAT_EXCL: c_int = 0x04;
pub(crate) const O_TRUNC: c_int = 0x08;
pub(crate) const O_SYNC: c_int = 0x10;

pub(crate) const ACC_R: c_int = 0x4;
pub(crate) const ACC_W: c_int = 0x2;
pub(crate) const ACC_X: c_int = 0x1;

pub(crate) const T_REG: u32 = 1;
pub(crate) const T_DIR: u32 = 2;
pub(crate) const T_LNK: u32 = 3;
pub(crate) const T_BLK: u32 = 4;
pub(crate) const T_CHR: u32 = 5;
pub(crate) const T_FIFO: u32 = 6;
pub(crate) const T_SOCK: u32 = 7;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NifflerAttr {
    pub size: u64,
    pub fileid: u64,
    pub fsid: u64,
    pub mtime: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub kind: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NifflerStatfs {
    pub total: u64,
    pub free: u64,
    pub avail: u64,
    pub files: u64,
    pub ffree: u64,
    pub favail: u64,
    pub bsize: u32,
    pub namemax: u32,
}

const _: () = assert!(size_of::<NifflerAttr>() == 48 && align_of::<NifflerAttr>() == 8);
const _: () = assert!(size_of::<NifflerStatfs>() == 56 && align_of::<NifflerStatfs>() == 8);

#[repr(C)]
struct RawCtx {
    _p: [u8; 0],
    _m: PhantomData<(*mut u8, PhantomPinned)>,
}
#[repr(C)]
struct RawFh {
    _p: [u8; 0],
    _m: PhantomData<(*mut u8, PhantomPinned)>,
}
#[repr(C)]
struct RawDir {
    _p: [u8; 0],
    _m: PhantomData<(*mut u8, PhantomPinned)>,
}

unsafe extern "C" {
    fn niffler_caps() -> u32;
    fn niffler_now_ms() -> u64;
    fn niffler_new() -> *mut RawCtx;
    fn niffler_configure(
        c: *mut RawCtx,
        minor: c_int,
        rpc_timeout_ms: u32,
        connect_timeout_s: u32,
        port: c_int,
        client_id: *const c_char,
        verifier: *const u8,
    ) -> c_int;
    fn niffler_set_identity(
        c: *mut RawCtx,
        machine: *const c_char,
        uid: u32,
        gid: u32,
        aux: *const u32,
        naux: u32,
    ) -> c_int;
    fn niffler_mount_submit(
        c: *mut RawCtx,
        server: *const c_char,
        export: *const c_char,
        local_port: *mut u16,
    ) -> c_int;
    fn niffler_mount_finish(c: *mut RawCtx, deadline: u64) -> c_int;
    fn niffler_readmax(c: *mut RawCtx) -> u64;
    fn niffler_writemax(c: *mut RawCtx) -> u64;
    fn niffler_lstat(
        c: *mut RawCtx,
        path: *const c_char,
        out: *mut NifflerAttr,
        deadline: u64,
    ) -> c_int;
    fn niffler_open(
        c: *mut RawCtx,
        path: *const c_char,
        flags: c_int,
        mode: c_int,
        out: *mut *mut RawFh,
        deadline: u64,
    ) -> c_int;
    fn niffler_fstat(c: *mut RawCtx, fh: *mut RawFh, out: *mut NifflerAttr, deadline: u64)
    -> c_int;
    fn niffler_pread(
        c: *mut RawCtx,
        fh: *mut RawFh,
        off: u64,
        count: u32,
        dst: *mut u8,
        nread: *mut u32,
        deadline: u64,
    ) -> c_int;
    fn niffler_pwrite(
        c: *mut RawCtx,
        fh: *mut RawFh,
        off: u64,
        src: *const u8,
        count: u32,
        nwritten: *mut u32,
        deadline: u64,
    ) -> c_int;
    fn niffler_close(c: *mut RawCtx, fh: *mut RawFh, deadline: u64) -> c_int;
    fn niffler_readlink(
        c: *mut RawCtx,
        path: *const c_char,
        dst: *mut u8,
        cap: u32,
        len: *mut u32,
        deadline: u64,
    ) -> c_int;
    fn niffler_mkdir(c: *mut RawCtx, path: *const c_char, mode: c_int, deadline: u64) -> c_int;
    fn niffler_rmdir(c: *mut RawCtx, path: *const c_char, deadline: u64) -> c_int;
    fn niffler_unlink(c: *mut RawCtx, path: *const c_char, deadline: u64) -> c_int;
    fn niffler_rename(
        c: *mut RawCtx,
        from: *const c_char,
        to: *const c_char,
        deadline: u64,
    ) -> c_int;
    fn niffler_link(
        c: *mut RawCtx,
        target: *const c_char,
        path: *const c_char,
        deadline: u64,
    ) -> c_int;
    fn niffler_symlink(
        c: *mut RawCtx,
        target: *const c_char,
        path: *const c_char,
        deadline: u64,
    ) -> c_int;
    fn niffler_mknod(
        c: *mut RawCtx,
        path: *const c_char,
        kind: u32,
        mode: c_int,
        major: u32,
        minor: u32,
        deadline: u64,
    ) -> c_int;
    fn niffler_lchmod(c: *mut RawCtx, path: *const c_char, mode: c_int, deadline: u64) -> c_int;
    fn niffler_lchown(
        c: *mut RawCtx,
        path: *const c_char,
        uid: u32,
        gid: u32,
        deadline: u64,
    ) -> c_int;
    fn niffler_truncate(c: *mut RawCtx, path: *const c_char, size: u64, deadline: u64) -> c_int;
    fn niffler_lutimes(c: *mut RawCtx, path: *const c_char, mtime: i64, deadline: u64) -> c_int;
    fn niffler_statvfs(
        c: *mut RawCtx,
        path: *const c_char,
        out: *mut NifflerStatfs,
        deadline: u64,
    ) -> c_int;
    fn niffler_access(
        c: *mut RawCtx,
        path: *const c_char,
        granted: *mut c_int,
        deadline: u64,
    ) -> c_int;
    fn niffler_list(
        c: *mut RawCtx,
        path: *const c_char,
        out: *mut *mut RawDir,
        deadline: u64,
    ) -> c_int;
    fn niffler_dir_next(
        d: *mut RawDir,
        name: *mut *const u8,
        len: *mut u32,
        out: *mut NifflerAttr,
    ) -> c_int;
    fn niffler_dir_free(c: *mut RawCtx, d: *mut RawDir);
    fn niffler_umount(c: *mut RawCtx, deadline: u64) -> c_int;
    fn niffler_destroy(c: *mut RawCtx);
    fn niffler_last_error(c: *const RawCtx) -> *const c_char;
}

/// Capabilities of the libnfs the shim was compiled against (`CAP_*`).
pub(crate) fn caps() -> u32 {
    // SAFETY: no arguments, no state.
    unsafe { niffler_caps() }
}

/// CLOCK_MONOTONIC in milliseconds, the clock of every shim deadline.
pub(crate) fn now_ms() -> u64 {
    // SAFETY: no arguments, no state.
    unsafe { niffler_now_ms() }
}

/// A failed shim call: its return code (shim code or libnfs `-errno`) and error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fail {
    pub rc: i32,
    pub text: String,
}

pub(crate) type ShimResult<T> = Result<T, Fail>;

/// An open libnfs file. Must be given back to [`Ctx::close`], which releases it even on an
/// unusable context.
pub(crate) struct Fh(NonNull<RawFh>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawDirent {
    pub name: Vec<u8>,
    pub attr: NifflerAttr,
}

/// One libnfs context. Not `Send`: it lives and dies on its worker thread.
pub(crate) struct Ctx(NonNull<RawCtx>);

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: the pointer came from niffler_new and is destroyed exactly once.
        unsafe { niffler_destroy(self.0.as_ptr()) }
    }
}

impl Ctx {
    pub(crate) fn new() -> Option<Self> {
        // SAFETY: no arguments; NULL means out of memory.
        NonNull::new(unsafe { niffler_new() }).map(Self)
    }

    fn ptr(&mut self) -> *mut RawCtx {
        self.0.as_ptr()
    }

    fn check(&mut self, rc: c_int) -> ShimResult<()> {
        if rc == 0 {
            return Ok(());
        }
        // SAFETY: the context is alive; the shim returns a NUL-terminated buffer it owns.
        let text = unsafe { CStr::from_ptr(niffler_last_error(self.0.as_ptr())) }
            .to_string_lossy()
            .into_owned();
        Err(Fail { rc, text })
    }

    pub(crate) fn configure(
        &mut self,
        minor: u8,
        rpc_timeout_ms: u32,
        connect_timeout_s: u32,
        port: u16,
        client_id: &CStr,
        verifier: &[u8; 8],
    ) -> ShimResult<()> {
        // SAFETY: both pointers are valid for the call; the shim copies them.
        let rc = unsafe {
            niffler_configure(
                self.ptr(),
                c_int::from(minor),
                rpc_timeout_ms,
                connect_timeout_s,
                c_int::from(port),
                client_id.as_ptr(),
                verifier.as_ptr(),
            )
        };
        self.check(rc)
    }

    pub(crate) fn set_identity(
        &mut self,
        machine: &CStr,
        uid: u32,
        gid: u32,
        aux: &[u32],
    ) -> ShimResult<()> {
        let naux = u32::try_from(aux.len().min(16)).unwrap_or(16);
        // SAFETY: machine is NUL-terminated; aux holds at least naux elements; the shim copies.
        let rc = unsafe {
            niffler_set_identity(self.ptr(), machine.as_ptr(), uid, gid, aux.as_ptr(), naux)
        };
        self.check(rc)
    }

    /// Starts the mount and returns the local port of its socket (0 if unknown).
    pub(crate) fn mount_submit(&mut self, server: &CStr, export: &CStr) -> ShimResult<u16> {
        let mut port = 0u16;
        // SAFETY: both strings are NUL-terminated and copied; port is a valid out-parameter.
        let rc = unsafe {
            niffler_mount_submit(self.ptr(), server.as_ptr(), export.as_ptr(), &raw mut port)
        };
        self.check(rc).map(|()| port)
    }

    pub(crate) fn mount_finish(&mut self, deadline: u64) -> ShimResult<()> {
        // SAFETY: the context is alive.
        let rc = unsafe { niffler_mount_finish(self.ptr(), deadline) };
        self.check(rc)
    }

    pub(crate) fn readmax(&mut self) -> u64 {
        // SAFETY: the context is alive.
        unsafe { niffler_readmax(self.ptr()) }
    }

    pub(crate) fn writemax(&mut self) -> u64 {
        // SAFETY: the context is alive.
        unsafe { niffler_writemax(self.ptr()) }
    }

    pub(crate) fn lstat(&mut self, path: &CStr, deadline: u64) -> ShimResult<NifflerAttr> {
        let mut out = NifflerAttr::default();
        // SAFETY: path is NUL-terminated; out is a valid out-parameter.
        let rc = unsafe { niffler_lstat(self.ptr(), path.as_ptr(), &raw mut out, deadline) };
        self.check(rc).map(|()| out)
    }

    pub(crate) fn open(
        &mut self,
        path: &CStr,
        flags: c_int,
        mode: u32,
        deadline: u64,
    ) -> ShimResult<Fh> {
        let mut fh = std::ptr::null_mut();
        let mode = c_int::try_from(mode & 0o7777).unwrap_or(0);
        // SAFETY: path is NUL-terminated; fh is a valid out-parameter set only on success.
        let rc = unsafe {
            niffler_open(
                self.ptr(),
                path.as_ptr(),
                flags,
                mode,
                &raw mut fh,
                deadline,
            )
        };
        self.check(rc)?;
        NonNull::new(fh).map(Fh).ok_or(Fail {
            rc: E_DISCONN,
            text: "OPEN returned no file handle".into(),
        })
    }

    pub(crate) fn fstat(&mut self, fh: &Fh, deadline: u64) -> ShimResult<NifflerAttr> {
        let mut out = NifflerAttr::default();
        // SAFETY: fh is open on this context; out is a valid out-parameter.
        let rc = unsafe { niffler_fstat(self.ptr(), fh.0.as_ptr(), &raw mut out, deadline) };
        self.check(rc).map(|()| out)
    }

    pub(crate) fn pread(
        &mut self,
        fh: &Fh,
        offset: u64,
        count: u32,
        deadline: u64,
    ) -> ShimResult<Vec<u8>> {
        let mut buf = vec![0u8; count as usize];
        let mut n = 0u32;
        // SAFETY: fh is open on this context; buf has `count` writable bytes and the shim copies
        // at most `count` (checked before the copy).
        let rc = unsafe {
            niffler_pread(
                self.ptr(),
                fh.0.as_ptr(),
                offset,
                count,
                buf.as_mut_ptr(),
                &raw mut n,
                deadline,
            )
        };
        self.check(rc)?;
        buf.truncate((n as usize).min(count as usize));
        Ok(buf)
    }

    pub(crate) fn pwrite(
        &mut self,
        fh: &Fh,
        offset: u64,
        data: &[u8],
        deadline: u64,
    ) -> ShimResult<u32> {
        let count = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut n = 0u32;
        // SAFETY: fh is open on this context; data has `count` readable bytes, copied by the shim.
        let rc = unsafe {
            niffler_pwrite(
                self.ptr(),
                fh.0.as_ptr(),
                offset,
                data.as_ptr(),
                count,
                &raw mut n,
                deadline,
            )
        };
        self.check(rc).map(|()| n)
    }

    /// Closes `fh`; the handle is consumed whatever the outcome. Deadline 0 sends nothing and
    /// leaves the context unusable.
    pub(crate) fn close(&mut self, fh: Fh, deadline: u64) -> ShimResult<()> {
        // SAFETY: fh is open on this context and is not used again.
        let rc = unsafe { niffler_close(self.ptr(), fh.0.as_ptr(), deadline) };
        self.check(rc)
    }

    pub(crate) fn readlink(&mut self, path: &CStr, cap: u32, deadline: u64) -> ShimResult<Vec<u8>> {
        let mut buf = vec![0u8; cap as usize];
        let mut n = 0u32;
        // SAFETY: path is NUL-terminated; buf has `cap` writable bytes, the shim's bound.
        let rc = unsafe {
            niffler_readlink(
                self.ptr(),
                path.as_ptr(),
                buf.as_mut_ptr(),
                cap,
                &raw mut n,
                deadline,
            )
        };
        self.check(rc)?;
        buf.truncate((n as usize).min(cap as usize));
        Ok(buf)
    }

    pub(crate) fn mkdir(&mut self, path: &CStr, mode: u32, deadline: u64) -> ShimResult<()> {
        let mode = c_int::try_from(mode & 0o7777).unwrap_or(0);
        // SAFETY: path is NUL-terminated.
        let rc = unsafe { niffler_mkdir(self.ptr(), path.as_ptr(), mode, deadline) };
        self.check(rc)
    }

    pub(crate) fn rmdir(&mut self, path: &CStr, deadline: u64) -> ShimResult<()> {
        // SAFETY: path is NUL-terminated.
        let rc = unsafe { niffler_rmdir(self.ptr(), path.as_ptr(), deadline) };
        self.check(rc)
    }

    pub(crate) fn unlink(&mut self, path: &CStr, deadline: u64) -> ShimResult<()> {
        // SAFETY: path is NUL-terminated.
        let rc = unsafe { niffler_unlink(self.ptr(), path.as_ptr(), deadline) };
        self.check(rc)
    }

    pub(crate) fn rename(&mut self, from: &CStr, to: &CStr, deadline: u64) -> ShimResult<()> {
        // SAFETY: both strings are NUL-terminated.
        let rc = unsafe { niffler_rename(self.ptr(), from.as_ptr(), to.as_ptr(), deadline) };
        self.check(rc)
    }

    pub(crate) fn link(&mut self, target: &CStr, path: &CStr, deadline: u64) -> ShimResult<()> {
        // SAFETY: both strings are NUL-terminated.
        let rc = unsafe { niffler_link(self.ptr(), target.as_ptr(), path.as_ptr(), deadline) };
        self.check(rc)
    }

    pub(crate) fn symlink(&mut self, target: &CStr, path: &CStr, deadline: u64) -> ShimResult<()> {
        // SAFETY: both strings are NUL-terminated.
        let rc = unsafe { niffler_symlink(self.ptr(), target.as_ptr(), path.as_ptr(), deadline) };
        self.check(rc)
    }

    pub(crate) fn mknod(
        &mut self,
        path: &CStr,
        kind: u32,
        mode: u32,
        dev: (u32, u32),
        deadline: u64,
    ) -> ShimResult<()> {
        let mode = c_int::try_from(mode & 0o7777).unwrap_or(0);
        // SAFETY: path is NUL-terminated; the shim validates the device numbers.
        let rc = unsafe {
            niffler_mknod(
                self.ptr(),
                path.as_ptr(),
                kind,
                mode,
                dev.0,
                dev.1,
                deadline,
            )
        };
        self.check(rc)
    }

    pub(crate) fn lchmod(&mut self, path: &CStr, mode: u32, deadline: u64) -> ShimResult<()> {
        let mode = c_int::try_from(mode & 0o7777).unwrap_or(0);
        // SAFETY: path is NUL-terminated.
        let rc = unsafe { niffler_lchmod(self.ptr(), path.as_ptr(), mode, deadline) };
        self.check(rc)
    }

    pub(crate) fn lchown(
        &mut self,
        path: &CStr,
        uid: u32,
        gid: u32,
        deadline: u64,
    ) -> ShimResult<()> {
        // SAFETY: path is NUL-terminated.
        let rc = unsafe { niffler_lchown(self.ptr(), path.as_ptr(), uid, gid, deadline) };
        self.check(rc)
    }

    pub(crate) fn truncate(&mut self, path: &CStr, size: u64, deadline: u64) -> ShimResult<()> {
        // SAFETY: path is NUL-terminated.
        let rc = unsafe { niffler_truncate(self.ptr(), path.as_ptr(), size, deadline) };
        self.check(rc)
    }

    /// Sets atime and mtime to `mtime` seconds, or to now when `None`.
    pub(crate) fn lutimes(
        &mut self,
        path: &CStr,
        mtime: Option<i64>,
        deadline: u64,
    ) -> ShimResult<()> {
        let mtime = mtime.map_or(-1, |t| t.max(0));
        // SAFETY: path is NUL-terminated.
        let rc = unsafe { niffler_lutimes(self.ptr(), path.as_ptr(), mtime, deadline) };
        self.check(rc)
    }

    pub(crate) fn statvfs(&mut self, path: &CStr, deadline: u64) -> ShimResult<NifflerStatfs> {
        let mut out = NifflerStatfs::default();
        // SAFETY: path is NUL-terminated; out is a valid out-parameter.
        let rc = unsafe { niffler_statvfs(self.ptr(), path.as_ptr(), &raw mut out, deadline) };
        self.check(rc).map(|()| out)
    }

    /// The `ACC_*` bits the server grants.
    pub(crate) fn access(&mut self, path: &CStr, deadline: u64) -> ShimResult<c_int> {
        let mut granted = 0;
        // SAFETY: path is NUL-terminated; granted is a valid out-parameter.
        let rc = unsafe { niffler_access(self.ptr(), path.as_ptr(), &raw mut granted, deadline) };
        self.check(rc).map(|()| granted)
    }

    /// The directory's entries, at most `keep` of them besides `.` and `..`.
    pub(crate) fn list(
        &mut self,
        path: &CStr,
        keep: usize,
        deadline: u64,
    ) -> ShimResult<Vec<RawDirent>> {
        let mut dir = std::ptr::null_mut();
        // SAFETY: path is NUL-terminated; dir is set only on success.
        let rc = unsafe { niffler_list(self.ptr(), path.as_ptr(), &raw mut dir, deadline) };
        self.check(rc)?;
        let Some(dir) = NonNull::new(dir) else {
            return Err(Fail {
                rc: E_DISCONN,
                text: "OPENDIR returned no directory".into(),
            });
        };
        let mut out = Vec::new();
        while out.len() < keep {
            let mut name = std::ptr::null();
            let mut len = 0u32;
            let mut attr = NifflerAttr::default();
            // SAFETY: dir is open; the name stays valid until niffler_dir_free below.
            let more = unsafe {
                niffler_dir_next(dir.as_ptr(), &raw mut name, &raw mut len, &raw mut attr)
            };
            if more == 0 {
                break;
            }
            if name.is_null() {
                continue;
            }
            // SAFETY: the shim reports `len` readable bytes at `name`.
            let bytes = unsafe { std::slice::from_raw_parts(name, len as usize) };
            if bytes == b"." || bytes == b".." {
                continue;
            }
            out.push(RawDirent {
                name: bytes.to_vec(),
                attr,
            });
        }
        // SAFETY: dir came from niffler_list on this context and is freed once.
        unsafe { niffler_dir_free(self.ptr(), dir.as_ptr()) };
        Ok(out)
    }

    pub(crate) fn umount(&mut self, deadline: u64) -> ShimResult<()> {
        // SAFETY: the context is alive.
        let rc = unsafe { niffler_umount(self.ptr(), deadline) };
        self.check(rc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn niffler_test_sizes(a: *mut u32, aa: *mut u32, s: *mut u32, sa: *mut u32);
        fn niffler_test_pread_cb(
            status: c_int,
            requested: u32,
            delivered: u32,
            abandoned: c_int,
            dst: *mut u8,
            nread: *mut u32,
        ) -> c_int;
        fn niffler_test_counters(allocs: *mut u64, frees: *mut u64, late: *mut u64);
    }

    fn counters() -> (u64, u64, u64) {
        let (mut a, mut f, mut l) = (0, 0, 0);
        // SAFETY: valid out-parameters; the counters are this thread's.
        unsafe { niffler_test_counters(&raw mut a, &raw mut f, &raw mut l) };
        (a, f, l)
    }

    fn pread_cb(status: i32, requested: u32, delivered: u32, abandoned: bool) -> (i32, Vec<u8>) {
        let mut dst = vec![0x11u8; requested as usize + 16];
        let mut n = 0u32;
        // SAFETY: dst holds `requested` bytes (plus slack the shim must not touch).
        let rc = unsafe {
            niffler_test_pread_cb(
                status,
                requested,
                delivered,
                c_int::from(abandoned),
                dst.as_mut_ptr(),
                &raw mut n,
            )
        };
        assert!(n <= requested);
        (rc, dst)
    }

    #[test]
    fn the_shim_and_rust_agree_on_struct_layout() {
        let (mut a, mut aa, mut s, mut sa) = (0, 0, 0, 0);
        // SAFETY: valid out-parameters.
        unsafe { niffler_test_sizes(&raw mut a, &raw mut aa, &raw mut s, &raw mut sa) };
        assert_eq!(a as usize, size_of::<NifflerAttr>());
        assert_eq!(aa as usize, align_of::<NifflerAttr>());
        assert_eq!(s as usize, size_of::<NifflerStatfs>());
        assert_eq!(sa as usize, align_of::<NifflerStatfs>());
    }

    #[test]
    fn a_read_result_never_leaves_its_buffer_and_is_freed_even_when_late() {
        for (what, status, requested, delivered, abandoned, rc, copied) in [
            ("whole", 512, 512, 512, false, 0, 512),
            ("short", 100, 4096, 100, false, 0, 100),
            ("empty", 0, 64, 0, false, 0, 0),
            ("too long", 4097, 4096, 4097, false, E_OVERFLOW, 0),
            ("absurd", i32::MAX, 64, 64, false, E_OVERFLOW, 0),
            ("error", -libc::EIO, 64, 0, false, -libc::EIO, 0),
            ("after the caller left", 512, 512, 512, true, 0, 0),
        ] {
            let before = counters();
            let (got, dst) = pread_cb(status, requested, delivered, abandoned);
            assert_eq!(got, rc, "{what}");
            let written = dst.iter().take_while(|&&b| b == 0xAB).count();
            assert_eq!(written, copied, "{what}");
            assert!(dst[copied..].iter().all(|&b| b == 0x11), "{what}: overrun");
            let after = counters();
            let (allocated, freed) = (after.0 - before.0, after.1 - before.1);
            assert_eq!((allocated, freed), (1, 1), "{what}");
            assert_eq!(after.2 - before.2, u64::from(abandoned), "{what}");
        }
    }
}
