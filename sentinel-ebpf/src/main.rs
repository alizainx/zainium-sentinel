// SPDX-License-Identifier: GPL-2.0-only OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! The probe `zsentinel watch` loads into the kernel.
//!
//! It hooks three LSM entry points with fentry: security_file_open,
//! security_socket_connect and security_socket_bind. They run after the
//! kernel has resolved the path and copied the address in, so what we record
//! is what the kernel acted on. fentry only needs BTF; unlike a BPF LSM
//! program it works when "bpf" is not in the kernel's LSM list. The probe
//! only watches: blocking is Landlock's job.
//!
//! Only tasks in one cgroup are reported. zsentinel creates that cgroup and
//! puts the watched program in it, so its children are covered too.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::path,
    helpers::{
        bpf_d_path, bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_task, bpf_get_current_uid_gid, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf,
    },
    macros::{fentry, map},
    maps::{Array, RingBuf},
    programs::FEntryContext,
};
use zsentinel_common::{Event, KIND_BIND, KIND_CONNECT, KIND_OPEN, PATH_LEN};

// GPL-compatible license string: bpf_d_path and the probe_read helpers are
// GPL-only. The source is also offered under MIT (see LICENSE-MIT).
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

// Set by zsentinel before loading (EbpfLoader::override_global). They live in
// .rodata, which is frozen, so the verifier treats them as constants.
#[unsafe(no_mangle)]
static CGROUP_ID: u64 = 0;
#[unsafe(no_mangle)]
static FILE_F_PATH: u32 = 0;
#[unsafe(no_mangle)]
static FILE_F_MODE: u32 = 0;
#[unsafe(no_mangle)]
static FILE_F_FLAGS: u32 = 0;
#[unsafe(no_mangle)]
static PATH_MNT: u32 = 0;
#[unsafe(no_mangle)]
static MOUNT_MNT: u32 = 0;
#[unsafe(no_mangle)]
static MOUNT_MNT_NS: u32 = 0;
#[unsafe(no_mangle)]
static TASK_NSPROXY: u32 = 0;
#[unsafe(no_mangle)]
static NSPROXY_MNT_NS: u32 = 0;
#[unsafe(no_mangle)]
static SOCKET_TYPE: u32 = 0;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// Events lost because EVENTS was full.
#[map]
static DROPPED: Array<u64> = Array::with_max_entries(1, 0);

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const UNIX_PATH_MAX: usize = 108;

/// Read a global without letting the compiler fold in its default value.
fn global<T: Copy>(v: &T) -> T {
    // SAFETY: a plain read of a static.
    unsafe { core::ptr::read_volatile(v) }
}

fn watched() -> bool {
    // SAFETY: no arguments, always valid.
    (unsafe { bpf_get_current_cgroup_id() }) == global(&CGROUP_ID)
}

fn count_drop() {
    if let Some(n) = DROPPED.get_ptr_mut(0) {
        // SAFETY: n points at the single slot of DROPPED. Lost updates under
        // contention only make the count a little low.
        unsafe { *n += 1 };
    }
}

/// Reserve an event and fill in who did it.
fn start(kind: u32) -> Option<aya_ebpf::maps::ring_buf::RingBufEntry<Event>> {
    let Some(mut entry) = EVENTS.reserve::<Event>(0) else {
        count_drop();
        return None;
    };
    let e = entry.as_mut_ptr();
    // SAFETY: e points at reserved ring-buffer memory the size of Event.
    unsafe {
        (*e).kind = kind;
        (*e).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*e).uid = bpf_get_current_uid_gid() as u32;
        (*e).mode = 0;
        (*e).flags = 0;
        (*e).family = 0;
        (*e).port = 0;
        (*e).path_len = 0;
        (*e).comm = bpf_get_current_comm().unwrap_or([0; 16]);
        (*e).addr = [0; 16];
    }
    Some(entry)
}

/// Is the file on a mount in the current task's mount namespace?
///
/// OverlayFS opens the real files behind an overlay (and real directories to
/// list them) on internal mounts that belong to no namespace. Those opens
/// reach security_file_open too, with paths relative to the internal mount
/// ("/bin/sh" for /overlayer/syshub/bin/sh). They are the kernel's doing,
/// not the program's, so they are skipped.
///
/// SAFETY: file must be the kernel's struct file.
unsafe fn in_own_namespace(file: *const u8) -> bool {
    unsafe {
        let off = |v: &u32| global(v) as usize;
        let vfsmount: *const u8 =
            match bpf_probe_read_kernel(file.add(off(&FILE_F_PATH) + off(&PATH_MNT)) as *const _) {
                Ok(p) => p,
                Err(_) => return false,
            };
        // struct vfsmount is embedded in struct mount, at MOUNT_MNT.
        let mount = vfsmount.wrapping_sub(off(&MOUNT_MNT));
        let file_ns = bpf_probe_read_kernel(mount.add(off(&MOUNT_MNT_NS)) as *const u64);
        let task = bpf_get_current_task() as *const u8;
        let nsproxy: Result<*const u8, _> =
            bpf_probe_read_kernel(task.add(off(&TASK_NSPROXY)) as *const _);
        let task_ns = match nsproxy {
            Ok(p) => bpf_probe_read_kernel(p.add(off(&NSPROXY_MNT_NS)) as *const u64),
            Err(e) => Err(e),
        };
        matches!((file_ns, task_ns), (Ok(a), Ok(b)) if a == b)
    }
}

/// int security_file_open(struct file *file)
#[fentry(function = "security_file_open")]
pub fn file_open(ctx: FEntryContext) -> u32 {
    if !watched() {
        return 0;
    }
    let file: *const u8 = ctx.arg(0);
    // SAFETY: file is the hook's struct file argument.
    if !unsafe { in_own_namespace(file) } {
        return 0;
    }
    let Some(mut entry) = start(KIND_OPEN) else {
        return 0;
    };
    let e = entry.as_mut_ptr();
    // SAFETY: file is the kernel's struct file; the offsets come from this
    // kernel's BTF. bpf_d_path writes at most PATH_LEN bytes into e.path.
    unsafe {
        let mode = file.add(global(&FILE_F_MODE) as usize) as *const u32;
        (*e).mode = bpf_probe_read_kernel(mode).unwrap_or(0);
        let flags = file.add(global(&FILE_F_FLAGS) as usize) as *const u32;
        (*e).flags = bpf_probe_read_kernel(flags).unwrap_or(0);
        let f_path = file.add(global(&FILE_F_PATH) as usize) as *const path;
        let n = bpf_d_path(f_path, (*e).path.as_mut_ptr() as *mut _, PATH_LEN as u32);
        (*e).path_len = if n > 0 { n as u32 } else { 0 };
    }
    entry.submit(0);
    0
}

/// Fill family, port, address or unix path from a kernel copy of a sockaddr.
fn socket_event(ctx: &FEntryContext, kind: u32) {
    if !watched() {
        return;
    }
    let sock: *const u8 = ctx.arg(0);
    let addr: *const u8 = ctx.arg(1);
    let addrlen: i32 = ctx.arg(2);
    let Some(mut entry) = start(kind) else {
        return;
    };
    let e = entry.as_mut_ptr();
    // SAFETY: sock is the kernel's struct socket and addr the kernel's copy
    // of the address (a sockaddr_storage), so reads up to 128 bytes stay in
    // bounds; every read goes through bpf_probe_read_kernel anyway.
    unsafe {
        let ty = sock.add(global(&SOCKET_TYPE) as usize) as *const i16;
        (*e).mode = bpf_probe_read_kernel(ty).unwrap_or(0) as u32;
        let family = bpf_probe_read_kernel(addr as *const u16).unwrap_or(0);
        (*e).family = family;
        // sin_port and sin6_port are at offset 2, network byte order.
        let port = bpf_probe_read_kernel(addr.add(2) as *const u16).unwrap_or(0);
        (*e).port = u16::from_be(port);
        match family {
            AF_INET => {
                let _ = bpf_probe_read_kernel_buf(addr.add(4), &mut (&mut (*e).addr)[..4]);
            }
            AF_INET6 => {
                let _ = bpf_probe_read_kernel_buf(addr.add(8), &mut (*e).addr);
            }
            AF_UNIX => {
                (*e).port = 0;
                let len = (addrlen as usize).saturating_sub(2).min(UNIX_PATH_MAX);
                if bpf_probe_read_kernel_buf(addr.add(2), &mut (&mut (*e).path)[..UNIX_PATH_MAX])
                    .is_ok()
                {
                    (*e).path_len = len as u32;
                }
            }
            _ => (*e).port = 0,
        }
    }
    entry.submit(0);
}

/// int security_socket_connect(struct socket *sock, struct sockaddr *address, int addrlen)
#[fentry(function = "security_socket_connect")]
pub fn socket_connect(ctx: FEntryContext) -> u32 {
    socket_event(&ctx, KIND_CONNECT);
    0
}

/// int security_socket_bind(struct socket *sock, struct sockaddr *address, int addrlen)
#[fentry(function = "security_socket_bind")]
pub fn socket_bind(ctx: FEntryContext) -> u32 {
    socket_event(&ctx, KIND_BIND);
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: the verifier rejects any program that could reach a panic.
    unsafe { core::hint::unreachable_unchecked() }
}
