// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! The event the eBPF probe sends to userspace. Both sides use this exact
//! layout, so it is `repr(C)` and holds only plain integers and byte arrays.

#![no_std]

/// Room for a full path (PATH_MAX).
pub const PATH_LEN: usize = 4096;

/// A file was opened. Execs show up here too, with `FLAG_EXEC` in `flags`.
pub const KIND_OPEN: u32 = 1;
/// connect() on a socket.
pub const KIND_CONNECT: u32 = 2;
/// bind() on a socket.
pub const KIND_BIND: u32 = 3;

/// Bits of the kernel's `file->f_mode` (include/linux/fs.h).
pub const FMODE_READ: u32 = 1 << 0;
pub const FMODE_WRITE: u32 = 1 << 1;
/// `__FMODE_EXEC`: the open flag the kernel sets in `file->f_flags` when it
/// opens a program or its ELF interpreter to execute it.
pub const FLAG_EXEC: u32 = 0x20;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub kind: u32,
    /// Process id (the kernel's tgid).
    pub pid: u32,
    pub uid: u32,
    /// KIND_OPEN: `file->f_mode`. Sockets: the socket type (SOCK_STREAM, ...).
    pub mode: u32,
    /// KIND_OPEN: `file->f_flags` (the open flags).
    pub flags: u32,
    /// Sockets: the address family (AF_INET, AF_INET6, AF_UNIX, ...).
    pub family: u16,
    /// Sockets: the port, host byte order.
    pub port: u16,
    /// Bytes used in `path`. For a file it counts the trailing NUL; 0 means
    /// the path could not be read.
    pub path_len: u32,
    pub comm: [u8; 16],
    /// AF_INET: 4 bytes. AF_INET6: 16 bytes.
    pub addr: [u8; 16],
    /// A file path, or a unix socket path (starting with NUL if abstract).
    pub path: [u8; PATH_LEN],
}
