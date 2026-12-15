// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! A small seccomp filter for what Landlock does not cover.
//!
//! - socket(): only unix, netlink, and inet/inet6 TCP (protocol 0 or 6) are
//!   allowed. MPTCP, SCTP, raw and ICMP sockets are refused, since Landlock's
//!   TCP rules do not see them. UDP sockets are allowed only when the policy
//!   lists UDP ports; Landlock then limits the ports on Linux 7.2+.
//! - io_uring_setup(): refused with ENOSYS. A ring keeps the Landlock domain
//!   that was active when it was created.
//! - ioctl(TIOCSTI / TIOCLINUX): refused, so the program cannot type into the
//!   terminal that started it.
//! - Any other syscall ABI (i386 `int 0x80`, x32) kills the process, so the
//!   filter cannot be sidestepped with different syscall numbers.

use anyhow::{Result, bail};
use libc::sock_filter;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

/// Offsets into `struct seccomp_data`. Arguments are 64-bit; on these
/// little-endian targets the low 32 bits sit at the start of each slot.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn off_arg(i: u32) -> u32 {
    16 + 8 * i
}

const LD_ABS: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
const AND: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;

fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jeq(k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter {
        code: JEQ,
        jt,
        jf,
        k,
    }
}

fn ret(action: u32) -> sock_filter {
    stmt(RET, action)
}

fn errno(e: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | e as u32
}

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;

/// Build the filter. Every jump is forward and short; the comments give the
/// number of instructions skipped.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn program(allow_udp: bool) -> Vec<sock_filter> {
    let mut p = vec![
        stmt(LD_ABS, OFF_ARCH),
        jeq(AUDIT_ARCH_NATIVE, 1, 0),
        ret(KILL),
        stmt(LD_ABS, OFF_NR),
    ];
    #[cfg(target_arch = "x86_64")]
    {
        // x32 syscalls carry this bit; refuse them outright.
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        p.push(sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        p.push(ret(KILL));
    }
    p.extend([
        jeq(libc::SYS_io_uring_setup as u32, 0, 1),
        ret(errno(libc::ENOSYS)),
        // ioctl: skip the 6-instruction ioctl block unless this is ioctl.
        jeq(libc::SYS_ioctl as u32, 0, 6),
        stmt(LD_ABS, off_arg(1)),
        jeq(libc::TIOCSTI as u32, 0, 1),
        ret(errno(libc::EPERM)),
        jeq(libc::TIOCLINUX as u32, 0, 1),
        ret(errno(libc::EPERM)),
        ret(ALLOW),
        // Everything that is not socket() is allowed.
        jeq(libc::SYS_socket as u32, 1, 0),
        ret(ALLOW),
        // socket(domain, type, protocol)
        stmt(LD_ABS, off_arg(0)),
        jeq(libc::AF_UNIX as u32, 0, 1),
        ret(ALLOW),
        jeq(libc::AF_NETLINK as u32, 0, 1),
        ret(ALLOW),
        jeq(libc::AF_INET as u32, 2, 0),
        jeq(libc::AF_INET6 as u32, 1, 0),
        ret(errno(libc::EAFNOSUPPORT)),
        // inet: look at the type without SOCK_NONBLOCK / SOCK_CLOEXEC.
        stmt(LD_ABS, off_arg(1)),
        stmt(AND, 0xf),
        // TCP: protocol 0 or IPPROTO_TCP. MPTCP and the rest are refused, so
        // programs that try MPTCP first fall back to plain TCP.
        jeq(libc::SOCK_STREAM as u32, 0, 5),
        stmt(LD_ABS, off_arg(2)),
        jeq(0, 2, 0),
        jeq(libc::IPPROTO_TCP as u32, 1, 0),
        ret(errno(libc::EPROTONOSUPPORT)),
        ret(ALLOW),
    ]);
    if allow_udp {
        // UDP: protocol 0 or IPPROTO_UDP. ICMP "ping" sockets are refused.
        p.extend([
            jeq(libc::SOCK_DGRAM as u32, 0, 5),
            stmt(LD_ABS, off_arg(2)),
            jeq(0, 2, 0),
            jeq(libc::IPPROTO_UDP as u32, 1, 0),
            ret(errno(libc::EPROTONOSUPPORT)),
            ret(ALLOW),
        ]);
    }
    // Raw, SCTP, DCCP, ICMP, and UDP when no UDP port is allowed.
    p.push(ret(errno(libc::EACCES)));
    p
}

/// Install the filter on the current thread. It is inherited across fork and
/// exec and cannot be removed. Needs no_new_privs, which Landlock's
/// restrict_self has already set.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn install(allow_udp: bool) -> Result<()> {
    let prog = program(allow_udp);
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut sock_filter,
    };
    // SAFETY: fprog points at `prog`, which outlives the call; the kernel
    // copies the program and keeps no pointer to it.
    let r = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0 as libc::c_uint,
            &fprog as *const libc::sock_fprog,
        )
    };
    if r != 0 {
        bail!(
            "could not install the seccomp filter: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn install(_allow_udp: bool) -> Result<()> {
    bail!("the seccomp filter is only built for x86_64 and aarch64")
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests {
    use super::*;

    #[test]
    fn every_jump_lands_inside_the_program() {
        for allow_udp in [false, true] {
            let p = program(allow_udp);
            for (i, ins) in p.iter().enumerate() {
                if ins.code & 0x07 == libc::BPF_JMP as u16 {
                    assert!(i + 1 + (ins.jt as usize) < p.len(), "jt at {i}");
                    assert!(i + 1 + (ins.jf as usize) < p.len(), "jf at {i}");
                }
            }
            assert_eq!(p.last().unwrap().code, RET);
        }
    }
}
