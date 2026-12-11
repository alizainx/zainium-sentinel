// SPDX-License-Identifier: GPL-2.0-only OR MIT
// Copyright (c) 2026 Zainium Dynamics


#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_current_pid_tgid,
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

use sentinel_common::{AuditEvent, EventKind, MAX_PATH_LEN};

// GPL-compatible license string the kernel verifier needs to allow the
// GPL-only BPF helpers; the source is also offered under MIT (see LICENSE-MIT).
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn trace_execve(ctx: TracePointContext) -> u32 {
    match try_trace_execve(ctx) {
        Ok(status) => status,
        Err(ret) => ret,
    }
}

fn try_trace_execve(_ctx: TracePointContext) -> Result<u32, u32> {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;

    if let Some(mut entry) = EVENTS.reserve::<AuditEvent>(0) {
        let event = AuditEvent {
            pid,
            uid: 0,
            kind: EventKind::Exec,
            flags: 0,
            path: [0u8; MAX_PATH_LEN],
        };

        entry.write(event);
        entry.submit(0);
    }

    Ok(0)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe {
        core::hint::unreachable_unchecked()
    }
}
