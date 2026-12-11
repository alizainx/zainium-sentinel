// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

#![no_std]

pub const MAX_PATH_LEN: usize = 256;

#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    Exec = 1,
    FileOpen = 2,
    NetConnect = 3,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct AuditEvent {
    pub pid: u32,
    pub uid: u32,
    pub kind: EventKind,
    pub flags: u32,
    pub path: [u8; MAX_PATH_LEN],
}
#[cfg(feature = "user")]
unsafe impl aya::Pod for AuditEvent {}
