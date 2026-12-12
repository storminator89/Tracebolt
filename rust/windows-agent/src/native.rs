use crate::{
    metrics::{SystemTimes, used_percent},
    protocol::Sample,
};
use anyhow::Result;
use std::{
    mem::{size_of, zeroed},
    ptr::null_mut,
    thread,
    time::Duration,
};
use windows_sys::Win32::System::Threading::GetSystemTimes;
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW},
    System::SystemInformation::{
        GetSystemDirectoryW, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    },
};

fn times() -> Option<SystemTimes> {
    unsafe {
        let (mut idle, mut kernel, mut user): (FILETIME, FILETIME, FILETIME) =
            (zeroed(), zeroed(), zeroed());
        if GetSystemTimes(&mut idle, &mut kernel, &mut user) == 0 {
            return None;
        }
        let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
        Some(SystemTimes {
            idle: ticks(idle),
            kernel: ticks(kernel),
            user: ticks(user),
        })
    }
}

pub fn collect() -> Result<Sample> {
    let cpu = times().and_then(|before| {
        thread::sleep(Duration::from_millis(500));
        times()?.busy_percent_since(&before)
    });
    unsafe {
        let mut memory: MEMORYSTATUSEX = zeroed();
        memory.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        let memory = if GlobalMemoryStatusEx(&mut memory) != 0 {
            used_percent(memory.ullTotalPhys, memory.ullAvailPhys)
        } else {
            None
        };
        let mut path = [0u16; 32768];
        let length = GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) as usize;
        let mut disk = None;
        if length >= 3 && length < path.len() && path[1] == b':' as u16 && path[2] == b'\\' as u16 {
            path[3] = 0;
            if GetDriveTypeW(path.as_ptr()) == 3 {
                let (mut available, mut total) = (0, 0);
                if GetDiskFreeSpaceExW(path.as_ptr(), &mut available, &mut total, null_mut()) != 0 {
                    disk = used_percent(total, available);
                }
            }
        }
        Ok(Sample {
            cpu,
            memory,
            disk,
            uptime: format!("{} seconds", GetTickCount64() / 1000),
        })
    }
}
