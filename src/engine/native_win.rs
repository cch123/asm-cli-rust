use std::collections::HashMap;
use std::ffi::{CString, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, GetLastError,
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, CONTEXT_SEGMENTS_AMD64,
    CREATE_PROCESS_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT, DebugBreakProcess,
    DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
    FlushInstructionCache, GetThreadContext, LOAD_DLL_DEBUG_EVENT, ReadProcessMemory,
    SetThreadContext, WaitForDebugEvent, WriteProcessMemory,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READONLY, PAGE_READWRITE,
    VirtualAllocEx, VirtualFreeEx, VirtualProtectEx,
};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DEBUG_ONLY_THIS_PROCESS, INFINITE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOW, Sleep, TerminateProcess,
};

const PAGE_SIZE: usize = 0x1000;
const ARENA_SIZE: usize = PAGE_SIZE * 3; // code (4K) + IAT (4K) + trampolines (4K)
const EXEC_TIMEOUT: Duration = Duration::from_secs(10);
const TRAMPOLINE_STRIDE: usize = 8; // 6-byte `jmp [rip+disp32]` + 2-byte nop padding

const CONTEXT_MASK: u32 = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64 | CONTEXT_SEGMENTS_AMD64;

/// Exported Windows API function names resolved for assembly symbol substitution.
pub const EXPORTED_FUNCTIONS: &[&str] = &[
    // Memory management
    "VirtualAlloc",
    "VirtualAlloc2",
    "VirtualFree",
    "MapViewOfFile3",
    "UnmapViewOfFile2",
    "VirtualProtect",
    "VirtualQuery",
    "QueryVirtualMemoryInformation",
    // Process & thread management
    "TerminateProcess",
    "ExitProcess",
    "TerminateThread",
    "ExitThread",
    "CreateThread",
    "CreateRemoteThreadEx",
    // Processor & performance
    "GetCurrentProcessorNumberEx",
    "QueryPerformanceCounter",
    // Synchronization (WaitOnAddress, SRW lock, condition variable, events, waits)
    "WakeByAddressSingle",
    "WakeByAddressAll",
    "WaitOnAddress",
    "InitializeSRWLock",
    "AcquireSRWLockExclusive",
    "AcquireSRWLockShared",
    "ReleaseSRWLockExclusive",
    "ReleaseSRWLockShared",
    "TryAcquireSRWLockExclusive",
    "TryAcquireSRWLockShared",
    "InitializeConditionVariable",
    "SleepConditionVariableCS",
    "SleepConditionVariableSRW",
    "WakeConditionVariable",
    "WakeAllConditionVariable",
    "ResetEvent",
    "SetEvent",
    "WaitForSingleObject",
    "WaitForSingleObjectEx",
    "WaitForMultipleObjects",
    "WaitForMultipleObjectsEx",
    // Exception & context
    "RtlRestoreContext",
    "RaiseException",
    // Handles, I/O, sleep, cache
    "GetStdHandle",
    "CloseHandle",
    "ReadFile",
    "WriteFile",
    "Sleep",
    "SleepEx",
    "FlushInstructionCache",
    "FlushFileBuffers",
];

const SEARCH_DLLS: &[&str] = &["kernel32.dll", "kernelbase.dll", "ntdll.dll"];

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct AlignedContext(CONTEXT);

impl Default for AlignedContext {
    fn default() -> Self {
        Self(unsafe { zeroed() })
    }
}

#[repr(C)]
struct ThreadBasicInformation {
    exit_status: i32,
    teb_base_address: *mut c_void,
    client_id: [usize; 2],
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

type NtQueryInformationThreadFn = unsafe extern "system" fn(
    thread_handle: HANDLE,
    thread_information_class: u32,
    thread_information: *mut c_void,
    thread_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[derive(Clone, Debug)]
pub struct ExportedSymbol {
    pub name: &'static str,
    pub dll: &'static str,
    pub target_addr: u64,
    pub trampoline_addr: u64,
}

/// Entry point for the internal suspended child stub process (`--internal-stub`).
pub fn run_stub() -> ! {
    loop {
        unsafe {
            Sleep(INFINITE);
        }
    }
}

pub struct NativeWin64 {
    process_handle: HANDLE,
    thread_handle: HANDLE,
    job_handle: HANDLE,
    stdout_read: HANDLE,
    pid: u32,
    main_tid: u32,
    last_event_tid: u32,
    code_base: u64,
    exports: Vec<ExportedSymbol>,
    export_map: HashMap<&'static str, usize>,
    last_ctx: AlignedContext,
    exited: Option<u32>,
    teb_address: Option<u64>,
}

impl NativeWin64 {
    pub fn spawn() -> Result<Self, String> {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("failed to locate current executable: {}", e))?;

        let mut cmd_wide: Vec<u16> = format!("\"{}\" --internal-stub", exe_path.display())
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let app_wide: Vec<u16> = exe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let mut stdout_read: HANDLE = null_mut();
        let mut stdout_write: HANDLE = null_mut();
        if unsafe { CreatePipe(&mut stdout_read, &mut stdout_write, &sa, 0) } == 0 {
            return Err(format!("CreatePipe failed with Win32 error {}", unsafe {
                GetLastError()
            }));
        }
        unsafe {
            SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0);
        }
        // Keep `sa` referenced only for CreatePipe.
        let _ = &mut sa;

        let mut si: STARTUPINFOW = unsafe { zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = stdout_write;
        si.hStdError = stdout_write;
        si.hStdInput = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                1, // inherit stdout/stderr pipe handles
                DEBUG_ONLY_THIS_PROCESS,
                null(),
                null(),
                &si,
                &mut pi,
            )
        };
        unsafe {
            CloseHandle(stdout_write);
        }
        if ok == 0 {
            unsafe {
                CloseHandle(stdout_read);
            }
            return Err(format!(
                "CreateProcessW failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        // Ensure child dies automatically if parent terminates unexpectedly.
        unsafe {
            DebugSetProcessKillOnExit(1);
        }
        let job_handle = create_kill_on_close_job(pi.hProcess);

        let mut instance = Self {
            process_handle: pi.hProcess,
            thread_handle: pi.hThread,
            job_handle,
            stdout_read,
            pid: pi.dwProcessId,
            main_tid: pi.dwThreadId,
            last_event_tid: pi.dwThreadId,
            code_base: 0,
            exports: Vec::new(),
            export_map: HashMap::new(),
            last_ctx: AlignedContext::default(),
            exited: None,
            teb_address: None,
        };

        // Wait until the Windows loader finishes initializing ntdll/kernel32/kernelbase
        // and hits the initial loader breakpoint (before main/libtest ever runs).
        instance.wait_initial_breakpoint()?;

        // Allocate execution arena (code + IAT + trampolines) with DEP-safe W^X permissions.
        let arena = unsafe {
            VirtualAllocEx(
                instance.process_handle,
                null(),
                ARENA_SIZE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if arena.is_null() {
            return Err(format!(
                "VirtualAllocEx failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        instance.code_base = arena as u64;

        // Resolve exported Windows API functions and populate IAT + trampolines.
        instance.setup_exports()?;

        // Query real TEB (GS_BASE) of the child thread.
        instance.teb_address = query_thread_teb(instance.thread_handle);

        // Initialize thread context: keep real OS stack, segment selectors, and flags;
        // zero general-purpose volatile registers for a clean initial REPL state.
        instance.refresh_context()?;
        {
            let ctx = &mut instance.last_ctx.0;
            ctx.Rax = 0;
            ctx.Rbx = 0;
            ctx.Rcx = 0;
            ctx.Rdx = 0;
            ctx.Rsi = 0;
            ctx.Rdi = 0;
            ctx.R8 = 0;
            ctx.R9 = 0;
            ctx.R10 = 0;
            ctx.R11 = 0;
            ctx.R12 = 0;
            ctx.R13 = 0;
            ctx.R14 = 0;
            ctx.R15 = 0;
            // Align RSP to 16-byte boundary with headroom below initial loader frame.
            let aligned_rsp = (ctx.Rsp & !0xFu64).saturating_sub(0x80);
            ctx.Rsp = aligned_rsp;
            ctx.Rbp = aligned_rsp;
            ctx.Rip = instance.code_base;
        }
        instance.apply_context()?;

        Ok(instance)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn code_base(&self) -> u64 {
        self.code_base
    }

    pub fn teb_address(&self) -> Option<u64> {
        self.teb_address
    }

    pub fn exports(&self) -> &[ExportedSymbol] {
        &self.exports
    }

    pub fn drain_output(&self) -> Vec<u8> {
        let mut collected = Vec::new();
        if self.stdout_read.is_null() {
            return collected;
        }
        let mut chunk = [0u8; 4096];
        loop {
            let mut avail = 0u32;
            let ok = unsafe {
                PeekNamedPipe(
                    self.stdout_read,
                    null_mut(),
                    0,
                    null_mut(),
                    &mut avail,
                    null_mut(),
                )
            };
            if ok == 0 || avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(chunk.len()) as u32;
            let mut read = 0u32;
            let ok_read = unsafe {
                ReadFile(
                    self.stdout_read,
                    chunk.as_mut_ptr(),
                    to_read,
                    &mut read,
                    null_mut(),
                )
            };
            if ok_read == 0 || read == 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..read as usize]);
        }
        collected
    }

    pub fn resolve_symbols(&self, asm_line: &str) -> String {
        resolve_symbols_in_asm(asm_line, &self.exports, &self.export_map)
    }

    pub fn execute(&mut self, bytes: &[u8]) -> Result<(), String> {
        if let Some(code) = self.exited {
            return Err(format!("child process already exited (code {})", code));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() >= PAGE_SIZE {
            return Err(format!(
                "assembled instruction exceeds {} byte buffer",
                PAGE_SIZE - 1
            ));
        }

        // DEP + W^X: switch code page RW -> write bytes + int3 (0xCC) -> switch RX -> flush icache.
        let mut payload = Vec::with_capacity(bytes.len() + 1);
        payload.extend_from_slice(bytes);
        payload.push(0xCC); // int3 sentinel

        self.write_code_page(&payload)?;

        // Point RIP to code_base and resume execution.
        self.last_ctx.0.Rip = self.code_base;
        self.apply_context()?;

        let cont = unsafe { ContinueDebugEvent(self.pid, self.last_event_tid, DBG_CONTINUE) };
        if cont == 0 {
            return Err(format!(
                "ContinueDebugEvent failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        let deadline = Instant::now() + EXEC_TIMEOUT;
        let expected_bp = self.code_base + bytes.len() as u64;

        loop {
            let now = Instant::now();
            if now >= deadline {
                self.break_on_timeout();
                return Err("execution timed out (10s)".to_string());
            }
            let wait_ms = (deadline - now).as_millis().min(250) as u32;

            let mut ev: DEBUG_EVENT = unsafe { zeroed() };
            let got = unsafe { WaitForDebugEvent(&mut ev, wait_ms) };
            if got == 0 {
                continue;
            }

            match ev.dwDebugEventCode {
                EXCEPTION_DEBUG_EVENT => {
                    let exc = unsafe { ev.u.Exception.ExceptionRecord };
                    let exc_code = exc.ExceptionCode;
                    let exc_addr = exc.ExceptionAddress as u64;

                    if ev.dwThreadId == self.main_tid {
                        self.last_event_tid = ev.dwThreadId;
                        self.refresh_context()?;

                        if exc_code == EXCEPTION_BREAKPOINT {
                            // Normalize RIP to the breakpoint address (exact end of instruction).
                            self.last_ctx.0.Rip = if exc_addr == expected_bp {
                                expected_bp
                            } else {
                                exc_addr
                            };
                            return Ok(());
                        }

                        // Leave child paused on exception so the next instruction can recover cleanly.
                        return Err(format!(
                            "exception 0x{:08x} at 0x{:016x}",
                            exc_code as u32, exc_addr
                        ));
                    } else {
                        // Secondary thread (e.g., created via CreateThread): keep it running.
                        let status = if exc_code == EXCEPTION_BREAKPOINT {
                            DBG_CONTINUE
                        } else {
                            DBG_EXCEPTION_NOT_HANDLED
                        };
                        unsafe {
                            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
                        }
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    let exit_code = unsafe { ev.u.ExitProcess.dwExitCode };
                    self.exited = Some(exit_code);
                    unsafe {
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    }
                    return Err(format!("child process exited with code {}", exit_code));
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let hfile = unsafe { ev.u.LoadDll.hFile };
                    if !hfile.is_null() && hfile != INVALID_HANDLE_VALUE {
                        unsafe {
                            CloseHandle(hfile);
                        }
                    }
                    unsafe {
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    }
                }
                _ => unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                },
            }
        }
    }

    pub fn reg_read(&self, reg_name: &str) -> Result<u64, String> {
        let c = &self.last_ctx.0;
        let val = match reg_name {
            "rax" => c.Rax,
            "rbx" => c.Rbx,
            "rcx" => c.Rcx,
            "rdx" => c.Rdx,
            "rsi" => c.Rsi,
            "rdi" => c.Rdi,
            "r8" => c.R8,
            "r9" => c.R9,
            "r10" => c.R10,
            "r11" => c.R11,
            "r12" => c.R12,
            "r13" => c.R13,
            "r14" => c.R14,
            "r15" => c.R15,
            "rip" => c.Rip,
            "rbp" => c.Rbp,
            "rsp" => c.Rsp,
            "flags" => u64::from(c.EFlags),
            "cs" => u64::from(c.SegCs),
            "ss" => u64::from(c.SegSs),
            "ds" => u64::from(c.SegDs),
            "es" => u64::from(c.SegEs),
            "fs" => u64::from(c.SegFs),
            "gs" => u64::from(c.SegGs),
            _ => return Err(format!("unsupported register: {}", reg_name)),
        };
        Ok(val)
    }

    pub fn reg_write(&mut self, reg_name: &str, value: u64) -> Result<(), String> {
        let c = &mut self.last_ctx.0;
        match reg_name {
            "rax" => c.Rax = value,
            "rbx" => c.Rbx = value,
            "rcx" => c.Rcx = value,
            "rdx" => c.Rdx = value,
            "rsi" => c.Rsi = value,
            "rdi" => c.Rdi = value,
            "r8" => c.R8 = value,
            "r9" => c.R9 = value,
            "r10" => c.R10 = value,
            "r11" => c.R11 = value,
            "r12" => c.R12 = value,
            "r13" => c.R13 = value,
            "r14" => c.R14 = value,
            "r15" => c.R15 = value,
            "rip" => c.Rip = value,
            "rbp" => c.Rbp = value,
            "rsp" => c.Rsp = value,
            "flags" => c.EFlags = value as u32,
            _ => return Err(format!("cannot write register: {}", reg_name)),
        }
        self.apply_context()
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; size];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                self.process_handle,
                address as *const c_void,
                buf.as_mut_ptr().cast(),
                size,
                &mut read,
            )
        };
        if ok == 0 || read < size {
            return Err(format!(
                "ReadProcessMemory(0x{:016x}, {}) failed (read={}, err={})",
                address,
                size,
                read,
                unsafe { GetLastError() }
            ));
        }
        Ok(buf)
    }

    fn wait_initial_breakpoint(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if Instant::now() >= deadline {
                return Err("timed out waiting for child initial breakpoint".to_string());
            }
            let mut ev: DEBUG_EVENT = unsafe { zeroed() };
            let got = unsafe { WaitForDebugEvent(&mut ev, 250) };
            if got == 0 {
                continue;
            }
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let hfile = unsafe { ev.u.CreateProcessInfo.hFile };
                    if !hfile.is_null() && hfile != INVALID_HANDLE_VALUE {
                        unsafe {
                            CloseHandle(hfile);
                        }
                    }
                    unsafe {
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    }
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let hfile = unsafe { ev.u.LoadDll.hFile };
                    if !hfile.is_null() && hfile != INVALID_HANDLE_VALUE {
                        unsafe {
                            CloseHandle(hfile);
                        }
                    }
                    unsafe {
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    }
                }
                EXCEPTION_DEBUG_EVENT => {
                    let code = unsafe { ev.u.Exception.ExceptionRecord.ExceptionCode };
                    if code == EXCEPTION_BREAKPOINT {
                        self.last_event_tid = ev.dwThreadId;
                        return Ok(());
                    }
                    unsafe {
                        ContinueDebugEvent(
                            ev.dwProcessId,
                            ev.dwThreadId,
                            DBG_EXCEPTION_NOT_HANDLED,
                        );
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    let exit_code = unsafe { ev.u.ExitProcess.dwExitCode };
                    self.exited = Some(exit_code);
                    unsafe {
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    }
                    return Err(format!(
                        "child process exited before initialization (code {})",
                        exit_code
                    ));
                }
                _ => unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                },
            }
        }
    }

    fn setup_exports(&mut self) -> Result<(), String> {
        let iat_base = self.code_base + PAGE_SIZE as u64;
        let trampoline_base = self.code_base + (PAGE_SIZE * 2) as u64;

        // Preload search DLLs in the parent process; system DLLs share identical base addresses
        // across processes within the same Windows boot session.
        let mut dll_handles: Vec<(&'static str, *mut c_void)> = Vec::new();
        for &dll in SEARCH_DLLS {
            let cname = CString::new(dll).map_err(|e| e.to_string())?;
            let h = unsafe { LoadLibraryA(cname.as_ptr().cast()) };
            if !h.is_null() {
                dll_handles.push((dll, h));
            }
        }

        let mut iat_bytes = Vec::with_capacity(EXPORTED_FUNCTIONS.len() * 8);
        let mut tramp_bytes = Vec::with_capacity(EXPORTED_FUNCTIONS.len() * TRAMPOLINE_STRIDE);

        for &func_name in EXPORTED_FUNCTIONS {
            let cfunc = CString::new(func_name).map_err(|e| e.to_string())?;
            let mut resolved = None;
            for &(dll, hmod) in &dll_handles {
                let proc = unsafe { GetProcAddress(hmod, cfunc.as_ptr().cast()) };
                if let Some(f) = proc {
                    resolved = Some((dll, f as usize as u64));
                    break;
                }
            }

            if let Some((dll, target_addr)) = resolved {
                let idx = self.exports.len();
                let iat_slot = iat_base + (idx * 8) as u64;
                let tramp_addr = trampoline_base + (idx * TRAMPOLINE_STRIDE) as u64;

                // Encode `jmp qword ptr [rip + rel32]` (FF 25 <rel32>) + 2 NOPs.
                // RIP after the 6-byte instruction is `tramp_addr + 6`.
                let rel32 = (iat_slot as i64 - (tramp_addr as i64 + 6)) as i32;
                iat_bytes.extend_from_slice(&target_addr.to_le_bytes());
                tramp_bytes.push(0xFF);
                tramp_bytes.push(0x25);
                tramp_bytes.extend_from_slice(&rel32.to_le_bytes());
                tramp_bytes.push(0x90);
                tramp_bytes.push(0x90);

                self.export_map.insert(func_name, idx);
                self.exports.push(ExportedSymbol {
                    name: func_name,
                    dll,
                    target_addr,
                    trampoline_addr: tramp_addr,
                });
            }
        }

        if !iat_bytes.is_empty() {
            self.write_remote(iat_base, &iat_bytes)?;
            let mut old_prot = 0u32;
            let ok = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    iat_base as *const c_void,
                    PAGE_SIZE,
                    PAGE_READONLY,
                    &mut old_prot,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "VirtualProtectEx(IAT -> RO) failed with Win32 error {}",
                    unsafe { GetLastError() }
                ));
            }
        }

        if !tramp_bytes.is_empty() {
            self.write_remote(trampoline_base, &tramp_bytes)?;
            let mut old_prot = 0u32;
            let ok = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    trampoline_base as *const c_void,
                    PAGE_SIZE,
                    PAGE_EXECUTE_READ,
                    &mut old_prot,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "VirtualProtectEx(trampolines -> RX) failed with Win32 error {}",
                    unsafe { GetLastError() }
                ));
            }
            unsafe {
                FlushInstructionCache(
                    self.process_handle,
                    trampoline_base as *const c_void,
                    tramp_bytes.len(),
                );
            }
        }

        Ok(())
    }

    fn write_code_page(&self, payload: &[u8]) -> Result<(), String> {
        let mut old_prot = 0u32;
        let ok_rw = unsafe {
            VirtualProtectEx(
                self.process_handle,
                self.code_base as *const c_void,
                PAGE_SIZE,
                PAGE_READWRITE,
                &mut old_prot,
            )
        };
        if ok_rw == 0 {
            return Err(format!(
                "VirtualProtectEx(code -> RW) failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        self.write_remote(self.code_base, payload)?;

        let ok_rx = unsafe {
            VirtualProtectEx(
                self.process_handle,
                self.code_base as *const c_void,
                PAGE_SIZE,
                PAGE_EXECUTE_READ,
                &mut old_prot,
            )
        };
        if ok_rx == 0 {
            return Err(format!(
                "VirtualProtectEx(code -> RX) failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        unsafe {
            FlushInstructionCache(
                self.process_handle,
                self.code_base as *const c_void,
                payload.len(),
            );
        }
        Ok(())
    }

    fn write_remote(&self, address: u64, data: &[u8]) -> Result<(), String> {
        let mut written = 0usize;
        let ok = unsafe {
            WriteProcessMemory(
                self.process_handle,
                address as *const c_void,
                data.as_ptr().cast(),
                data.len(),
                &mut written,
            )
        };
        if ok == 0 || written != data.len() {
            return Err(format!(
                "WriteProcessMemory(0x{:016x}, {}) failed (written={}, err={})",
                address,
                data.len(),
                written,
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    fn refresh_context(&mut self) -> Result<(), String> {
        self.last_ctx.0.ContextFlags = CONTEXT_MASK;
        let ok = unsafe { GetThreadContext(self.thread_handle, &mut self.last_ctx.0) };
        if ok == 0 {
            return Err(format!(
                "GetThreadContext failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    fn apply_context(&mut self) -> Result<(), String> {
        self.last_ctx.0.ContextFlags = CONTEXT_MASK;
        let ok = unsafe { SetThreadContext(self.thread_handle, &self.last_ctx.0) };
        if ok == 0 {
            return Err(format!(
                "SetThreadContext failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    fn break_on_timeout(&mut self) {
        unsafe {
            DebugBreakProcess(self.process_handle);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let mut ev: DEBUG_EVENT = unsafe { zeroed() };
            let got = unsafe { WaitForDebugEvent(&mut ev, 100) };
            if got == 0 {
                continue;
            }
            if ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
                self.last_event_tid = ev.dwThreadId;
                let _ = self.refresh_context();
                return;
            }
            unsafe {
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            }
        }
    }
}

impl Drop for NativeWin64 {
    fn drop(&mut self) {
        if self.code_base != 0 && self.exited.is_none() {
            unsafe {
                VirtualFreeEx(
                    self.process_handle,
                    self.code_base as *mut c_void,
                    0,
                    MEM_RELEASE,
                );
            }
        }
        if self.exited.is_none() && !self.process_handle.is_null() {
            unsafe {
                TerminateProcess(self.process_handle, 0);
            }
        }
        if !self.thread_handle.is_null() {
            unsafe {
                CloseHandle(self.thread_handle);
            }
        }
        if !self.process_handle.is_null() {
            unsafe {
                CloseHandle(self.process_handle);
            }
        }
        if !self.job_handle.is_null() {
            unsafe {
                CloseHandle(self.job_handle);
            }
        }
        if !self.stdout_read.is_null() {
            unsafe {
                CloseHandle(self.stdout_read);
            }
        }
    }
}

fn create_kill_on_close_job(process: HANDLE) -> HANDLE {
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return null_mut();
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 || AssignProcessToJobObject(job, process) == 0 {
            CloseHandle(job);
            return null_mut();
        }
        job
    }
}

fn query_thread_teb(thread_handle: HANDLE) -> Option<u64> {
    let ntdll = CString::new("ntdll.dll").ok()?;
    let func = CString::new("NtQueryInformationThread").ok()?;
    unsafe {
        let hmod = LoadLibraryA(ntdll.as_ptr().cast());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, func.as_ptr().cast())?;
        let query_fn: NtQueryInformationThreadFn = std::mem::transmute(proc);
        let mut info: ThreadBasicInformation = zeroed();
        let status = query_fn(
            thread_handle,
            0, // ThreadBasicInformation
            (&raw mut info).cast(),
            size_of::<ThreadBasicInformation>() as u32,
            null_mut(),
        );
        if status == 0 && !info.teb_base_address.is_null() {
            Some(info.teb_base_address as usize as u64)
        } else {
            None
        }
    }
}

/// Replace exported Windows API symbol names inside an assembly line with hex addresses.
///
/// - Direct control transfers (`call Sym`, `jmp Sym`, etc.) use the local `trampoline_addr`
///   so x86-64 `rel32` encoding always succeeds regardless of ASLR distance.
/// - All other operands (e.g., `mov rax, Sym`) use the real DLL `target_addr`.
pub fn resolve_symbols_in_asm(
    asm_line: &str,
    exports: &[ExportedSymbol],
    export_map: &HashMap<&'static str, usize>,
) -> String {
    if exports.is_empty() {
        return asm_line.to_string();
    }

    asm_line
        .split(';')
        .map(|stmt| resolve_symbols_in_statement(stmt, exports, export_map))
        .collect::<Vec<_>>()
        .join(";")
}

fn resolve_symbols_in_statement(
    stmt: &str,
    exports: &[ExportedSymbol],
    export_map: &HashMap<&'static str, usize>,
) -> String {
    let trimmed = stmt.trim_start();
    let mnemonic = trimmed
        .split(|c: char| c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let use_trampoline = matches!(
        mnemonic.as_str(),
        "call" | "callq" | "jmp" | "jmpq" | "je" | "jne" | "jz" | "jnz"
    );

    let mut out = String::with_capacity(stmt.len());
    let mut chars = stmt.char_indices().peekable();
    let mut in_quote: Option<char> = None;

    while let Some((start, ch)) = chars.next() {
        if let Some(q) = in_quote {
            out.push(ch);
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            out.push(ch);
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut end = start + ch.len_utf8();
            while let Some(&(idx, next_ch)) = chars.peek() {
                if next_ch.is_ascii_alphanumeric() || next_ch == '_' {
                    end = idx + next_ch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            let ident = &stmt[start..end];
            if let Some(&sym_idx) = export_map.get(ident) {
                let sym = &exports[sym_idx];
                let addr = if use_trampoline {
                    sym.trampoline_addr
                } else {
                    sym.target_addr
                };
                out.push_str(&format!("0x{:x}", addr));
            } else {
                out.push_str(ident);
            }
        } else {
            out.push(ch);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_symbols_trampoline_vs_target() {
        let exports = vec![
            ExportedSymbol {
                name: "VirtualAlloc",
                dll: "kernelbase.dll",
                target_addr: 0x7ff0_1234_5678,
                trampoline_addr: 0x0001_0000_2000,
            },
            ExportedSymbol {
                name: "Sleep",
                dll: "kernelbase.dll",
                target_addr: 0x7ff0_abcd_0000,
                trampoline_addr: 0x0001_0000_2008,
            },
        ];
        let mut map = HashMap::new();
        map.insert("VirtualAlloc", 0);
        map.insert("Sleep", 1);

        assert_eq!(
            resolve_symbols_in_asm("call VirtualAlloc", &exports, &map),
            "call 0x100002000"
        );
        assert_eq!(
            resolve_symbols_in_asm("mov rax, VirtualAlloc", &exports, &map),
            "mov rax, 0x7ff012345678"
        );
        assert_eq!(
            resolve_symbols_in_asm("mov rcx, 10; call Sleep", &exports, &map),
            "mov rcx, 10; call 0x100002008"
        );
        assert_eq!(
            resolve_symbols_in_asm("mov rax, rbx", &exports, &map),
            "mov rax, rbx"
        );
    }

    #[test]
    fn test_all_requested_exports_resolve_in_native_child() {
        let child = NativeWin64::spawn().expect("spawn native child");
        for &name in EXPORTED_FUNCTIONS {
            assert!(
                child.export_map.contains_key(name),
                "expected Windows API export '{}' to be resolved",
                name
            );
        }
        assert!(child.teb_address().is_some());
    }
}
