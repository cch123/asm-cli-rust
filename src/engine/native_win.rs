use std::collections::HashMap;
use std::ffi::{CString, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
    EXCEPTION_BREAKPOINT, EXCEPTION_ILLEGAL_INSTRUCTION, GENERIC_WRITE, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_FLOATING_POINT_AMD64, CONTEXT_INTEGER_AMD64,
    CONTEXT_SEGMENTS_AMD64, CREATE_PROCESS_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT,
    DebugBreakProcess, DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
    FlushInstructionCache, GetThreadContext, LOAD_DLL_DEBUG_EVENT, ReadProcessMemory,
    SetThreadContext, WaitForDebugEvent, WriteProcessMemory,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
    PostQueuedCompletionStatus,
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
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, CreatePipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DEBUG_ONLY_THIS_PROCESS, INFINITE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOW, Sleep, TerminateProcess,
};

const PAGE_SIZE: usize = 0x1000;
const TEXT_SECTION_SIZE: usize = 0x10000; // 64 KiB persistent .text + scratch slot
const IAT_OFFSET: usize = TEXT_SECTION_SIZE; // +0x10000 (4 KiB RO)
const TRAMPOLINE_OFFSET: usize = IAT_OFFSET + PAGE_SIZE; // +0x11000 (4 KiB RX)
const STATIC_SECTION_SIZE: usize = 0x10000; // 64 KiB per static section (.rodata/.data/.bss)
const RODATA_OFFSET: usize = 0x20000;
const DATA_OFFSET: usize = 0x30000;
const BSS_OFFSET: usize = 0x40000;
const ARENA_SIZE: usize = BSS_OFFSET + STATIC_SECTION_SIZE; // 320 KiB total arena
const EXEC_TIMEOUT: Duration = Duration::from_secs(10);
const TRAMPOLINE_STRIDE: usize = 8; // 6-byte `jmp [rip+disp32]` + 2-byte nop padding

const CONTEXT_MASK: u32 = CONTEXT_CONTROL_AMD64
    | CONTEXT_INTEGER_AMD64
    | CONTEXT_SEGMENTS_AMD64
    | CONTEXT_FLOATING_POINT_AMD64;
const IOCP_KEY_STDOUT: usize = 1;
const IOCP_KEY_EXEC_DONE: usize = 2;
const IOCP_KEY_USER: usize = 3;

static PIPE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

/// Thread-safe handle to wake the Windows IOCP event loop (e.g. from console keyboard input).
#[derive(Clone)]
pub struct IocpNotifier {
    iocp: SendHandle,
}

impl IocpNotifier {
    pub fn notify(&self) {
        unsafe {
            PostQueuedCompletionStatus(self.iocp.0, 0, IOCP_KEY_USER, null_mut());
        }
    }
}

/// Completion events delivered by the Windows IOCP Proactor (`GetQueuedCompletionStatus`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IocpEvent {
    Stdout(Vec<u8>),
    ExecDone(Result<(), String>),
    UserWakeup,
}

struct OverlappedRead {
    overlapped: OVERLAPPED,
    buf: [u8; 4096],
    pending: bool,
}

struct ExecCompletion {
    result: Result<(), String>,
    ctx: AlignedContext,
    exited: Option<u32>,
}

enum DebugCmd {
    Run {
        entry_rip: u64,
        expected_bp: u64,
        ctx: Box<AlignedContext>,
        sync_done: Option<mpsc::Sender<ExecCompletion>>,
    },
    Shutdown,
}

struct SpawnInit {
    pid: u32,
    process_handle: SendHandle,
    thread_handle: SendHandle,
    initial_ctx: AlignedContext,
}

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
    iocp: HANDLE,
    stdin_write: HANDLE,
    stdout_read: HANDLE,
    stdout_ov: Box<OverlappedRead>,
    pending_stdout: Vec<u8>,
    cmd_tx: Option<mpsc::Sender<DebugCmd>>,
    dbg_thread: Option<JoinHandle<()>>,
    shared_completion: Arc<Mutex<Option<ExecCompletion>>>,
    interrupt_flag: Arc<AtomicBool>,
    pid: u32,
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

        let cmd_wide: Vec<u16> = format!("\"{}\" --internal-stub", exe_path.display())
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let app_wide: Vec<u16> = exe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // Create IOCP Proactor completion queue (single consumer: main thread).
        let iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        if iocp.is_null() {
            return Err(format!(
                "CreateIoCompletionPort failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        // Create Overlapped Named Pipe for child stdout/stderr and bind parent end directly to IOCP.
        let pipe_seq = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pipe_name = format!(
            r"\\.\pipe\asm-cli-rust-out-{}-{}",
            std::process::id(),
            pipe_seq
        );
        let pipe_name_wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

        let stdout_read = unsafe {
            CreateNamedPipeW(
                pipe_name_wide.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                null(),
            )
        };
        if stdout_read == INVALID_HANDLE_VALUE || stdout_read.is_null() {
            unsafe {
                CloseHandle(iocp);
            }
            return Err(format!(
                "CreateNamedPipeW(stdout) failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        let bound = unsafe { CreateIoCompletionPort(stdout_read, iocp, IOCP_KEY_STDOUT, 0) };
        if bound.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                CloseHandle(stdout_read);
                CloseHandle(iocp);
            }
            return Err(format!(
                "CreateIoCompletionPort(stdout) failed with Win32 error {}",
                err
            ));
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let stdout_write = unsafe {
            CreateFileW(
                pipe_name_wide.as_ptr(),
                GENERIC_WRITE,
                0,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if stdout_write == INVALID_HANDLE_VALUE || stdout_write.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                CloseHandle(stdout_read);
                CloseHandle(iocp);
            }
            return Err(format!(
                "CreateFileW(stdout pipe client) failed with Win32 error {}",
                err
            ));
        }

        let mut stdin_read: HANDLE = null_mut();
        let mut stdin_write: HANDLE = null_mut();
        if unsafe { CreatePipe(&mut stdin_read, &mut stdin_write, &sa, 0) } == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                CloseHandle(stdout_write);
                CloseHandle(stdout_read);
                CloseHandle(iocp);
            }
            return Err(format!("CreatePipe(stdin) failed with Win32 error {}", err));
        }
        unsafe {
            SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0);
        }

        // Spawn dedicated Win32 Debug API thread (strict thread affinity for CreateProcessW / WaitForDebugEvent / ContinueDebugEvent).
        let (cmd_tx, cmd_rx) = mpsc::channel::<DebugCmd>();
        let (init_tx, init_rx) = mpsc::channel::<Result<SpawnInit, String>>();
        let shared_completion = Arc::new(Mutex::new(None));
        let interrupt_flag = Arc::new(AtomicBool::new(false));

        let dbg_iocp = SendHandle(iocp);
        let dbg_stdout_write = SendHandle(stdout_write);
        let dbg_stdin_read = SendHandle(stdin_read);
        let dbg_completion = Arc::clone(&shared_completion);
        let dbg_interrupt = Arc::clone(&interrupt_flag);

        let dbg_thread = thread::Builder::new()
            .name("win64-debugger".to_string())
            .spawn(move || {
                debugger_thread_main(
                    app_wide,
                    cmd_wide,
                    dbg_stdout_write,
                    dbg_stdin_read,
                    dbg_iocp,
                    cmd_rx,
                    init_tx,
                    dbg_completion,
                    dbg_interrupt,
                );
            })
            .map_err(|e| format!("failed to spawn debugger thread: {}", e))?;

        let init = match init_rx.recv() {
            Ok(Ok(init)) => init,
            Ok(Err(err)) => {
                let _ = dbg_thread.join();
                unsafe {
                    CloseHandle(stdin_write);
                    CloseHandle(stdout_read);
                    CloseHandle(iocp);
                }
                return Err(err);
            }
            Err(_) => {
                let _ = dbg_thread.join();
                unsafe {
                    CloseHandle(stdin_write);
                    CloseHandle(stdout_read);
                    CloseHandle(iocp);
                }
                return Err("debugger thread exited during startup".to_string());
            }
        };

        let job_handle = create_kill_on_close_job(init.process_handle.0);

        let mut instance = Self {
            process_handle: init.process_handle.0,
            thread_handle: init.thread_handle.0,
            job_handle,
            iocp,
            stdin_write,
            stdout_read,
            stdout_ov: Box::new(OverlappedRead {
                overlapped: unsafe { zeroed() },
                buf: [0u8; 4096],
                pending: false,
            }),
            pending_stdout: Vec::new(),
            cmd_tx: Some(cmd_tx),
            dbg_thread: Some(dbg_thread),
            shared_completion,
            interrupt_flag,
            pid: init.pid,
            code_base: 0,
            exports: Vec::new(),
            export_map: HashMap::new(),
            last_ctx: init.initial_ctx,
            exited: None,
            teb_address: None,
        };

        // Arm the initial overlapped ReadFile on child stdout/stderr (kernel auto-posts to IOCP).
        instance.arm_stdout_read()?;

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

        // Lock .rodata/.rdata section to PAGE_READONLY (DEP + real read-only protection).
        let mut old_prot = 0u32;
        let ok_ro = unsafe {
            VirtualProtectEx(
                instance.process_handle,
                (instance.code_base + RODATA_OFFSET as u64) as *const c_void,
                STATIC_SECTION_SIZE,
                PAGE_READONLY,
                &mut old_prot,
            )
        };
        if ok_ro == 0 {
            return Err(format!(
                "VirtualProtectEx(.rodata -> RO) failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        // Query real TEB (GS_BASE) of the child thread.
        instance.teb_address = query_thread_teb(instance.thread_handle);

        // Initialize thread context: keep real OS stack, segment selectors, and flags;
        // zero general-purpose volatile registers for a clean initial REPL state.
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

    pub fn static_layout(&self) -> super::statics::StaticLayout {
        super::statics::StaticLayout {
            rodata_base: self.code_base + RODATA_OFFSET as u64,
            rodata_size: STATIC_SECTION_SIZE,
            data_base: self.code_base + DATA_OFFSET as u64,
            data_size: STATIC_SECTION_SIZE,
            bss_base: self.code_base + BSS_OFFSET as u64,
            bss_size: STATIC_SECTION_SIZE,
        }
    }

    pub fn write_static_mem(
        &self,
        section: super::statics::SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if section == super::statics::SectionKind::Rodata {
            let ro_base = self.code_base + RODATA_OFFSET as u64;
            let mut old_prot = 0u32;
            let ok_rw = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    ro_base as *const c_void,
                    STATIC_SECTION_SIZE,
                    PAGE_READWRITE,
                    &mut old_prot,
                )
            };
            if ok_rw == 0 {
                return Err(format!(
                    "VirtualProtectEx(.rodata -> RW) failed with Win32 error {}",
                    unsafe { GetLastError() }
                ));
            }
            let write_res = self.write_remote(address, data);
            let ok_ro = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    ro_base as *const c_void,
                    STATIC_SECTION_SIZE,
                    PAGE_READONLY,
                    &mut old_prot,
                )
            };
            write_res?;
            if ok_ro == 0 {
                return Err(format!(
                    "VirtualProtectEx(.rodata -> RO) failed with Win32 error {}",
                    unsafe { GetLastError() }
                ));
            }
            Ok(())
        } else {
            self.write_remote(address, data)
        }
    }

    pub fn teb_address(&self) -> Option<u64> {
        self.teb_address
    }

    pub fn exports(&self) -> &[ExportedSymbol] {
        &self.exports
    }

    pub fn iocp_notifier(&self) -> IocpNotifier {
        IocpNotifier {
            iocp: SendHandle(self.iocp),
        }
    }

    fn arm_stdout_read(&mut self) -> Result<(), String> {
        if self.stdout_ov.pending || self.stdout_read.is_null() {
            return Ok(());
        }
        self.stdout_ov.overlapped = unsafe { zeroed() };
        let ok = unsafe {
            ReadFile(
                self.stdout_read,
                self.stdout_ov.buf.as_mut_ptr(),
                self.stdout_ov.buf.len() as u32,
                null_mut(),
                &raw mut self.stdout_ov.overlapped,
            )
        };
        if ok != 0 {
            // Even on synchronous completion, Windows posts the completion packet to IOCP.
            self.stdout_ov.pending = true;
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            self.stdout_ov.pending = true;
            Ok(())
        } else if err == ERROR_BROKEN_PIPE {
            self.stdout_ov.pending = false;
            Ok(())
        } else {
            Err(format!("overlapped ReadFile(stdout) failed: {}", err))
        }
    }

    /// Block on the Windows IOCP queue (`timeout_ms = INFINITE` for zero-polling Proactor wait).
    pub fn wait_iocp_event(&mut self, timeout_ms: u32) -> Option<IocpEvent> {
        loop {
            let mut bytes = 0u32;
            let mut key = 0usize;
            let mut ov_ptr: *mut OVERLAPPED = null_mut();
            let ok = unsafe {
                GetQueuedCompletionStatus(self.iocp, &mut bytes, &mut key, &mut ov_ptr, timeout_ms)
            };
            if ok == 0 && ov_ptr.is_null() {
                return None;
            }
            match key {
                IOCP_KEY_STDOUT => {
                    self.stdout_ov.pending = false;
                    if ok != 0 && bytes > 0 {
                        let chunk = self.stdout_ov.buf[..bytes as usize].to_vec();
                        let _ = self.arm_stdout_read();
                        return Some(IocpEvent::Stdout(chunk));
                    }
                    if timeout_ms == 0 {
                        return None;
                    }
                }
                IOCP_KEY_EXEC_DONE => {
                    let comp = self
                        .shared_completion
                        .lock()
                        .ok()
                        .and_then(|mut guard| guard.take());
                    if let Some(comp) = comp {
                        self.last_ctx = comp.ctx;
                        if comp.exited.is_some() {
                            self.exited = comp.exited;
                        }
                        return Some(IocpEvent::ExecDone(comp.result));
                    }
                    if timeout_ms == 0 {
                        return None;
                    }
                }
                IOCP_KEY_USER => return Some(IocpEvent::UserWakeup),
                _ => {
                    if timeout_ms == 0 {
                        return None;
                    }
                }
            }
        }
    }

    /// Non-blocking drain of all completed child stdout/stderr packets currently in the IOCP.
    pub fn drain_output(&mut self) -> Vec<u8> {
        let mut collected = std::mem::take(&mut self.pending_stdout);
        loop {
            let mut bytes = 0u32;
            let mut key = 0usize;
            let mut ov_ptr: *mut OVERLAPPED = null_mut();
            let ok = unsafe {
                GetQueuedCompletionStatus(self.iocp, &mut bytes, &mut key, &mut ov_ptr, 0)
            };
            if ok == 0 && ov_ptr.is_null() {
                break;
            }
            match key {
                IOCP_KEY_STDOUT => {
                    self.stdout_ov.pending = false;
                    if ok != 0 && bytes > 0 {
                        collected.extend_from_slice(&self.stdout_ov.buf[..bytes as usize]);
                        let _ = self.arm_stdout_read();
                    }
                }
                IOCP_KEY_EXEC_DONE => {
                    // Re-post so async callers never miss an ExecDone notification.
                    unsafe {
                        PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_EXEC_DONE, null_mut());
                    }
                    break;
                }
                IOCP_KEY_USER => {
                    unsafe {
                        PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_USER, null_mut());
                    }
                    break;
                }
                _ => break,
            }
        }
        collected
    }

    pub fn write_stdin(&self, data: &[u8]) -> Result<usize, String> {
        if self.stdin_write.is_null() {
            return Err("child stdin pipe is not open".to_string());
        }
        if let Some(code) = self.exited {
            return Err(format!("child process already exited (code {})", code));
        }
        let mut total = 0usize;
        while total < data.len() {
            let chunk = &data[total..];
            let to_write = chunk.len().min(u32::MAX as usize) as u32;
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.stdin_write,
                    chunk.as_ptr(),
                    to_write,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "WriteFile(stdin) failed with Win32 error {}",
                    unsafe { GetLastError() }
                ));
            }
            if written == 0 {
                break;
            }
            total += written as usize;
        }
        Ok(total)
    }

    pub fn resolve_symbols(&self, asm_line: &str) -> String {
        resolve_symbols_in_asm(asm_line, &self.exports, &self.export_map)
    }

    pub fn write_code_at(&self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > TEXT_SECTION_SIZE)
        {
            return Err(format!(
                "code exceeds {} byte .text section",
                TEXT_SECTION_SIZE
            ));
        }
        self.write_code_slice(offset, bytes)
    }

    pub fn start_execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<u64, String> {
        if let Some(code) = self.exited {
            return Err(format!("child process already exited (code {})", code));
        }
        if offset
            .checked_add(bytes.len() + 1)
            .is_none_or(|end| end > TEXT_SECTION_SIZE)
        {
            return Err(format!(
                "assembled instruction exceeds {} byte .text section",
                TEXT_SECTION_SIZE
            ));
        }

        // DEP + W^X: switch .text RW -> write bytes + int3 (0xCC) at offset -> switch RX -> flush icache.
        let mut payload = Vec::with_capacity(bytes.len() + 1);
        payload.extend_from_slice(bytes);
        payload.push(0xCC); // int3 sentinel

        self.write_code_slice(offset, &payload)?;

        let entry_rip = self.code_base + offset as u64;
        let expected_bp = entry_rip + bytes.len() as u64;
        self.last_ctx.0.Rip = entry_rip;
        self.interrupt_flag.store(false, Ordering::Release);
        if let Ok(mut guard) = self.shared_completion.lock() {
            *guard = None;
        }

        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "debugger thread is not running".to_string())?;
        tx.send(DebugCmd::Run {
            entry_rip,
            expected_bp,
            ctx: Box::new(self.last_ctx),
            sync_done: None,
        })
        .map_err(|_| "debugger thread channel closed".to_string())?;

        Ok(expected_bp)
    }

    pub fn poll_execute(&mut self, _expected_bp: u64, wait_ms: u32) -> super::machine::ExecPoll {
        let deadline = Instant::now() + Duration::from_millis(u64::from(wait_ms));
        loop {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            match self.wait_iocp_event(remaining) {
                Some(IocpEvent::ExecDone(res)) => return super::machine::ExecPoll::Finished(res),
                Some(IocpEvent::Stdout(bytes)) => {
                    self.pending_stdout.extend_from_slice(&bytes);
                    if remaining == 0 {
                        return super::machine::ExecPoll::Running;
                    }
                }
                Some(IocpEvent::UserWakeup) => {
                    // Re-post user wakeup for the TUI event loop.
                    unsafe {
                        PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_USER, null_mut());
                    }
                    return super::machine::ExecPoll::Running;
                }
                None => return super::machine::ExecPoll::Running,
            }
        }
    }

    /// Trigger an asynchronous break into the running child (debugger thread posts `ExecDone` to IOCP).
    pub fn request_interrupt(&self) {
        self.interrupt_flag.store(true, Ordering::Release);
        if !self.process_handle.is_null() {
            unsafe {
                DebugBreakProcess(self.process_handle);
            }
        }
    }

    /// Interrupt a running child and wait for the debugger thread to finish stopping it.
    pub fn interrupt_execute(&mut self) {
        self.request_interrupt();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            match self.wait_iocp_event(rem.min(200)) {
                Some(IocpEvent::ExecDone(_)) => return,
                Some(IocpEvent::Stdout(bytes)) => self.pending_stdout.extend_from_slice(&bytes),
                Some(IocpEvent::UserWakeup) => unsafe {
                    PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_USER, null_mut());
                },
                None => {}
            }
        }
    }

    pub fn execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        if let Some(code) = self.exited {
            return Err(format!("child process already exited (code {})", code));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if offset
            .checked_add(bytes.len() + 1)
            .is_none_or(|end| end > TEXT_SECTION_SIZE)
        {
            return Err(format!(
                "assembled instruction exceeds {} byte .text section",
                TEXT_SECTION_SIZE
            ));
        }

        let mut payload = Vec::with_capacity(bytes.len() + 1);
        payload.extend_from_slice(bytes);
        payload.push(0xCC);
        self.write_code_slice(offset, &payload)?;

        let entry_rip = self.code_base + offset as u64;
        let expected_bp = entry_rip + bytes.len() as u64;
        self.last_ctx.0.Rip = entry_rip;
        self.interrupt_flag.store(false, Ordering::Release);

        let (done_tx, done_rx) = mpsc::channel::<ExecCompletion>();
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "debugger thread is not running".to_string())?;
        tx.send(DebugCmd::Run {
            entry_rip,
            expected_bp,
            ctx: Box::new(self.last_ctx),
            sync_done: Some(done_tx),
        })
        .map_err(|_| "debugger thread channel closed".to_string())?;

        match done_rx.recv_timeout(EXEC_TIMEOUT) {
            Ok(comp) => {
                self.last_ctx = comp.ctx;
                if comp.exited.is_some() {
                    self.exited = comp.exited;
                }
                comp.result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.request_interrupt();
                if let Ok(comp) = done_rx.recv_timeout(Duration::from_secs(2)) {
                    self.last_ctx = comp.ctx;
                    if comp.exited.is_some() {
                        self.exited = comp.exited;
                    }
                }
                Err("execution timed out (10s)".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("debugger thread exited unexpectedly".to_string())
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
            "mxcsr" => {
                c.MxCsr = value as u32;
                c.Anonymous.FltSave.MxCsr = value as u32;
            }
            _ => return Err(format!("cannot write register: {}", reg_name)),
        }
        self.apply_context()
    }

    pub fn read_xmm(&self) -> ([u128; 16], u32) {
        let mut regs = [0u128; 16];
        let flt = unsafe { &self.last_ctx.0.Anonymous.FltSave };
        for (i, slot) in regs.iter_mut().enumerate() {
            let m = flt.XmmRegisters[i];
            *slot = u128::from(m.Low) | (u128::from(m.High as u64) << 64);
        }
        let mxcsr = if self.last_ctx.0.MxCsr != 0 {
            self.last_ctx.0.MxCsr
        } else {
            flt.MxCsr
        };
        (regs, mxcsr)
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), String> {
        if idx >= 16 {
            return Err(format!("invalid xmm index: {}", idx));
        }
        unsafe {
            let m = &mut self.last_ctx.0.Anonymous.FltSave.XmmRegisters[idx];
            m.Low = val as u64;
            m.High = (val >> 64) as u64 as i64;
        }
        self.apply_context()
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), String> {
        self.last_ctx.0.MxCsr = val;
        self.last_ctx.0.Anonymous.FltSave.MxCsr = val;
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

    pub fn write_mem(&self, address: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            Ok(())
        } else {
            self.write_remote(address, data)
        }
    }

    fn setup_exports(&mut self) -> Result<(), String> {
        let iat_base = self.code_base + IAT_OFFSET as u64;
        let trampoline_base = self.code_base + TRAMPOLINE_OFFSET as u64;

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

    fn write_code_slice(&self, offset: usize, payload: &[u8]) -> Result<(), String> {
        let mut old_prot = 0u32;
        let ok_rw = unsafe {
            VirtualProtectEx(
                self.process_handle,
                self.code_base as *const c_void,
                TEXT_SECTION_SIZE,
                PAGE_READWRITE,
                &mut old_prot,
            )
        };
        if ok_rw == 0 {
            return Err(format!(
                "VirtualProtectEx(.text -> RW) failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        let dest = self.code_base + offset as u64;
        let write_res = self.write_remote(dest, payload);

        let ok_rx = unsafe {
            VirtualProtectEx(
                self.process_handle,
                self.code_base as *const c_void,
                TEXT_SECTION_SIZE,
                PAGE_EXECUTE_READ,
                &mut old_prot,
            )
        };
        write_res?;
        if ok_rx == 0 {
            return Err(format!(
                "VirtualProtectEx(.text -> RX) failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        unsafe {
            FlushInstructionCache(self.process_handle, dest as *const c_void, payload.len());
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
}

#[allow(clippy::too_many_arguments)]
fn debugger_thread_main(
    app_wide: Vec<u16>,
    mut cmd_wide: Vec<u16>,
    stdout_write: SendHandle,
    stdin_read: SendHandle,
    iocp: SendHandle,
    cmd_rx: mpsc::Receiver<DebugCmd>,
    init_tx: mpsc::Sender<Result<SpawnInit, String>>,
    shared_completion: Arc<Mutex<Option<ExecCompletion>>>,
    interrupt_flag: Arc<AtomicBool>,
) {
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = stdout_write.0;
    si.hStdError = stdout_write.0;
    si.hStdInput = stdin_read.0;
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    let ok = unsafe {
        CreateProcessW(
            app_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            null(),
            null(),
            1, // inherit stdin/stdout/stderr pipe handles
            DEBUG_ONLY_THIS_PROCESS,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    unsafe {
        CloseHandle(stdout_write.0);
        CloseHandle(stdin_read.0);
    }
    if ok == 0 {
        let _ = init_tx.send(Err(format!(
            "CreateProcessW failed with Win32 error {}",
            unsafe { GetLastError() }
        )));
        return;
    }

    unsafe {
        DebugSetProcessKillOnExit(1);
    }

    let pid = pi.dwProcessId;
    let main_tid = pi.dwThreadId;
    let mut last_event_tid = main_tid;

    // Wait for initial loader breakpoint using blocking kernel WaitForDebugEvent(INFINITE).
    let init_res = loop {
        let mut ev: DEBUG_EVENT = unsafe { zeroed() };
        let got = unsafe { WaitForDebugEvent(&mut ev, INFINITE) };
        if got == 0 {
            break Err(format!(
                "WaitForDebugEvent(init) failed with Win32 error {}",
                unsafe { GetLastError() }
            ));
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
                    last_event_tid = ev.dwThreadId;
                    break Ok(());
                }
                unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED);
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let exit_code = unsafe { ev.u.ExitProcess.dwExitCode };
                unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                }
                break Err(format!(
                    "child process exited before initialization (code {})",
                    exit_code
                ));
            }
            _ => unsafe {
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            },
        }
    };

    if let Err(err) = init_res {
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        let _ = init_tx.send(Err(err));
        return;
    }

    let mut initial_ctx = AlignedContext::default();
    initial_ctx.0.ContextFlags = CONTEXT_MASK;
    if unsafe { GetThreadContext(pi.hThread, &mut initial_ctx.0) } == 0 {
        let err = format!(
            "GetThreadContext(init) failed with Win32 error {}",
            unsafe { GetLastError() }
        );
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        let _ = init_tx.send(Err(err));
        return;
    }

    if init_tx
        .send(Ok(SpawnInit {
            pid,
            process_handle: SendHandle(pi.hProcess),
            thread_handle: SendHandle(pi.hThread),
            initial_ctx,
        }))
        .is_err()
    {
        return;
    }

    // Event-driven debugger loop: sleeps in cmd_rx.recv() when idle,
    // and sleeps in WaitForDebugEvent(INFINITE) while child executes (0% polling).
    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            DebugCmd::Shutdown => break,
            DebugCmd::Run {
                entry_rip,
                expected_bp,
                ctx,
                sync_done,
            } => {
                let mut ctx = *ctx;
                ctx.0.Rip = entry_rip;
                ctx.0.ContextFlags = CONTEXT_MASK;
                let set_ok = unsafe { SetThreadContext(pi.hThread, &ctx.0) };
                if set_ok == 0 {
                    let comp = ExecCompletion {
                        result: Err(format!(
                            "SetThreadContext failed with Win32 error {}",
                            unsafe { GetLastError() }
                        )),
                        ctx,
                        exited: None,
                    };
                    deliver_completion(comp, sync_done, &shared_completion, iocp);
                    continue;
                }

                let cont = unsafe { ContinueDebugEvent(pid, last_event_tid, DBG_CONTINUE) };
                if cont == 0 {
                    let comp = ExecCompletion {
                        result: Err(format!(
                            "ContinueDebugEvent failed with Win32 error {}",
                            unsafe { GetLastError() }
                        )),
                        ctx,
                        exited: None,
                    };
                    deliver_completion(comp, sync_done, &shared_completion, iocp);
                    continue;
                }

                let comp = loop {
                    let mut ev: DEBUG_EVENT = unsafe { zeroed() };
                    let got = unsafe { WaitForDebugEvent(&mut ev, INFINITE) };
                    if got == 0 {
                        break ExecCompletion {
                            result: Err(format!(
                                "WaitForDebugEvent failed with Win32 error {}",
                                unsafe { GetLastError() }
                            )),
                            ctx,
                            exited: None,
                        };
                    }
                    match ev.dwDebugEventCode {
                        EXCEPTION_DEBUG_EVENT => {
                            let exc = unsafe { ev.u.Exception.ExceptionRecord };
                            let exc_code = exc.ExceptionCode;
                            let exc_addr = exc.ExceptionAddress as u64;
                            let was_interrupted = interrupt_flag.swap(false, Ordering::AcqRel);

                            if ev.dwThreadId == main_tid || was_interrupted {
                                last_event_tid = ev.dwThreadId;
                                let mut fresh = AlignedContext::default();
                                fresh.0.ContextFlags = CONTEXT_MASK;
                                let got_ctx = unsafe { GetThreadContext(pi.hThread, &mut fresh.0) };
                                if got_ctx == 0 {
                                    break ExecCompletion {
                                        result: Err(format!(
                                            "GetThreadContext failed with Win32 error {}",
                                            unsafe { GetLastError() }
                                        )),
                                        ctx,
                                        exited: None,
                                    };
                                }
                                if was_interrupted {
                                    break ExecCompletion {
                                        result: Err("execution interrupted".to_string()),
                                        ctx: fresh,
                                        exited: None,
                                    };
                                }
                                if exc_code == EXCEPTION_BREAKPOINT {
                                    fresh.0.Rip = if exc_addr == expected_bp {
                                        expected_bp
                                    } else {
                                        exc_addr
                                    };
                                    break ExecCompletion {
                                        result: Ok(()),
                                        ctx: fresh,
                                        exited: None,
                                    };
                                }
                                let msg = if exc_code == EXCEPTION_ILLEGAL_INSTRUCTION {
                                    format!(
                                        "illegal instruction (#UD / 0x{:08x}) at 0x{:016x} — host CPU/OS may not support this ISA extension (AVX/YMM requires x86-64-v3, AVX-512/ZMM requires x86-64-v4)",
                                        exc_code as u32, exc_addr
                                    )
                                } else {
                                    format!(
                                        "exception 0x{:08x} at 0x{:016x}",
                                        exc_code as u32, exc_addr
                                    )
                                };
                                break ExecCompletion {
                                    result: Err(msg),
                                    ctx: fresh,
                                    exited: None,
                                };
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
                            unsafe {
                                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                            }
                            break ExecCompletion {
                                result: Err(format!(
                                    "child process exited with code {}",
                                    exit_code
                                )),
                                ctx,
                                exited: Some(exit_code),
                            };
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
                };

                let child_exited = comp.exited.is_some();
                deliver_completion(comp, sync_done, &shared_completion, iocp);
                if child_exited {
                    break;
                }
            }
        }
    }
}

fn deliver_completion(
    comp: ExecCompletion,
    sync_done: Option<mpsc::Sender<ExecCompletion>>,
    shared_completion: &Arc<Mutex<Option<ExecCompletion>>>,
    iocp: SendHandle,
) {
    if let Some(tx) = sync_done {
        let _ = tx.send(comp);
    } else {
        if let Ok(mut guard) = shared_completion.lock() {
            *guard = Some(comp);
        }
        unsafe {
            PostQueuedCompletionStatus(iocp.0, 0, IOCP_KEY_EXEC_DONE, null_mut());
        }
    }
}

impl Drop for NativeWin64 {
    fn drop(&mut self) {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(DebugCmd::Shutdown);
        }
        self.interrupt_flag.store(true, Ordering::Release);
        if self.code_base != 0 && self.exited.is_none() && !self.process_handle.is_null() {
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
        if let Some(handle) = self.dbg_thread.take() {
            let _ = handle.join();
        }
        // Cancel and drain any in-flight overlapped ReadFile via IOCP before dropping `stdout_ov`.
        if self.stdout_ov.pending && !self.stdout_read.is_null() {
            unsafe {
                CancelIoEx(self.stdout_read, &raw mut self.stdout_ov.overlapped);
            }
            let target_ov = (&raw mut self.stdout_ov.overlapped) as usize;
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let mut bytes = 0u32;
                let mut key = 0usize;
                let mut ov_ptr: *mut OVERLAPPED = null_mut();
                let ok = unsafe {
                    GetQueuedCompletionStatus(self.iocp, &mut bytes, &mut key, &mut ov_ptr, 100)
                };
                if ov_ptr as usize == target_ov {
                    break;
                }
                if ok == 0 && ov_ptr.is_null() {
                    break;
                }
            }
            self.stdout_ov.pending = false;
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
        if !self.stdin_write.is_null() {
            unsafe {
                CloseHandle(self.stdin_write);
            }
        }
        if !self.stdout_read.is_null() {
            unsafe {
                CloseHandle(self.stdout_read);
            }
        }
        if !self.iocp.is_null() {
            unsafe {
                CloseHandle(self.iocp);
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
        .split('\n')
        .map(|line| {
            line.split(';')
                .map(|stmt| resolve_symbols_in_statement(stmt, exports, export_map))
                .collect::<Vec<_>>()
                .join(";")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn resolve_symbols_in_statement(
    stmt: &str,
    exports: &[ExportedSymbol],
    export_map: &HashMap<&'static str, usize>,
) -> String {
    let mut trimmed = stmt.trim_start();
    // Skip any leading label (`loop_start: call Sleep`) before checking the mnemonic.
    while let Some(colon) = trimmed.find(':') {
        let before = trimmed[..colon].trim();
        if !before.is_empty()
            && before
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            trimmed = trimmed[colon + 1..].trim_start();
        } else {
            break;
        }
    }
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
