use std::ffi::{CString, c_char, c_int, c_void};
use std::io::Error as IoError;
use std::mem::{size_of, zeroed};
use std::os::unix::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant};

const TEXT_SECTION_SIZE: usize = 0x10000; // 64 KiB persistent .text + scratch slot
const STATIC_SECTION_SIZE: usize = 0x10000;
const RODATA_OFFSET: usize = 0x20000;
const DATA_OFFSET: usize = 0x30000;
const BSS_OFFSET: usize = 0x40000;
const ARENA_SIZE: usize = BSS_OFFSET + STATIC_SECTION_SIZE; // 320 KiB total arena
const EXEC_TIMEOUT: Duration = Duration::from_secs(10);
const NT_PRSTATUS: usize = 1;
const NT_PRFPREG: usize = 2;

unsafe extern "C" {
    static environ: *const *mut c_char;
}

/// Entry point for the internal child stub process (`--internal-stub <pipe_fd>`)
/// spawned via `posix_spawn`.
pub fn run_stub(pipe_fd: c_int) -> ! {
    unsafe {
        // Terminate child automatically if parent exits unexpectedly.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);

        // Allocate a 320 KiB arena:
        // - +0x00000 (64K): .text (PROT_READ | PROT_EXEC, DEP & W^X safe)
        // - +0x20000 (64K): .rodata (PROT_READ, true read-only)
        // - +0x30000 (64K): .data (PROT_READ | PROT_WRITE)
        // - +0x40000 (64K): .bss (PROT_READ | PROT_WRITE, zero-initialized)
        let code_ptr = libc::mmap(
            null_mut(),
            ARENA_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if code_ptr == libc::MAP_FAILED {
            libc::_exit(1);
        }
        if libc::mprotect(
            code_ptr,
            TEXT_SECTION_SIZE,
            libc::PROT_READ | libc::PROT_EXEC,
        ) != 0
        {
            libc::_exit(1);
        }
        if libc::mprotect(
            code_ptr.cast::<u8>().add(RODATA_OFFSET).cast(),
            STATIC_SECTION_SIZE,
            libc::PROT_READ,
        ) != 0
        {
            libc::_exit(1);
        }

        let addr_bytes = (code_ptr as usize as u64).to_le_bytes();
        let mut written = 0usize;
        while written < addr_bytes.len() {
            let n = libc::write(
                pipe_fd,
                addr_bytes[written..].as_ptr().cast(),
                addr_bytes.len() - written,
            );
            if n <= 0 {
                libc::_exit(1);
            }
            written += n as usize;
        }
        libc::close(pipe_fd);

        if libc::ptrace(
            libc::PTRACE_TRACEME,
            0 as libc::pid_t,
            null_mut::<c_void>(),
            null_mut::<c_void>(),
        ) < 0
        {
            libc::_exit(1);
        }

        libc::raise(libc::SIGSTOP);
        loop {
            libc::pause();
        }
    }
}

pub struct NativeUnix64 {
    child_pid: libc::pid_t,
    stdin_write_fd: c_int,
    stdout_read_fd: c_int,
    code_base: u64,
    last_regs: libc::user_regs_struct,
    last_fpregs: libc::user_fpregs_struct,
    exited: Option<i32>,
}

impl NativeUnix64 {
    pub fn spawn() -> Result<Self, String> {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("failed to locate current executable: {}", e))?;
        let exe_cstr = CString::new(exe_path.as_os_str().as_bytes())
            .map_err(|e| format!("invalid executable path: {}", e))?;

        let mut pipe_fds: [c_int; 2] = [0; 2];
        if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            return Err(format!("pipe failed: {}", IoError::last_os_error()));
        }
        let read_fd = pipe_fds[0];
        let write_fd = pipe_fds[1];

        let mut out_fds: [c_int; 2] = [0; 2];
        if unsafe { libc::pipe(out_fds.as_mut_ptr()) } != 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(format!("stdout pipe failed: {}", IoError::last_os_error()));
        }
        let out_read_fd = out_fds[0];
        let out_write_fd = out_fds[1];

        let mut in_fds: [c_int; 2] = [0; 2];
        if unsafe { libc::pipe(in_fds.as_mut_ptr()) } != 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
                libc::close(out_read_fd);
                libc::close(out_write_fd);
            }
            return Err(format!("stdin pipe failed: {}", IoError::last_os_error()));
        }
        let in_read_fd = in_fds[0];
        let in_write_fd = in_fds[1];

        let mut file_actions: libc::posix_spawn_file_actions_t = unsafe { zeroed() };
        let rc_init = unsafe { libc::posix_spawn_file_actions_init(&mut file_actions) };
        if rc_init != 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
                libc::close(out_read_fd);
                libc::close(out_write_fd);
                libc::close(in_read_fd);
                libc::close(in_write_fd);
            }
            return Err(format!(
                "posix_spawn_file_actions_init failed: errno {}",
                rc_init
            ));
        }

        // Child closes unused ends, redirects stdin/stdout/stderr to pipes,
        // and inherits write_fd to report its mmap code_base.
        let actions_ok = unsafe {
            libc::posix_spawn_file_actions_addclose(&mut file_actions, read_fd) == 0
                && libc::posix_spawn_file_actions_addclose(&mut file_actions, out_read_fd) == 0
                && libc::posix_spawn_file_actions_addclose(&mut file_actions, in_write_fd) == 0
                && libc::posix_spawn_file_actions_adddup2(&mut file_actions, in_read_fd, 0) == 0
                && libc::posix_spawn_file_actions_addclose(&mut file_actions, in_read_fd) == 0
                && libc::posix_spawn_file_actions_adddup2(&mut file_actions, out_write_fd, 1) == 0
                && libc::posix_spawn_file_actions_adddup2(&mut file_actions, out_write_fd, 2) == 0
                && libc::posix_spawn_file_actions_addclose(&mut file_actions, out_write_fd) == 0
        };
        if !actions_ok {
            unsafe {
                libc::posix_spawn_file_actions_destroy(&mut file_actions);
                libc::close(read_fd);
                libc::close(write_fd);
                libc::close(out_read_fd);
                libc::close(out_write_fd);
                libc::close(in_read_fd);
                libc::close(in_write_fd);
            }
            return Err("posix_spawn_file_actions setup failed".to_string());
        }

        let flag_cstr = CString::new("--internal-stub").map_err(|e| e.to_string())?;
        let fd_cstr = CString::new(write_fd.to_string()).map_err(|e| e.to_string())?;
        let mut argv: [*mut c_char; 4] = [
            exe_cstr.as_ptr().cast_mut(),
            flag_cstr.as_ptr().cast_mut(),
            fd_cstr.as_ptr().cast_mut(),
            null_mut(),
        ];

        let mut child_pid: libc::pid_t = 0;
        let rc_spawn = unsafe {
            libc::posix_spawn(
                &mut child_pid,
                exe_cstr.as_ptr(),
                &file_actions,
                null(),
                argv.as_mut_ptr(),
                environ,
            )
        };
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut file_actions);
            libc::close(write_fd);
            libc::close(out_write_fd);
            libc::close(in_read_fd);
        }
        if rc_spawn != 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(out_read_fd);
                libc::close(in_write_fd);
            }
            return Err(format!("posix_spawn failed: errno {}", rc_spawn));
        }

        // Make out_read_fd non-blocking for draining child stdout/stderr.
        unsafe {
            let flags = libc::fcntl(out_read_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(out_read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        // Read the 8-byte RX code_base reported by the stub before SIGSTOP.
        let mut addr_buf = [0u8; 8];
        let mut read_total = 0usize;
        while read_total < addr_buf.len() {
            let n = unsafe {
                libc::read(
                    read_fd,
                    addr_buf[read_total..].as_mut_ptr().cast(),
                    addr_buf.len() - read_total,
                )
            };
            if n <= 0 {
                unsafe {
                    libc::close(read_fd);
                    libc::close(out_read_fd);
                    libc::close(in_write_fd);
                    libc::kill(child_pid, libc::SIGKILL);
                    let mut st = 0;
                    libc::waitpid(child_pid, &mut st, 0);
                }
                return Err("failed to read code_base from child stub".to_string());
            }
            read_total += n as usize;
        }
        unsafe {
            libc::close(read_fd);
        }
        let code_base = u64::from_le_bytes(addr_buf);

        let mut instance = Self {
            child_pid,
            stdin_write_fd: in_write_fd,
            stdout_read_fd: out_read_fd,
            code_base,
            last_regs: unsafe { zeroed() },
            last_fpregs: unsafe { zeroed() },
            exited: None,
        };

        // Wait for child's initial SIGSTOP after PTRACE_TRACEME.
        let mut status: c_int = 0;
        let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        if waited < 0 {
            return Err(format!("waitpid failed: {}", IoError::last_os_error()));
        }
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGSTOP {
            return Err(format!(
                "child did not stop with SIGSTOP as expected (status=0x{:x})",
                status
            ));
        }

        // Initialize registers: keep real OS stack, segments, fs_base/gs_base, and flags;
        // zero general-purpose volatile registers for a clean initial REPL state.
        instance.refresh_regs()?;
        {
            let r = &mut instance.last_regs;
            r.rax = 0;
            r.rbx = 0;
            r.rcx = 0;
            r.rdx = 0;
            r.rsi = 0;
            r.rdi = 0;
            r.r8 = 0;
            r.r9 = 0;
            r.r10 = 0;
            r.r11 = 0;
            r.r12 = 0;
            r.r13 = 0;
            r.r14 = 0;
            r.r15 = 0;
            let aligned_rsp = (r.rsp & !0xFu64).saturating_sub(0x80);
            r.rsp = aligned_rsp;
            r.rbp = aligned_rsp;
            r.rip = code_base;
            r.orig_rax = u64::MAX;
        }
        instance.apply_regs()?;

        Ok(instance)
    }

    pub fn pid(&self) -> u32 {
        self.child_pid as u32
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
        _section: super::statics::SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        // Write via PTRACE_POKEDATA word-by-word (preserving surrounding bytes on unaligned edges).
        // PTRACE_POKEDATA uses kernel FOLL_FORCE, so .rodata stays strictly PROT_READ!
        let mut offset = 0usize;
        while offset < data.len() {
            let cur_addr = address + offset as u64;
            let aligned_addr = cur_addr & !7u64;
            let byte_off = (cur_addr - aligned_addr) as usize;
            let copy_len = (8 - byte_off).min(data.len() - offset);

            let mut word_bytes = if copy_len == 8 {
                [0u8; 8]
            } else {
                let existing = self.read_mem(aligned_addr, 8)?;
                existing.try_into().unwrap()
            };
            word_bytes[byte_off..byte_off + copy_len]
                .copy_from_slice(&data[offset..offset + copy_len]);
            let word = u64::from_le_bytes(word_bytes) as usize;

            let rc = unsafe {
                libc::ptrace(
                    libc::PTRACE_POKEDATA,
                    self.child_pid,
                    aligned_addr as *mut c_void,
                    word as *mut c_void,
                )
            };
            if rc < 0 {
                return Err(format!(
                    "PTRACE_POKEDATA(0x{:016x}) failed: {}",
                    aligned_addr,
                    IoError::last_os_error()
                ));
            }
            offset += copy_len;
        }
        Ok(())
    }

    pub fn fs_base(&self) -> u64 {
        self.last_regs.fs_base
    }

    pub fn drain_output(&self) -> Vec<u8> {
        let mut collected = Vec::new();
        if self.stdout_read_fd < 0 {
            return collected;
        }
        let mut chunk = [0u8; 4096];
        loop {
            let n =
                unsafe { libc::read(self.stdout_read_fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n <= 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..n as usize]);
        }
        collected
    }

    pub fn write_stdin(&self, data: &[u8]) -> Result<usize, String> {
        if self.stdin_write_fd < 0 {
            return Err("child stdin pipe is not open".to_string());
        }
        if let Some(code) = self.exited {
            return Err(format!("child process already exited (code {})", code));
        }
        let mut total = 0usize;
        while total < data.len() {
            let n = unsafe {
                libc::write(
                    self.stdin_write_fd,
                    data[total..].as_ptr().cast(),
                    data.len() - total,
                )
            };
            if n < 0 {
                return Err(format!("write(stdin) failed: {}", IoError::last_os_error()));
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        Ok(total)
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
        self.write_static_mem(
            super::statics::SectionKind::Text,
            self.code_base + offset as u64,
            bytes,
        )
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

        // Write instruction + int3 (0xCC) at code_base + offset via PTRACE_POKEDATA
        // (uses kernel FOLL_FORCE; .text stays strictly PROT_READ | PROT_EXEC).
        let mut payload = Vec::with_capacity(bytes.len() + 1);
        payload.extend_from_slice(bytes);
        payload.push(0xCC);
        self.write_static_mem(
            super::statics::SectionKind::Text,
            self.code_base + offset as u64,
            &payload,
        )?;

        let entry_rip = self.code_base + offset as u64;
        self.last_regs.rip = entry_rip;
        self.last_regs.orig_rax = u64::MAX;
        self.apply_regs()?;

        if unsafe {
            libc::ptrace(
                libc::PTRACE_CONT,
                self.child_pid,
                null_mut::<c_void>(),
                null_mut::<c_void>(),
            )
        } < 0
        {
            return Err(format!("PTRACE_CONT failed: {}", IoError::last_os_error()));
        }

        Ok(entry_rip + bytes.len() as u64)
    }

    pub fn poll_execute(&mut self, expected_bp: u64, wait_ms: u32) -> super::machine::ExecPoll {
        let deadline = Instant::now() + Duration::from_millis(u64::from(wait_ms));
        loop {
            let mut status: c_int = 0;
            let waited = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
            if waited < 0 {
                return super::machine::ExecPoll::Finished(Err(format!(
                    "waitpid failed: {}",
                    IoError::last_os_error()
                )));
            }
            if waited == 0 {
                if Instant::now() >= deadline {
                    return super::machine::ExecPoll::Running;
                }
                thread::sleep(Duration::from_millis(1));
                continue;
            }

            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                if let Err(err) = self.refresh_regs() {
                    return super::machine::ExecPoll::Finished(Err(err));
                }
                if sig == libc::SIGTRAP {
                    if self.last_regs.rip == expected_bp + 1 {
                        self.last_regs.rip = expected_bp;
                    }
                    return super::machine::ExecPoll::Finished(Ok(()));
                }
                let msg = if sig == libc::SIGILL {
                    format!(
                        "illegal instruction (SIGILL) at 0x{:016x} — host CPU/OS may not support this ISA extension (AVX/YMM requires x86-64-v3, AVX-512/ZMM requires x86-64-v4)",
                        self.last_regs.rip
                    )
                } else {
                    format!("signal {} at 0x{:016x}", sig, self.last_regs.rip)
                };
                return super::machine::ExecPoll::Finished(Err(msg));
            }

            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                self.exited = Some(code);
                return super::machine::ExecPoll::Finished(Err(format!(
                    "child process exited with code {}",
                    code
                )));
            }

            if libc::WIFSIGNALED(status) {
                let sig = libc::WTERMSIG(status);
                self.exited = Some(128 + sig);
                return super::machine::ExecPoll::Finished(Err(format!(
                    "child process terminated by signal {}",
                    sig
                )));
            }
        }
    }

    pub fn interrupt_execute(&mut self) {
        unsafe {
            libc::kill(self.child_pid, libc::SIGSTOP);
            let mut st = 0;
            libc::waitpid(self.child_pid, &mut st, 0);
        }
        let _ = self.refresh_regs();
    }

    pub fn execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        let expected_bp = self.start_execute_at(offset, bytes)?;
        let deadline = Instant::now() + EXEC_TIMEOUT;

        loop {
            let now = Instant::now();
            if now >= deadline {
                self.interrupt_execute();
                return Err("execution timed out (10s)".to_string());
            }
            let wait_ms = (deadline - now).as_millis().min(50) as u32;
            match self.poll_execute(expected_bp, wait_ms) {
                super::machine::ExecPoll::Running => continue,
                super::machine::ExecPoll::Finished(res) => return res,
            }
        }
    }

    pub fn reg_read(&self, reg_name: &str) -> Result<u64, String> {
        let r = &self.last_regs;
        let val = match reg_name {
            "rax" => r.rax,
            "rbx" => r.rbx,
            "rcx" => r.rcx,
            "rdx" => r.rdx,
            "rsi" => r.rsi,
            "rdi" => r.rdi,
            "r8" => r.r8,
            "r9" => r.r9,
            "r10" => r.r10,
            "r11" => r.r11,
            "r12" => r.r12,
            "r13" => r.r13,
            "r14" => r.r14,
            "r15" => r.r15,
            "rip" => r.rip,
            "rbp" => r.rbp,
            "rsp" => r.rsp,
            "flags" => r.eflags,
            "fs" => r.fs,
            "gs" => r.gs,
            _ => return Err(format!("unsupported register: {}", reg_name)),
        };
        Ok(val)
    }

    pub fn reg_write(&mut self, reg_name: &str, value: u64) -> Result<(), String> {
        let r = &mut self.last_regs;
        match reg_name {
            "rax" => r.rax = value,
            "rbx" => r.rbx = value,
            "rcx" => r.rcx = value,
            "rdx" => r.rdx = value,
            "rsi" => r.rsi = value,
            "rdi" => r.rdi = value,
            "r8" => r.r8 = value,
            "r9" => r.r9 = value,
            "r10" => r.r10 = value,
            "r11" => r.r11 = value,
            "r12" => r.r12 = value,
            "r13" => r.r13 = value,
            "r14" => r.r14 = value,
            "r15" => r.r15 = value,
            "rip" => r.rip = value,
            "rbp" => r.rbp = value,
            "rsp" => r.rsp = value,
            "flags" => r.eflags = value,
            _ => return Err(format!("cannot write register: {}", reg_name)),
        }
        self.apply_regs()
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; size];
        let local_iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: size,
        };
        let remote_iov = libc::iovec {
            iov_base: address as usize as *mut c_void,
            iov_len: size,
        };
        let n = unsafe { libc::process_vm_readv(self.child_pid, &local_iov, 1, &remote_iov, 1, 0) };
        if n < 0 || (n as usize) < size {
            return Err(format!(
                "process_vm_readv(0x{:016x}, {}) failed: {}",
                address,
                size,
                IoError::last_os_error()
            ));
        }
        Ok(buf)
    }

    pub fn write_mem(&self, address: u64, data: &[u8]) -> Result<(), String> {
        self.write_static_mem(super::statics::SectionKind::Data, address, data)
    }

    pub fn read_xmm(&self) -> ([u128; 16], u32) {
        let mut regs = [0u128; 16];
        for (i, slot) in regs.iter_mut().enumerate() {
            let base = i * 4;
            let mut bytes = [0u8; 16];
            bytes[0..4].copy_from_slice(&self.last_fpregs.xmm_space[base].to_le_bytes());
            bytes[4..8].copy_from_slice(&self.last_fpregs.xmm_space[base + 1].to_le_bytes());
            bytes[8..12].copy_from_slice(&self.last_fpregs.xmm_space[base + 2].to_le_bytes());
            bytes[12..16].copy_from_slice(&self.last_fpregs.xmm_space[base + 3].to_le_bytes());
            *slot = u128::from_le_bytes(bytes);
        }
        (regs, self.last_fpregs.mxcsr)
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), String> {
        if idx >= 16 {
            return Err(format!("invalid xmm index: {}", idx));
        }
        let bytes = val.to_le_bytes();
        let base = idx * 4;
        self.last_fpregs.xmm_space[base] = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 1] = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 2] = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 3] =
            u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        self.apply_fpregs()
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), String> {
        self.last_fpregs.mxcsr = val;
        self.apply_fpregs()
    }

    fn refresh_regs(&mut self) -> Result<(), String> {
        let mut iov = libc::iovec {
            iov_base: (&raw mut self.last_regs).cast(),
            iov_len: size_of::<libc::user_regs_struct>(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                self.child_pid,
                NT_PRSTATUS as *mut c_void,
                (&raw mut iov).cast::<c_void>(),
            )
        };
        if rc < 0 {
            return Err(format!(
                "PTRACE_GETREGSET failed: {}",
                IoError::last_os_error()
            ));
        }
        let mut fp_iov = libc::iovec {
            iov_base: (&raw mut self.last_fpregs).cast(),
            iov_len: size_of::<libc::user_fpregs_struct>(),
        };
        unsafe {
            let _ = libc::ptrace(
                libc::PTRACE_GETREGSET,
                self.child_pid,
                NT_PRFPREG as *mut c_void,
                (&raw mut fp_iov).cast::<c_void>(),
            );
        }
        Ok(())
    }

    fn apply_fpregs(&mut self) -> Result<(), String> {
        let mut fp_iov = libc::iovec {
            iov_base: (&raw mut self.last_fpregs).cast(),
            iov_len: size_of::<libc::user_fpregs_struct>(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                self.child_pid,
                NT_PRFPREG as *mut c_void,
                (&raw mut fp_iov).cast::<c_void>(),
            )
        };
        if rc < 0 {
            return Err(format!(
                "PTRACE_SETREGSET(NT_PRFPREG) failed: {}",
                IoError::last_os_error()
            ));
        }
        Ok(())
    }

    fn apply_regs(&mut self) -> Result<(), String> {
        let mut iov = libc::iovec {
            iov_base: (&raw mut self.last_regs).cast(),
            iov_len: size_of::<libc::user_regs_struct>(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                self.child_pid,
                NT_PRSTATUS as *mut c_void,
                (&raw mut iov).cast::<c_void>(),
            )
        };
        if rc < 0 {
            return Err(format!(
                "PTRACE_SETREGSET failed: {}",
                IoError::last_os_error()
            ));
        }
        Ok(())
    }
}

impl Drop for NativeUnix64 {
    fn drop(&mut self) {
        if self.exited.is_none() && self.child_pid > 0 {
            unsafe {
                libc::kill(self.child_pid, libc::SIGKILL);
                let mut status: c_int = 0;
                libc::waitpid(self.child_pid, &mut status, 0);
            }
        }
        if self.stdin_write_fd >= 0 {
            unsafe {
                libc::close(self.stdin_write_fd);
            }
        }
        if self.stdout_read_fd >= 0 {
            unsafe {
                libc::close(self.stdout_read_fd);
            }
        }
    }
}
