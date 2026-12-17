use std::ffi::{CString, c_char, c_int, c_void};
use std::io::Error as IoError;
use std::mem::{size_of, zeroed};
use std::os::unix::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant};

const PAGE_SIZE: usize = 0x1000;
const EXEC_TIMEOUT: Duration = Duration::from_secs(10);
const NT_PRSTATUS: usize = 1;

unsafe extern "C" {
    static environ: *const *mut c_char;
}

/// Entry point for the internal child stub process (`--internal-stub <pipe_fd>`)
/// spawned via `posix_spawn`.
pub fn run_stub(pipe_fd: c_int) -> ! {
    unsafe {
        // Terminate child automatically if parent exits unexpectedly.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);

        // Allocate a strictly RX page (DEP & W^X compliant; parent writes instructions
        // via PTRACE_POKETEXT which uses kernel FOLL_FORCE without requiring RWX).
        let code_ptr = libc::mmap(
            null_mut(),
            PAGE_SIZE,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if code_ptr == libc::MAP_FAILED {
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
    stdout_read_fd: c_int,
    code_base: u64,
    last_regs: libc::user_regs_struct,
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

        let mut file_actions: libc::posix_spawn_file_actions_t = unsafe { zeroed() };
        let rc_init = unsafe { libc::posix_spawn_file_actions_init(&mut file_actions) };
        if rc_init != 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
                libc::close(out_read_fd);
                libc::close(out_write_fd);
            }
            return Err(format!(
                "posix_spawn_file_actions_init failed: errno {}",
                rc_init
            ));
        }

        // Child closes read ends, redirects stdout/stderr to out_write_fd,
        // and inherits write_fd to report its mmap code_base.
        let actions_ok = unsafe {
            libc::posix_spawn_file_actions_addclose(&mut file_actions, read_fd) == 0
                && libc::posix_spawn_file_actions_addclose(&mut file_actions, out_read_fd) == 0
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
        }
        if rc_spawn != 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(out_read_fd);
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
            stdout_read_fd: out_read_fd,
            code_base,
            last_regs: unsafe { zeroed() },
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

        // Build instruction + int3 (0xCC), padded with NOPs to an 8-byte word boundary.
        let mut payload = Vec::with_capacity((bytes.len() + 1 + 7) & !7);
        payload.extend_from_slice(bytes);
        payload.push(0xCC);
        while !payload.len().is_multiple_of(8) {
            payload.push(0x90);
        }

        for (i, chunk) in payload.chunks_exact(8).enumerate() {
            let word = u64::from_le_bytes(chunk.try_into().unwrap()) as usize;
            let addr = (self.code_base + (i * 8) as u64) as *mut c_void;
            let rc = unsafe {
                libc::ptrace(
                    libc::PTRACE_POKETEXT,
                    self.child_pid,
                    addr,
                    word as *mut c_void,
                )
            };
            if rc < 0 {
                return Err(format!(
                    "PTRACE_POKETEXT(0x{:016x}) failed: {}",
                    self.code_base + (i * 8) as u64,
                    IoError::last_os_error()
                ));
            }
        }

        self.last_regs.rip = self.code_base;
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

        let deadline = Instant::now() + EXEC_TIMEOUT;
        let expected_bp = self.code_base + bytes.len() as u64;

        loop {
            let mut status: c_int = 0;
            let waited = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
            if waited < 0 {
                return Err(format!("waitpid failed: {}", IoError::last_os_error()));
            }
            if waited == 0 {
                if Instant::now() >= deadline {
                    unsafe {
                        libc::kill(self.child_pid, libc::SIGSTOP);
                        let mut st = 0;
                        libc::waitpid(self.child_pid, &mut st, 0);
                    }
                    let _ = self.refresh_regs();
                    return Err("execution timed out (10s)".to_string());
                }
                thread::sleep(Duration::from_millis(1));
                continue;
            }

            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                self.refresh_regs()?;
                if sig == libc::SIGTRAP {
                    if self.last_regs.rip == expected_bp + 1 {
                        self.last_regs.rip = expected_bp;
                    }
                    return Ok(());
                }
                return Err(format!("signal {} at 0x{:016x}", sig, self.last_regs.rip));
            }

            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                self.exited = Some(code);
                return Err(format!("child process exited with code {}", code));
            }

            if libc::WIFSIGNALED(status) {
                let sig = libc::WTERMSIG(status);
                self.exited = Some(128 + sig);
                return Err(format!("child process terminated by signal {}", sig));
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
            "cs" => r.cs,
            "ss" => r.ss,
            "ds" => r.ds,
            "es" => r.es,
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
        if self.stdout_read_fd >= 0 {
            unsafe {
                libc::close(self.stdout_read_fd);
            }
        }
    }
}
