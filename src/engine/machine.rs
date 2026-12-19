use iced_x86::{Decoder, DecoderOptions, EncodingKind, Formatter, IntelFormatter, OpKind};
use keystone::{AsmResult, Error};
use nu_ansi_term::Color::{Blue, Purple, Yellow};
use std::collections::HashMap;
use unicorn_engine::unicorn_const::{Prot, SECOND_SCALE, uc_error};
use unicorn_engine::{RegisterX86, Unicorn};

use super::cpu;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use super::native_unix::NativeUnix64;
#[cfg(all(windows, target_arch = "x86_64"))]
use super::native_win::{ExportedSymbol, IocpEvent, IocpNotifier, NativeWin64};
use super::statics::{
    DirectiveOutcome, SectionKind, StaticLayout, StaticManager, StaticSymbolKind,
    block_ends_with_ret, collect_defined_labels, has_instruction_content, join_block_lines,
    leading_label_name,
};

const UNICORN_TEXT_SIZE: usize = 0x10000;
const UNICORN_RODATA_BASE: u64 = 0x2000_0000;
const UNICORN_DATA_BASE: u64 = 0x2001_0000;
const UNICORN_BSS_BASE: u64 = 0x2002_0000;
const UNICORN_STATIC_SIZE: usize = 0x10000;

#[derive(Debug)]
pub enum BlockResult {
    DefinedFunction {
        name: String,
        address: u64,
        bytes_len: usize,
        hex: String,
    },
    Executed {
        label: Option<String>,
        address: u64,
        hex: String,
        exec_error: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Unicorn,
    #[cfg(any(
        all(windows, target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    ))]
    Native,
}

pub enum ExecutionEngine {
    Unicorn(Unicorn<'static, ()>),
    #[cfg(all(windows, target_arch = "x86_64"))]
    Native(Box<NativeWin64>),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    Native(Box<NativeUnix64>),
}

#[derive(Debug)]
pub enum MachineError {
    Unsupported,
    Keystone(keystone::Error),
    Unicorn(uc_error),
    #[cfg(any(
        all(windows, target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    ))]
    Native(String),
}

#[derive(Clone, Debug)]
pub struct RegEntry {
    pub name: String,
    pub value: u64,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct FlagEntry {
    pub name: &'static str,
    pub set: bool,
}

#[derive(Clone, Debug)]
pub struct RegisterSnapshot {
    pub rows: Vec<Vec<RegEntry>>,
    pub flags: Vec<FlagEntry>,
    pub byte_size: usize,
}

#[derive(Clone, Debug)]
pub struct XmmEntry {
    pub name: &'static str,
    pub value: u128,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct XmmSnapshot {
    pub regs: Vec<XmmEntry>,
    pub mxcsr: u32,
    pub mxcsr_changed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostSimdSupport {
    pub avx: bool,
    pub avx512: bool,
}

impl HostSimdSupport {
    pub fn detect() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            Self {
                avx: std::is_x86_feature_detected!("avx"),
                avx512: std::is_x86_feature_detected!("avx512f"),
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            Self {
                avx: false,
                avx512: false,
            }
        }
    }

    pub fn label(self) -> &'static str {
        if self.avx512 {
            "AVX-512"
        } else if self.avx {
            "AVX"
        } else {
            "SSE2"
        }
    }
}

const XMM_NAMES: [&str; 16] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];

const UNICORN_XMM_REGS: [RegisterX86; 16] = [
    RegisterX86::XMM0,
    RegisterX86::XMM1,
    RegisterX86::XMM2,
    RegisterX86::XMM3,
    RegisterX86::XMM4,
    RegisterX86::XMM5,
    RegisterX86::XMM6,
    RegisterX86::XMM7,
    RegisterX86::XMM8,
    RegisterX86::XMM9,
    RegisterX86::XMM10,
    RegisterX86::XMM11,
    RegisterX86::XMM12,
    RegisterX86::XMM13,
    RegisterX86::XMM14,
    RegisterX86::XMM15,
];

#[derive(Clone, Debug)]
pub struct VerifiedAsm {
    pub bytes: Vec<u8>,
    pub hex: String,
    pub disassembly: String,
    pub warning: Option<String>,
}

#[derive(Clone, Debug)]
pub struct StackWord {
    pub hex: String,
    pub is_sp: bool,
    pub is_bp: bool,
}

#[derive(Clone, Debug)]
pub struct StackRow {
    pub address: u64,
    pub has_sp: bool,
    pub has_bp: bool,
    pub words: Vec<StackWord>,
    pub annotations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct StackSnapshot {
    pub rows: Vec<StackRow>,
    pub byte_size: usize,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecPoll {
    Running,
    Finished(Result<(), String>),
}

/// Handle for an in-flight non-blocking native execution (used by interactive TUI for live stdin/stdout).
#[derive(Clone, Debug)]
pub struct RunningExecution {
    expected_bp: u64,
    label_to_commit: Option<(String, u64, usize, usize)>,
}

pub enum StartExecResult {
    /// Execution finished synchronously (Unicorn, empty bytes, or completed within fast-path).
    Immediate(Result<(), String>),
    /// Native child process is still running asynchronously; poll with `poll_execution`.
    Running(RunningExecution),
}

pub enum StartBlockResult {
    DefinedFunction {
        name: String,
        address: u64,
        bytes_len: usize,
        hex: String,
    },
    Immediate {
        label: Option<String>,
        address: u64,
        hex: String,
        exec_error: Option<String>,
    },
    Running {
        label: Option<String>,
        address: u64,
        hex: String,
        handle: RunningExecution,
    },
}

#[derive(Clone, Debug)]
pub struct MachineSnapshot {
    regs: Vec<(String, u64)>,
    xmm: Vec<u128>,
    mxcsr: u32,
    stack_addr: u64,
    stack_bytes: Vec<u8>,
    data_bytes: Vec<u8>,
    bss_bytes: Vec<u8>,
    text_cursor: usize,
    statics: StaticManager,
}

const MAX_UNDO_SNAPSHOTS: usize = 32;

pub struct Machine<'a> {
    pub register_map: HashMap<&'a str, i32>,
    pub assembler: keystone::Keystone,
    pub engine: ExecutionEngine,
    pub statics: StaticManager,
    pub text_cursor: usize,
    pub sorted_reg_names: Vec<&'a str>,
    pub byte_size: usize,
    pub previous_reg_value: HashMap<&'a str, u64>,
    previous_xmm: [u128; 16],
    previous_mxcsr: u32,
    pub cpu: (cpu::Arch, cpu::Mode),
    pub sp: i32, // stack pointer
    pub fp: i32, // stack frame
    pub sp_name: &'static str,
    pub fp_name: &'static str,
    arch_name: String,
    undo_stack: Vec<MachineSnapshot>,
    unicorn_init: Option<(u64, u64, u64, u64, Prot)>,
    keystone_syntax: Option<String>,
}

impl<'a> Machine<'a> {
    pub fn new(arch: cpu::Arch, mode: cpu::Mode) -> Result<Self, MachineError> {
        Self::new_with_backend(arch, mode, Backend::Unicorn)
    }

    pub fn new_with_backend(
        arch: cpu::Arch,
        mode: cpu::Mode,
        backend: Backend,
    ) -> Result<Self, MachineError> {
        let assembler = Self::init_keystone(arch, mode)?;
        let arch_meta = Self::get_arch_meta(arch, mode)?;

        let register_map = arch_meta.register_map();
        let sorted_reg_names = arch_meta.sorted_reg_names();
        let (sp_name, fp_name) = match mode {
            cpu::Mode::Mode32 => ("esp", "ebp"),
            cpu::Mode::Mode64 => ("rsp", "rbp"),
        };

        let (engine, prev_reg_value, static_layout) = match backend {
            Backend::Unicorn => {
                let mut emu = Self::init_unicorn(arch, mode)?;
                // Map static sections (.rodata RO, .data RW, .bss RW) outside default 512 MiB.
                emu.mem_map(UNICORN_RODATA_BASE, UNICORN_STATIC_SIZE as u64, Prot::READ)
                    .map_err(MachineError::Unicorn)?;
                emu.mem_map(
                    UNICORN_DATA_BASE,
                    UNICORN_STATIC_SIZE as u64,
                    Prot::READ | Prot::WRITE,
                )
                .map_err(MachineError::Unicorn)?;
                emu.mem_map(
                    UNICORN_BSS_BASE,
                    UNICORN_STATIC_SIZE as u64,
                    Prot::READ | Prot::WRITE,
                )
                .map_err(MachineError::Unicorn)?;
                let prev = arch_meta.dump_registers(&emu);
                let layout = StaticLayout {
                    rodata_base: UNICORN_RODATA_BASE,
                    rodata_size: UNICORN_STATIC_SIZE,
                    data_base: UNICORN_DATA_BASE,
                    data_size: UNICORN_STATIC_SIZE,
                    bss_base: UNICORN_BSS_BASE,
                    bss_size: UNICORN_STATIC_SIZE,
                };
                (ExecutionEngine::Unicorn(emu), prev, layout)
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            Backend::Native => {
                if !matches!((arch, mode), (cpu::Arch::X86, cpu::Mode::Mode64)) {
                    return Err(MachineError::Unsupported);
                }
                let native = NativeWin64::spawn().map_err(MachineError::Native)?;
                let mut prev = HashMap::new();
                for &reg_name in &sorted_reg_names {
                    if reg_name == "end" {
                        continue;
                    }
                    let val = native.reg_read(reg_name).map_err(MachineError::Native)?;
                    prev.insert(reg_name, val);
                }
                let layout = native.static_layout();
                (ExecutionEngine::Native(Box::new(native)), prev, layout)
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Backend::Native => {
                if !matches!((arch, mode), (cpu::Arch::X86, cpu::Mode::Mode64)) {
                    return Err(MachineError::Unsupported);
                }
                let native = NativeUnix64::spawn().map_err(MachineError::Native)?;
                let mut prev = HashMap::new();
                for &reg_name in &sorted_reg_names {
                    if reg_name == "end" {
                        continue;
                    }
                    let val = native.reg_read(reg_name).map_err(MachineError::Native)?;
                    prev.insert(reg_name, val);
                }
                let layout = native.static_layout();
                (ExecutionEngine::Native(Box::new(native)), prev, layout)
            }
        };

        let arch_name = Self::get_arch_name(arch, mode)?.to_string();
        let mut machine = Self {
            engine,
            assembler,
            statics: StaticManager::new(static_layout),
            text_cursor: 0,

            register_map,
            sorted_reg_names,
            byte_size: arch_meta.int_size(),
            previous_reg_value: prev_reg_value,
            previous_xmm: [0; 16],
            previous_mxcsr: 0x1f80,
            cpu: arch_meta.cpu(),

            sp: arch_meta.sp_reg(),
            fp: arch_meta.fp_reg(),
            sp_name,
            fp_name,
            arch_name,
            undo_stack: Vec::new(),
            unicorn_init: None,
            keystone_syntax: None,
        };
        if let Ok((xmm, mxcsr)) = machine.read_xmm_state() {
            machine.previous_xmm = xmm;
            machine.previous_mxcsr = mxcsr;
        }
        Ok(machine)
    }

    pub fn new_from_arch(arch_name: &str) -> Result<Self, MachineError> {
        Self::new_from_arch_with_backend(arch_name, Backend::Unicorn)
    }

    pub fn new_from_arch_with_backend(
        arch_name: &str,
        backend: Backend,
    ) -> Result<Self, MachineError> {
        let arch_meta = Self::get_arch_meta_from_name(arch_name)?;
        let cpu = arch_meta.cpu();
        Self::new_with_backend(cpu.0, cpu.1, backend)
    }

    pub fn backend(&self) -> Backend {
        match self.engine {
            ExecutionEngine::Unicorn(_) => Backend::Unicorn,
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(_) => Backend::Native,
        }
    }

    pub fn text_base(&self) -> u64 {
        match &self.engine {
            ExecutionEngine::Unicorn(_) => 0,
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.code_base(),
        }
    }

    pub fn code_address(&self) -> u64 {
        self.text_base() + self.text_cursor as u64
    }

    pub fn mem_map(&mut self, begin: u64, size: u64, prot: Prot) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .mem_map(begin, size, prot)
                .map_err(MachineError::Unicorn),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(_) => Ok(()),
        }
    }

    pub fn reg_read_by_name(&self, reg_name: &str) -> Result<u64, MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let &uc_reg = self
                    .register_map
                    .get(reg_name)
                    .ok_or(MachineError::Unsupported)?;
                emu.reg_read(uc_reg).map_err(MachineError::Unicorn)
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => {
                native.reg_read(reg_name).map_err(MachineError::Native)
            }
        }
    }

    pub fn configure_unicorn(
        &mut self,
        sp: u64,
        fp: u64,
        mem_begin: u64,
        mem_size: u64,
        prot: Prot,
    ) -> Result<(), MachineError> {
        self.set_sp(sp)?;
        self.set_fp(fp)?;
        self.mem_map(mem_begin, mem_size, prot)?;
        self.unicorn_init = Some((sp, fp, mem_begin, mem_size, prot));
        Ok(())
    }

    pub fn set_syntax_by_name(&mut self, name: &str) -> Result<(), MachineError> {
        let lower = name.to_ascii_lowercase();
        let val = match lower.as_str() {
            "intel" => {
                self.keystone_syntax = None;
                return Ok(());
            }
            "att" => keystone::OptionValue::SYNTAX_ATT,
            "gas" => keystone::OptionValue::SYNTAX_GAS,
            "masm" => keystone::OptionValue::SYNTAX_MASM,
            "nasm" => keystone::OptionValue::SYNTAX_NASM,
            _ => return Err(MachineError::Unsupported),
        };
        self.assembler
            .option(keystone::OptionType::SYNTAX, val)
            .map_err(MachineError::Keystone)?;
        self.keystone_syntax = Some(lower);
        Ok(())
    }

    pub fn reg_write_by_name(&mut self, reg_name: &str, value: u64) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let &uc_reg = self
                    .register_map
                    .get(reg_name)
                    .ok_or(MachineError::Unsupported)?;
                emu.reg_write(uc_reg, value).map_err(MachineError::Unicorn)
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native
                .reg_write(reg_name, value)
                .map_err(MachineError::Native),
        }
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .mem_read_as_vec(address, size)
                .map_err(MachineError::Unicorn),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => {
                native.read_mem(address, size).map_err(MachineError::Native)
            }
        }
    }

    pub fn write_mem(&mut self, address: u64, data: &[u8]) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                emu.mem_write(address, data).map_err(MachineError::Unicorn)
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native
                .write_mem(address, data)
                .map_err(MachineError::Native),
        }
    }

    pub fn push_undo_snapshot(&mut self) {
        let mut regs = Vec::new();
        for &name in &self.sorted_reg_names {
            if matches!(name, "end" | "fs" | "gs" | "cs" | "ss" | "ds" | "es") {
                continue;
            }
            if let Ok(val) = self.reg_read_by_name(name) {
                regs.push((name.to_string(), val));
            }
        }

        let (stack_addr, stack_bytes) = if let Ok(sp) = self.reg_read_by_name(self.sp_name) {
            let aligned_sp = sp & !0xFu64;
            let addr = aligned_sp.saturating_sub(256);
            match self.read_mem(addr, 512) {
                Ok(bytes) => (addr, bytes),
                Err(_) => (0, Vec::new()),
            }
        } else {
            (0, Vec::new())
        };

        let layout = self.statics.layout();
        let data_used = self.statics.data_used();
        let data_bytes = if data_used > 0 {
            self.read_mem(layout.data_base, data_used)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let bss_used = self.statics.bss_used();
        let bss_bytes = if bss_used > 0 {
            self.read_mem(layout.bss_base, bss_used).unwrap_or_default()
        } else {
            Vec::new()
        };

        let (xmm_all, mxcsr) = self.read_xmm_state().unwrap_or(([0; 16], 0x1f80));
        let xmm = xmm_all[..self.xmm_count()].to_vec();

        if self.undo_stack.len() >= MAX_UNDO_SNAPSHOTS {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(MachineSnapshot {
            regs,
            xmm,
            mxcsr,
            stack_addr,
            stack_bytes,
            data_bytes,
            bss_bytes,
            text_cursor: self.text_cursor,
            statics: self.statics.clone(),
        });
    }

    pub fn undo(&mut self) -> Result<usize, String> {
        let Some(snap) = self.undo_stack.pop() else {
            return Err("nothing to undo".to_string());
        };
        for (name, val) in snap.regs {
            self.reg_write_by_name(&name, val)
                .map_err(|e| format!("failed to restore {}: {:?}", name, e))?;
        }
        for (idx, val) in snap.xmm.iter().enumerate() {
            self.write_xmm(idx, *val)
                .map_err(|e| format!("failed to restore xmm{}: {:?}", idx, e))?;
        }
        self.write_mxcsr(snap.mxcsr)
            .map_err(|e| format!("failed to restore mxcsr: {:?}", e))?;
        if !snap.stack_bytes.is_empty() {
            let _ = self.write_mem(snap.stack_addr, &snap.stack_bytes);
        }
        let layout = self.statics.layout();
        if !snap.data_bytes.is_empty() {
            self.write_mem(layout.data_base, &snap.data_bytes)
                .map_err(|e| format!("failed to restore .data: {:?}", e))?;
        }
        if !snap.bss_bytes.is_empty() {
            self.write_mem(layout.bss_base, &snap.bss_bytes)
                .map_err(|e| format!("failed to restore .bss: {:?}", e))?;
        }
        self.text_cursor = snap.text_cursor;
        self.statics = snap.statics;
        Ok(self.undo_stack.len())
    }

    pub fn reset(&mut self) -> Result<(), MachineError> {
        let mut fresh = Self::new_from_arch_with_backend(&self.arch_name, self.backend())?;
        if let Some((sp, fp, begin, size, prot)) = self.unicorn_init {
            fresh.configure_unicorn(sp, fp, begin, size, prot)?;
        }
        if let Some(ref name) = self.keystone_syntax {
            fresh.set_syntax_by_name(name)?;
        }
        *self = fresh;
        Ok(())
    }

    pub fn resolve_expr_u64(&self, token: &str) -> Result<u64, String> {
        let t = token.trim();
        if t.is_empty() {
            return Err("empty expression".to_string());
        }
        let lower = t.to_ascii_lowercase();
        if self.register_map.contains_key(lower.as_str()) {
            return self
                .reg_read_by_name(&lower)
                .map_err(|e| format!("failed to read register {}: {:?}", lower, e));
        }
        if let Some(val) = self.statics.lookup_symbol_u64(t) {
            return Ok(val);
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(sym) = self.exports().iter().find(|s| s.name == t) {
            return Ok(sym.target_addr);
        }
        let clean = t.replace('_', "");
        let lower_clean = clean.to_ascii_lowercase();
        if let Some(hex) = lower_clean.strip_prefix("0x") {
            return u64::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid hex value '{}'", token));
        }
        if let Ok(v) = clean.parse::<i64>() {
            return Ok(v as u64);
        }
        if let Ok(v) = clean.parse::<u64>() {
            return Ok(v);
        }
        Err(format!("unknown symbol or invalid address '{}'", token))
    }

    pub fn annotate_address(&self, addr: u64) -> Option<String> {
        if addr == 0 {
            return None;
        }
        for sym in self.statics.symbols() {
            if let StaticSymbolKind::SectionData { address, size, .. } = sym.kind {
                if addr == address {
                    return Some(sym.name.clone());
                }
                if addr > address && addr < address + size as u64 {
                    return Some(format!("{}+0x{:x}", sym.name, addr - address));
                }
            }
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let exports = self.exports();
            if !exports.is_empty() {
                if let Some(sym) = exports.iter().find(|s| s.trampoline_addr == addr) {
                    return Some(format!("stub!{}", sym.name));
                }
                let mut best: Option<(&ExportedSymbol, u64)> = None;
                for sym in exports {
                    if sym.target_addr <= addr {
                        let off = addr - sym.target_addr;
                        if off <= 0x4000 && best.is_none_or(|(_, b)| off < b) {
                            best = Some((sym, off));
                        }
                    }
                }
                if let Some((sym, off)) = best {
                    let dll = sym.dll.trim_end_matches(".dll");
                    if off == 0 {
                        return Some(format!("{}!{}", dll, sym.name));
                    }
                    return Some(format!("{}!{}+0x{:x}", dll, sym.name, off));
                }
            }
        }
        let text_base = self.text_base();
        let text_size = if self.backend() == Backend::Unicorn {
            UNICORN_TEXT_SIZE as u64
        } else {
            0x10000
        };
        if addr >= text_base && addr < text_base + text_size {
            return Some(format!("[.text+0x{:x}]", addr - text_base));
        }
        let layout = self.statics.layout();
        for (label, base, size) in [
            (
                SectionKind::Rodata.label(),
                layout.rodata_base,
                layout.rodata_size as u64,
            ),
            (".data", layout.data_base, layout.data_size as u64),
            (".bss", layout.bss_base, layout.bss_size as u64),
        ] {
            if addr >= base && addr < base + size {
                return Some(format!("[{}+0x{:x}]", label, addr - base));
            }
        }
        if let Ok(sp) = self.reg_read_by_name(self.sp_name) {
            let diff = addr.abs_diff(sp);
            if diff <= 0x2000 {
                return Some("[stack]".to_string());
            }
        }
        None
    }

    pub fn format_mem_dump(&self, addr: u64, len: usize) -> Result<Vec<String>, String> {
        let len = len.clamp(1, 1024);
        let data = self
            .read_mem(addr, len)
            .map_err(|e| format!("failed to read memory at 0x{:016x}: {:?}", addr, e))?;
        let mut lines = Vec::new();
        let header_ann = self
            .annotate_address(addr)
            .map(|a| format!("  ; {}", a))
            .unwrap_or_default();
        lines.push(format!(
            "mem @ 0x{:016x} ({} bytes){}",
            addr, len, header_ann
        ));
        for (row_idx, chunk) in data.chunks(16).enumerate() {
            let row_addr = addr + (row_idx * 16) as u64;
            let mut hex_part = String::with_capacity(48);
            let mut ascii_part = String::with_capacity(16);
            for i in 0..16 {
                if let Some(&b) = chunk.get(i) {
                    hex_part.push_str(&format!("{:02x} ", b));
                    let ch = if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    };
                    ascii_part.push(ch);
                } else {
                    hex_part.push_str("   ");
                }
            }
            lines.push(format!(
                "0x{:016x}: {} |{}|",
                row_addr, hex_part, ascii_part
            ));
        }
        Ok(lines)
    }

    pub fn format_disasm(&self, addr: u64, count: usize) -> Result<Vec<String>, String> {
        let count = count.clamp(1, 64);
        let max_bytes = (count * 15).min(1024);
        let mut data = None;
        for try_size in [max_bytes, 256, 64, 16] {
            let sz = try_size.min(max_bytes);
            if let Ok(buf) = self.read_mem(addr, sz) {
                data = Some(buf);
                break;
            }
        }
        let Some(bytes) = data else {
            return Err(format!("failed to read memory at 0x{:016x}", addr));
        };
        let bitness = (self.byte_size * 8) as u32;
        let mut decoder = Decoder::with_ip(bitness, &bytes, addr, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let mut lines = Vec::new();
        for _ in 0..count {
            if !decoder.can_decode() {
                break;
            }
            let instr = decoder.decode();
            let ip = instr.ip();
            let start = (ip - addr) as usize;
            let end = (start + instr.len()).min(bytes.len());
            let hex_bytes = hex::encode(&bytes[start..end]);
            let mut text = String::new();
            formatter.format(&instr, &mut text);
            let ann = self
                .annotate_address(ip)
                .map(|a| format!("  ; {}", a))
                .unwrap_or_default();
            lines.push(format!("0x{:016x}  {:<22}  {}{}", ip, hex_bytes, text, ann));
            if instr.is_invalid() {
                break;
            }
        }
        Ok(lines)
    }

    pub fn xmm_count(&self) -> usize {
        if self.byte_size == 8 { 16 } else { 8 }
    }

    pub fn read_xmm_state(&self) -> Result<([u128; 16], u32), MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let mut regs = [0u128; 16];
                let count = self.xmm_count();
                for (i, reg) in UNICORN_XMM_REGS.iter().take(count).enumerate() {
                    let raw = emu.reg_read_long(*reg).map_err(MachineError::Unicorn)?;
                    let mut buf = [0u8; 16];
                    let n = raw.len().min(16);
                    buf[..n].copy_from_slice(&raw[..n]);
                    regs[i] = u128::from_le_bytes(buf);
                }
                let mxcsr = emu
                    .reg_read(RegisterX86::MXCSR)
                    .map_err(MachineError::Unicorn)? as u32;
                Ok((regs, mxcsr))
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => Ok(native.read_xmm()),
        }
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), MachineError> {
        if idx >= self.xmm_count() {
            return Err(MachineError::Unsupported);
        }
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let buf = val.to_le_bytes();
                emu.reg_write_long(UNICORN_XMM_REGS[idx], &buf)
                    .map_err(MachineError::Unicorn)
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => {
                native.write_xmm(idx, val).map_err(MachineError::Native)
            }
        }
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .reg_write(RegisterX86::MXCSR, val as u64)
                .map_err(MachineError::Unicorn),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => {
                native.write_mxcsr(val).map_err(MachineError::Native)
            }
        }
    }

    pub fn capture_xmm(&mut self) -> XmmSnapshot {
        let count = self.xmm_count();
        let (vals, mxcsr) = self.read_xmm_state().unwrap_or(([0; 16], 0));
        let mut regs = Vec::with_capacity(count);
        for i in 0..count {
            let value = vals[i];
            let changed = self.previous_xmm[i] != value;
            regs.push(XmmEntry {
                name: XMM_NAMES[i],
                value,
                changed,
            });
        }
        let mxcsr_changed = self.previous_mxcsr != mxcsr;
        self.previous_xmm = vals;
        self.previous_mxcsr = mxcsr;
        XmmSnapshot {
            regs,
            mxcsr,
            mxcsr_changed,
        }
    }

    pub fn print_xmm(&mut self) {
        let snap = self.capture_xmm();
        println!(
            "{}",
            Yellow.paint("----------------- sse / xmm context -----------------")
        );
        for pair in snap.regs.chunks(2) {
            for entry in pair {
                let val_str = format!("0x{:032x}", entry.value);
                if entry.changed {
                    print!("{:<5} : {}  ", entry.name, Blue.paint(val_str));
                } else {
                    print!("{:<5} : {}  ", entry.name, val_str);
                }
            }
            println!();
        }
        let mxcsr_str = format!("0x{:08x}", snap.mxcsr);
        if snap.mxcsr_changed {
            print!("mxcsr : {}  ", Blue.paint(mxcsr_str));
        } else {
            print!("mxcsr : {}  ", mxcsr_str);
        }
        for (name, bit) in [
            ("ie", 0),
            ("de", 1),
            ("ze", 2),
            ("oe", 3),
            ("ue", 4),
            ("pe", 5),
        ] {
            let set = (snap.mxcsr >> bit) & 1;
            if set == 1 {
                print!("{} ", Blue.paint(format!("{}(1)", name)));
            } else {
                print!("{}(0) ", name);
            }
        }
        println!("\n");
    }

    pub fn write_reg_from_str(&mut self, name: &str, value_str: &str) -> Result<String, String> {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("xmm") {
            let idx: usize = rest
                .parse()
                .map_err(|_| format!("unknown xmm register '{}'", name))?;
            if idx >= self.xmm_count() {
                return Err(format!(
                    "register '{}' not available in current architecture",
                    lower
                ));
            }
            let val = parse_u128_literal(value_str)?;
            self.write_xmm(idx, val)
                .map_err(|e| format!("failed to write {}: {:?}", lower, e))?;
            return Ok(format!("{} = 0x{:032x}", lower, val));
        }
        if lower.starts_with("ymm") || lower.starts_with("zmm") {
            let is_zmm = lower.starts_with("zmm");
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            if self.backend() == Backend::Native {
                let simd = HostSimdSupport::detect();
                if is_zmm && !simd.avx512 {
                    return Err(format!(
                        "register '{}' requires x86-64-v4 / AVX-512, which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate",
                        lower
                    ));
                }
                if !is_zmm && !simd.avx {
                    return Err(format!(
                        "register '{}' requires x86-64-v3 / AVX, which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate",
                        lower
                    ));
                }
            }
            return Err(format!(
                "register '{}' inspection/write (CONTEXT_XSTATE / NT_X86_XSTATE) is not implemented yet; only xmm0-xmm15 and mxcsr are currently supported",
                lower
            ));
        }
        if lower == "mxcsr" {
            let val = self.resolve_expr_u64(value_str)? as u32;
            self.write_mxcsr(val)
                .map_err(|e| format!("failed to write mxcsr: {:?}", e))?;
            return Ok(format!("mxcsr = 0x{:08x}", val));
        }
        let val = self.resolve_expr_u64(value_str)?;
        self.reg_write_by_name(&lower, val)
            .map_err(|e| format!("failed to write {}: {:?}", lower, e))?;
        Ok(format!("{} = 0x{:016x}", lower, val))
    }

    pub fn unsupported_simd_command_message(&self, cmd: &str) -> Option<String> {
        let lower = cmd.to_ascii_lowercase();
        if lower != ":ymm" && lower != ":zmm" {
            return None;
        }
        let is_zmm = lower == ":zmm";
        #[cfg(any(
            all(windows, target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "x86_64")
        ))]
        if self.backend() == Backend::Native {
            let simd = HostSimdSupport::detect();
            if is_zmm && !simd.avx512 {
                return Some(
                    "':zmm' requires x86-64-v4 / AVX-512, which is not supported by this host CPU/OS in native backend; use ':xmm' or --backend unicorn"
                        .to_string(),
                );
            }
            if !is_zmm && !simd.avx {
                return Some(
                    "':ymm' requires x86-64-v3 / AVX, which is not supported by this host CPU/OS in native backend; use ':xmm' or --backend unicorn"
                        .to_string(),
                );
            }
        }
        let reg_kind = if is_zmm { "ZMM" } else { "YMM" };
        Some(format!(
            "'{}' is not supported yet ({} requires CONTEXT_XSTATE / NT_X86_XSTATE); use ':xmm' for xmm0-xmm15 + mxcsr",
            lower, reg_kind
        ))
    }

    pub fn completion_candidates(&self) -> Vec<String> {
        let mut out: Vec<String> = self.register_map.keys().map(|s| (*s).to_string()).collect();
        for name in XMM_NAMES.iter().take(self.xmm_count()) {
            out.push((*name).to_string());
        }
        out.push("mxcsr".to_string());
        for sym in self.statics.symbols() {
            out.push(sym.name.clone());
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        for sym in self.exports() {
            out.push(sym.name.to_string());
        }
        out
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn exports(&self) -> &[ExportedSymbol] {
        match &self.engine {
            ExecutionEngine::Native(native) => native.exports(),
            ExecutionEngine::Unicorn(_) => &[],
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn iocp_notifier(&self) -> Option<IocpNotifier> {
        match &self.engine {
            ExecutionEngine::Native(native) => Some(native.iocp_notifier()),
            ExecutionEngine::Unicorn(_) => None,
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn wait_iocp_event(&mut self, timeout_ms: u32) -> Option<IocpEvent> {
        match &mut self.engine {
            ExecutionEngine::Native(native) => native.wait_iocp_event(timeout_ms),
            ExecutionEngine::Unicorn(_) => None,
        }
    }

    pub fn drain_child_output(&mut self) -> Vec<u8> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(_) => Vec::new(),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.drain_output(),
        }
    }

    pub fn write_child_stdin(&self, data: &[u8]) -> Result<usize, MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(_) => Err(MachineError::Unsupported),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => {
                native.write_stdin(data).map_err(MachineError::Native)
            }
        }
    }

    pub fn status_summary(&self) -> String {
        let mut s = format!(
            "{:?} {:?} | {:?} | [{}]",
            self.cpu.0,
            self.cpu.1,
            self.backend(),
            self.statics.active_section().label()
        );
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let ExecutionEngine::Native(native) = &self.engine {
            s.push_str(&format!(
                " (PID {}) | code=0x{:x}",
                native.pid(),
                native.code_base()
            ));
            if let Some(teb) = native.teb_address() {
                s.push_str(&format!(" | TEB(gs)=0x{:x}", teb));
            }
            s.push_str(&format!(
                " | SIMD: {} | {} APIs",
                HostSimdSupport::detect().label(),
                native.exports().len()
            ));
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let ExecutionEngine::Native(native) = &self.engine {
            s.push_str(&format!(
                " (PID {}) | code=0x{:x} | fs_base=0x{:x} | SIMD: {}",
                native.pid(),
                native.code_base(),
                native.fs_base(),
                HostSimdSupport::detect().label()
            ));
        }
        s
    }

    pub fn write_static_mem(
        &mut self,
        section: SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .mem_write(address, data)
                .map_err(|e| format!("unicorn mem_write failed: {:?}", e)),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.write_static_mem(section, address, data),
        }
    }

    pub fn apply_directive(&mut self, line: &str) -> Result<DirectiveOutcome, String> {
        let outcome = self.statics.try_apply_directive(line)?;
        match &outcome {
            DirectiveOutcome::AllocatedData {
                section,
                address,
                bytes,
                ..
            } => {
                self.write_static_mem(*section, *address, bytes)?;
            }
            DirectiveOutcome::ReservedBss { address, size, .. } => {
                let zeros = vec![0u8; *size];
                self.write_static_mem(SectionKind::Bss, *address, &zeros)?;
            }
            DirectiveOutcome::NotDirective
            | DirectiveOutcome::SectionChanged(_)
            | DirectiveOutcome::DefinedConst { .. } => {}
        }
        Ok(outcome)
    }

    pub fn format_statics(&self) -> Vec<String> {
        let layout = self.statics.layout();
        let mut lines = vec![
            format!(
                "sections: {} = 0x{:016x} (RO) | .data = 0x{:016x} (RW) | .bss = 0x{:016x} (RW)",
                SectionKind::Rodata.label(),
                layout.rodata_base,
                layout.data_base,
                layout.bss_base
            ),
            format!("active  : {}", self.statics.active_section().label()),
        ];
        for sym in self.statics.symbols() {
            match sym.kind {
                StaticSymbolKind::SectionData {
                    section,
                    address,
                    size,
                } => {
                    lines.push(format!(
                        "{:<24} {:<8} addr=0x{:016x} size={} (0x{:x})",
                        sym.name,
                        section.label(),
                        address,
                        size,
                        size
                    ));
                }
                StaticSymbolKind::Constant(val) => {
                    if val < 0 {
                        lines.push(format!(
                            "{:<24} {:<8} value={} (-0x{:x})",
                            sym.name,
                            "equ",
                            val,
                            val.unsigned_abs()
                        ));
                    } else {
                        lines.push(format!(
                            "{:<24} {:<8} value={} (0x{:x})",
                            sym.name, "equ", val, val as u64
                        ));
                    }
                }
            }
        }
        lines
    }

    pub fn print_statics(&self) {
        println!(
            "{}",
            Yellow.paint("----------------- static symbols -----------------")
        );
        for line in self.format_statics() {
            println!("{}", line);
        }
        println!();
    }

    pub(crate) fn init_unicorn(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<Unicorn<'static, ()>, MachineError> {
        Unicorn::new(arch.into(), mode.into()).map_err(MachineError::Unicorn)
    }

    pub(crate) fn init_keystone(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<keystone::Keystone, MachineError> {
        keystone::Keystone::new(arch.into(), mode.into()).map_err(MachineError::Keystone)
    }

    pub(crate) fn get_arch_name(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<&'static str, MachineError> {
        match arch {
            cpu::Arch::X86 => match mode {
                cpu::Mode::Mode32 => Ok("x32"),
                cpu::Mode::Mode64 => Ok("x64"),
                // _ => Err(MachineError::Unsupported),
            },
            // _ => Err(MachineError::Unsupported),
        }
    }

    pub(crate) fn get_arch_meta(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<Box<dyn cpu::ArchMeta>, MachineError> {
        let arch_name = Self::get_arch_name(arch, mode)?;
        Self::get_arch_meta_from_name(arch_name)
    }

    pub(crate) fn get_arch_meta_from_name(
        arch_name: &str,
    ) -> Result<Box<dyn cpu::ArchMeta>, MachineError> {
        match arch_name {
            "x32" => Ok(Box::new(cpu::X32::new(cpu::Arch::X86))),
            "x64" => Ok(Box::new(cpu::X64::new(cpu::Arch::X86))),
            _ => Err(MachineError::Unsupported),
        }
    }

    pub fn set_sp(&mut self, value: u64) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                emu.reg_write(self.sp, value).map_err(MachineError::Unicorn)
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native
                .reg_write(self.sp_name, value)
                .map_err(MachineError::Native),
        }
    }
    pub fn set_fp(&mut self, value: u64) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                emu.reg_write(self.fp, value).map_err(MachineError::Unicorn)
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native
                .reg_write(self.fp_name, value)
                .map_err(MachineError::Native),
        }
    }
}

impl<'a> Machine<'a> {
    pub fn print_machine(&self) {
        println!(
            "arch: {:?} mode: {:?} backend: {:?}",
            self.cpu.0,
            self.cpu.1,
            self.backend()
        );
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let ExecutionEngine::Native(native) = &self.engine {
            print!(
                "child pid: {} code_base: 0x{:016x}",
                native.pid(),
                native.code_base()
            );
            if let Some(teb) = native.teb_address() {
                print!(" gs_base(TEB): 0x{:016x}", teb);
            }
            println!();
            println!(
                "SIMD: {} | exported Win32 APIs: {} (type ':exports' to list)",
                HostSimdSupport::detect().label(),
                native.exports().len()
            );
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let ExecutionEngine::Native(native) = &self.engine {
            println!(
                "child pid: {} code_base: 0x{:016x} fs_base: 0x{:016x} SIMD: {}",
                native.pid(),
                native.code_base(),
                native.fs_base(),
                HostSimdSupport::detect().label()
            );
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn print_exports(&self) {
        let exports = self.exports();
        if exports.is_empty() {
            println!("no exported Win32 APIs in current backend");
            return;
        }
        println!(
            "{}",
            Yellow.paint("----------------- exported Win32 APIs -----------------")
        );
        for sym in exports {
            println!(
                "{:<32} {:<15} addr=0x{:016x} stub=0x{:016x}",
                sym.name, sym.dll, sym.target_addr, sym.trampoline_addr
            );
        }
        println!();
    }

    pub fn print_register(&mut self) {
        println!(
            "{}",
            Yellow.paint("----------------- cpu context -----------------")
        );

        let mut current_reg_val_map = HashMap::new();
        for &reg_name in &self.sorted_reg_names {
            if reg_name == "end" {
                println!();
                continue;
            }

            // pad reg_name to 3 bytes
            let mut padded_reg_name = reg_name.to_string();
            while padded_reg_name.len() < 3 {
                padded_reg_name.push(' ');
            }

            let reg_val = self.reg_read_by_name(reg_name).unwrap();
            let previous_reg_val = *self.previous_reg_value.get(reg_name).unwrap();

            let reg_val_str = match self.byte_size {
                4 => format!("0x{:08x}", reg_val),
                8 => format!("0x{:016x}", reg_val),
                _ => unreachable!(),
            };

            if previous_reg_val != reg_val {
                print!("{} : {} ", padded_reg_name, Blue.paint(reg_val_str));
            } else {
                print!("{} : {} ", padded_reg_name, reg_val_str);
            }
            current_reg_val_map.insert(reg_name, reg_val);
            if reg_name == "flags" {
                self.print_flags(reg_val);
            }
        }
        self.previous_reg_value = current_reg_val_map;
    }

    pub fn asm(&self, str: String, address: u64) -> Result<AsmResult, Error> {
        if has_leading_colon_statement(&str) {
            return Err(Error::ASM_INVALIDOPERAND);
        }
        let local_labels = collect_defined_labels(&str);
        let resolved_statics = self
            .statics
            .resolve_symbols_in_asm_skip(&str, &local_labels);
        #[cfg(all(windows, target_arch = "x86_64"))]
        let input = match &self.engine {
            ExecutionEngine::Native(native) => native.resolve_symbols(&resolved_statics),
            ExecutionEngine::Unicorn(_) => resolved_statics,
        };
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        let input = resolved_statics;

        self.assembler.asm(input, address)
    }

    /// Assemble with Keystone, reject silent 0-byte failures, and round-trip decode via `iced-x86`.
    pub fn asm_verified(&self, src: &str, address: u64) -> Result<VerifiedAsm, String> {
        if has_leading_colon_statement(src) {
            return Err(
                "invalid syntax: statement cannot start with ':' (if this is a REPL command, check spelling)"
                    .to_string(),
            );
        }
        let encoded = self
            .asm(src.to_string(), address)
            .map_err(|e| format!("{:?}", e))?;
        let hex = encoded.to_string();

        if encoded.bytes.is_empty() {
            if has_instruction_content(src) {
                return Err(
                    "assembler produced 0 bytes for non-empty instruction (check syntax, e.g. Intel requires 'qword ptr [rsp+32]')"
                        .to_string(),
                );
            }
            return Ok(VerifiedAsm {
                bytes: Vec::new(),
                hex,
                disassembly: String::new(),
                warning: None,
            });
        }

        let bitness = (self.byte_size * 8) as u32;
        let mut decoder = Decoder::with_ip(bitness, &encoded.bytes, address, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let mut decoded_len = 0usize;
        let mut formatted_list = Vec::new();
        let mut decoded_mnemonics = Vec::new();

        while decoder.can_decode() {
            let instr = decoder.decode();
            if instr.is_invalid() {
                return Err(format!(
                    "round-trip decode failed at +0x{:x} (bytes: {})",
                    decoded_len, hex
                ));
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            if self.backend() == Backend::Native {
                check_native_simd_support(&instr, HostSimdSupport::detect())?;
            }
            decoded_len += instr.len();
            let mut text = String::new();
            formatter.format(&instr, &mut text);
            decoded_mnemonics.push(extract_mnemonic(&text, false));
            formatted_list.push(text);
        }

        if decoded_len != encoded.bytes.len() {
            return Err(format!(
                "round-trip decode length mismatch: decoded {} of {} bytes ({})",
                decoded_len,
                encoded.bytes.len(),
                hex
            ));
        }

        let mut warning = None;
        if !src.contains('\n') && !src.contains(';') && decoded_mnemonics.len() == 1 {
            let raw_in = extract_mnemonic(src, true);
            let raw_dec = &decoded_mnemonics[0];
            if !raw_in.is_empty() && !mnemonics_match(&raw_in, raw_dec) {
                warning = Some(format!(
                    "mnemonic mismatch: input '{}' decoded as '{}'",
                    raw_in, raw_dec
                ));
            }
        }

        Ok(VerifiedAsm {
            bytes: encoded.bytes,
            hex,
            disassembly: formatted_list.join("; "),
            warning,
        })
    }

    pub fn write_code_at(&mut self, offset: usize, byte_arr: &[u8]) -> Result<(), String> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                if offset
                    .checked_add(byte_arr.len())
                    .is_none_or(|end| end > UNICORN_TEXT_SIZE)
                {
                    return Err(format!(
                        "code exceeds {} byte .text section",
                        UNICORN_TEXT_SIZE
                    ));
                }
                emu.mem_write(offset as u64, byte_arr)
                    .map_err(|e| format!("unicorn mem_write failed: {:?}", e))
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.write_code_at(offset, byte_arr),
        }
    }

    pub fn execute_instruction(&mut self, byte_arr: Vec<u8>) -> Result<(), String> {
        let offset = self.text_cursor;
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let address = offset as u64;
                let _ = emu.mem_write(address, &byte_arr);
                let _ = emu.emu_start(
                    address,
                    address + byte_arr.len() as u64,
                    10 * SECOND_SCALE,
                    1000,
                );
                Ok(())
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.execute_at(offset, &byte_arr),
        }
    }

    /// Start executing an instruction with a 20ms fast-path.
    /// Fast instructions complete immediately; blocking calls (e.g. `ReadFile` on stdin) return `Running`.
    pub fn start_execute_instruction(&mut self, byte_arr: Vec<u8>) -> StartExecResult {
        if byte_arr.is_empty() {
            return StartExecResult::Immediate(Ok(()));
        }
        let offset = self.text_cursor;
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let address = offset as u64;
                let _ = emu.mem_write(address, &byte_arr);
                let _ = emu.emu_start(
                    address,
                    address + byte_arr.len() as u64,
                    10 * SECOND_SCALE,
                    1000,
                );
                StartExecResult::Immediate(Ok(()))
            }
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => match native.start_execute_at(offset, &byte_arr) {
                Ok(expected_bp) => match native.poll_execute(expected_bp, 20) {
                    ExecPoll::Finished(res) => StartExecResult::Immediate(res),
                    ExecPoll::Running => StartExecResult::Running(RunningExecution {
                        expected_bp,
                        label_to_commit: None,
                    }),
                },
                Err(err) => StartExecResult::Immediate(Err(err)),
            },
        }
    }

    /// Non-blocking poll of an in-flight native execution.
    pub fn poll_execution(&mut self, handle: &RunningExecution, wait_ms: u32) -> ExecPoll {
        let poll = match &mut self.engine {
            ExecutionEngine::Unicorn(_) => ExecPoll::Finished(Ok(())),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.poll_execute(handle.expected_bp, wait_ms),
        };
        if matches!(poll, ExecPoll::Finished(_)) {
            self.commit_running_label(handle);
        }
        poll
    }

    /// Interrupt an in-flight native execution (e.g. Ctrl-C during ReadFile or infinite loop).
    pub fn interrupt_execution(&mut self, handle: &RunningExecution) {
        #[cfg(any(
            all(windows, target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "x86_64")
        ))]
        if let ExecutionEngine::Native(native) = &mut self.engine {
            native.interrupt_execute();
        }
        self.commit_running_label(handle);
    }

    pub fn commit_running_label(&mut self, handle: &RunningExecution) {
        if let Some((ref name, entry_addr, len, next_cursor)) = handle.label_to_commit {
            self.statics
                .define_text_label(name.clone(), entry_addr, len);
            self.text_cursor = next_cursor;
        }
    }

    /// Non-blocking variant of `run_text_block` for the interactive TUI.
    pub fn start_text_block(&mut self, lines: &[String]) -> Result<StartBlockResult, String> {
        let source = join_block_lines(lines);
        let primary_label = leading_label_name(lines);
        let is_function = primary_label.is_some() && block_ends_with_ret(lines);

        let entry_offset = self.text_cursor;
        let entry_addr = self.code_address();
        let encoded = self.asm_verified(&source, entry_addr)?;
        let hex = encoded.hex;

        if is_function {
            let name = primary_label.unwrap();
            let len = encoded.bytes.len();
            if let Err(err) = self.write_code_at(entry_offset, &encoded.bytes) {
                return Ok(StartBlockResult::Immediate {
                    label: Some(name),
                    address: entry_addr,
                    hex,
                    exec_error: Some(err),
                });
            }
            self.statics
                .define_text_label(name.clone(), entry_addr, len);
            self.text_cursor = (entry_offset + len + 15) & !15;
            Ok(StartBlockResult::DefinedFunction {
                name,
                address: entry_addr,
                bytes_len: len,
                hex,
            })
        } else {
            let len = encoded.bytes.len();
            let next_cursor = (entry_offset + len + 1 + 15) & !15;
            match self.start_execute_instruction(encoded.bytes) {
                StartExecResult::Immediate(res) => {
                    if let Some(ref name) = primary_label {
                        self.statics
                            .define_text_label(name.clone(), entry_addr, len);
                        self.text_cursor = next_cursor;
                    }
                    Ok(StartBlockResult::Immediate {
                        label: primary_label,
                        address: entry_addr,
                        hex,
                        exec_error: res.err(),
                    })
                }
                StartExecResult::Running(mut handle) => {
                    if let Some(ref name) = primary_label {
                        handle.label_to_commit = Some((name.clone(), entry_addr, len, next_cursor));
                    }
                    Ok(StartBlockResult::Running {
                        label: primary_label,
                        address: entry_addr,
                        hex,
                        handle,
                    })
                }
            }
        }
    }

    /// Assemble and either store (function ending in `ret`) or store + execute a multi-line `.text` block.
    pub fn run_text_block(&mut self, lines: &[String]) -> Result<BlockResult, String> {
        let source = join_block_lines(lines);
        let primary_label = leading_label_name(lines);
        let is_function = primary_label.is_some() && block_ends_with_ret(lines);

        let entry_offset = self.text_cursor;
        let entry_addr = self.code_address();
        let encoded = self.asm_verified(&source, entry_addr)?;
        let hex = encoded.hex;

        if is_function {
            let name = primary_label.unwrap();
            let len = encoded.bytes.len();
            if let Err(err) = self.write_code_at(entry_offset, &encoded.bytes) {
                return Ok(BlockResult::Executed {
                    label: Some(name),
                    address: entry_addr,
                    hex,
                    exec_error: Some(err),
                });
            }
            self.statics
                .define_text_label(name.clone(), entry_addr, len);
            self.text_cursor = (entry_offset + len + 15) & !15;
            Ok(BlockResult::DefinedFunction {
                name,
                address: entry_addr,
                bytes_len: len,
                hex,
            })
        } else {
            let len = encoded.bytes.len();
            let exec_error = self.execute_instruction(encoded.bytes).err();
            if let Some(ref name) = primary_label {
                self.statics
                    .define_text_label(name.clone(), entry_addr, len);
                self.text_cursor = (entry_offset + len + 1 + 15) & !15;
            }
            Ok(BlockResult::Executed {
                label: primary_label,
                address: entry_addr,
                hex,
                exec_error,
            })
        }
    }

    pub fn write_instruction(&mut self, byte_arr: Vec<u8>) {
        if let Err(err) = self.execute_instruction(byte_arr) {
            println!("execution error: {}", err);
        }
    }

    pub fn capture_registers(&mut self) -> RegisterSnapshot {
        let mut current_reg_val_map = HashMap::new();
        let mut rows = Vec::new();
        let mut current_row = Vec::new();
        let mut flags_val = 0u64;

        for &reg_name in &self.sorted_reg_names {
            if reg_name == "end" {
                if !current_row.is_empty() {
                    rows.push(std::mem::take(&mut current_row));
                }
                continue;
            }

            let reg_val = self.reg_read_by_name(reg_name).unwrap_or(0);
            let previous_reg_val = *self.previous_reg_value.get(reg_name).unwrap_or(&reg_val);

            current_row.push(RegEntry {
                name: reg_name.to_string(),
                value: reg_val,
                changed: previous_reg_val != reg_val,
            });
            current_reg_val_map.insert(reg_name, reg_val);
            if reg_name == "flags" {
                flags_val = reg_val;
            }
        }
        if !current_row.is_empty() {
            rows.push(current_row);
        }
        self.previous_reg_value = current_reg_val_map;

        let flag_bits: [(&'static str, u32); 10] = [
            ("cf", 0),
            ("pf", 2),
            ("af", 4),
            ("zf", 6),
            ("sf", 7),
            ("tf", 8),
            ("if", 9),
            ("df", 10),
            ("of", 11),
            ("ac", 18),
        ];
        let flags = flag_bits
            .iter()
            .map(|&(name, bit)| FlagEntry {
                name,
                set: ((flags_val >> bit) & 1) == 1,
            })
            .collect();

        RegisterSnapshot {
            rows,
            flags,
            byte_size: self.byte_size,
        }
    }

    pub fn capture_stack(&self, row_count: usize) -> StackSnapshot {
        let cur_sp_val = match self.reg_read_by_name(self.sp_name) {
            Ok(v) => v,
            Err(e) => {
                return StackSnapshot {
                    rows: Vec::new(),
                    byte_size: self.byte_size,
                    error: Some(format!("failed to read stack pointer: {:?}", e)),
                };
            }
        };

        let cur_bp_val = self.reg_read_by_name(self.fp_name).ok();
        let row_bytes = (4 * self.byte_size) as u64;
        let aligned_sp = cur_sp_val - (cur_sp_val % row_bytes);
        let rows_before = (row_count / 2) as u64;
        let start_address = aligned_sp.saturating_sub(rows_before * row_bytes);
        let mem_data = match self.read_mem(start_address, self.byte_size * 4 * row_count) {
            Ok(data) => data,
            Err(e) => {
                return StackSnapshot {
                    rows: Vec::new(),
                    byte_size: self.byte_size,
                    error: Some(format!(
                        "failed to read stack at 0x{:x}: {:?}",
                        start_address, e
                    )),
                };
            }
        };

        let mut rows = Vec::with_capacity(row_count);
        for idx in (0..mem_data.len()).step_by(4 * self.byte_size) {
            let row_addr = start_address + idx as u64;
            let mut words = Vec::with_capacity(4);
            let mut has_sp = false;
            let mut has_bp = false;
            let mut annotations: Vec<String> = Vec::new();
            for offset in 0..4 {
                let start_pos = idx + offset * self.byte_size;
                let end_pos = start_pos + self.byte_size;
                let raw = &mem_data[start_pos..end_pos];
                let mut cur = raw.to_vec();
                cur.reverse();
                let word_val = if self.byte_size == 8 {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(raw);
                    u64::from_le_bytes(arr)
                } else {
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(raw);
                    u64::from(u32::from_le_bytes(arr))
                };
                if word_val != 0
                    && annotations.len() < 2
                    && let Some(ann) = self.annotate_address(word_val)
                    && !annotations.contains(&ann)
                {
                    annotations.push(ann);
                }
                let word_addr = start_address + start_pos as u64;
                let is_sp = word_addr == cur_sp_val;
                let is_bp = cur_bp_val == Some(word_addr);
                has_sp |= is_sp;
                has_bp |= is_bp;
                words.push(StackWord {
                    hex: hex::encode(cur),
                    is_sp,
                    is_bp,
                });
            }
            rows.push(StackRow {
                address: row_addr,
                has_sp,
                has_bp,
                words,
                annotations,
            });
        }

        StackSnapshot {
            rows,
            byte_size: self.byte_size,
            error: None,
        }
    }

    pub fn print_stack(&self) {
        println!(
            "{}",
            Purple.paint("----------------- stack context -----------------")
        );
        let cur_sp_val = match self.reg_read_by_name(self.sp_name) {
            Ok(v) => v,
            Err(e) => {
                println!("failed to read stack pointer: {:?}\n", e);
                return;
            }
        };

        let row_bytes = (4 * self.byte_size) as u64;
        let aligned_sp = cur_sp_val - (cur_sp_val % row_bytes);
        let start_address = aligned_sp.saturating_sub(2 * row_bytes);
        let mem_data = match self.read_mem(start_address, self.byte_size * 4 * 5) {
            Ok(data) => data,
            Err(e) => {
                println!("failed to read stack at 0x{:x}: {:?}\n", start_address, e);
                return;
            }
        };

        // 8 个字节打印一次
        (0..mem_data.len())
            .step_by(4 * self.byte_size)
            .for_each(|idx| {
                match self.byte_size {
                    4 => print!("{:08x} : ", start_address + idx as u64),
                    8 => print!("{:016x} : ", start_address + idx as u64),
                    _ => unreachable!(),
                }

                (0..4).for_each(|offset| {
                    let (start_pos, end_pos) = (
                        idx + offset * self.byte_size,
                        idx + offset * self.byte_size + self.byte_size,
                    );
                    let mut cur = mem_data[start_pos..end_pos].to_vec();
                    cur.reverse();
                    if (start_address + start_pos as u64) == cur_sp_val {
                        print!("{} ", Blue.paint(hex::encode(cur)));
                    } else {
                        print!("{} ", hex::encode(cur));
                    }
                });
                println!();
            });
        println!();
    }

    fn print_flags(&self, flag_val: u64) {
        let flag_names = ["cf", "pf", "af", "zf", "sf", "tf", "if", "df", "of", "ac"];
        let name_to_bit = [
            ("cf", 0),
            ("pf", 2),
            ("af", 4),
            ("zf", 6),
            ("sf", 7),
            ("tf", 8),
            ("if", 9),
            ("df", 10),
            ("of", 11),
            ("ac", 18),
        ]
        .into_iter()
        .collect::<HashMap<_, _>>();

        for flag_name in flag_names {
            let bit_pos = name_to_bit.get(flag_name).unwrap();
            let flag_val = flag_val >> (*bit_pos as u64) & 1;
            match flag_val {
                0 => print!("{}({}) ", flag_name, flag_val),
                1 => print!("{} ", Blue.paint(format!("{}({})", flag_name, flag_val))),
                _ => unreachable!(),
            }
        }
    }
}

fn parse_u128_literal(token: &str) -> Result<u128, String> {
    let t = token.trim();
    if t.is_empty() {
        return Err("empty 128-bit literal".to_string());
    }
    let clean = t.replace('_', "");
    let lower = clean.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return u128::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid 128-bit hex value '{}'", token));
    }
    clean
        .parse::<u128>()
        .map_err(|_| format!("invalid 128-bit value '{}'", token))
}

fn extract_mnemonic(text: &str, strip_labels: bool) -> String {
    let mut s = text.trim();
    if strip_labels {
        while let Some(colon) = s.find(':') {
            let candidate = s[..colon].trim();
            if !candidate.is_empty()
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                s = s[colon + 1..].trim_start();
            } else {
                break;
            }
        }
    }
    for token in s.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "lock" | "rep" | "repe" | "repz" | "repne" | "repnz"
        ) {
            continue;
        }
        return lower;
    }
    String::new()
}

fn normalize_mnemonic(m: &str) -> &str {
    match m {
        "jz" => "je",
        "jnz" => "jne",
        "jc" | "jnae" => "jb",
        "jnc" | "jnb" => "jae",
        "jna" => "jbe",
        "jnbe" => "ja",
        "jnge" => "jl",
        "jnl" => "jge",
        "jng" => "jle",
        "jnle" => "jg",
        "jpe" => "jp",
        "jpo" => "jnp",
        "sal" => "shl",
        "retn" | "retq" => "ret",
        "movabs" => "mov",
        "int3" => "int",
        "cmovz" => "cmove",
        "cmovnz" => "cmovne",
        "setz" => "sete",
        "setnz" => "setne",
        "loopz" => "loope",
        "loopnz" => "loopne",
        other => other,
    }
}

fn has_leading_colon_statement(src: &str) -> bool {
    src.split(['\n', ';'])
        .any(|stmt| stmt.trim_start().starts_with(':'))
}

fn check_native_simd_support(
    instr: &iced_x86::Instruction,
    simd: HostSimdSupport,
) -> Result<(), String> {
    let mut uses_zmm_or_evex = instr.encoding() == EncodingKind::EVEX;
    let mut uses_ymm_or_vex = instr.encoding() == EncodingKind::VEX;
    for i in 0..instr.op_count() {
        if instr.op_kind(i) == OpKind::Register {
            let reg = instr.op_register(i);
            if reg.is_zmm() || reg.is_k() {
                uses_zmm_or_evex = true;
            }
            if reg.is_ymm() {
                uses_ymm_or_vex = true;
            }
        }
    }
    if uses_zmm_or_evex && !simd.avx512 {
        return Err(
            "instruction requires AVX-512/ZMM (x86-64-v4), which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate"
                .to_string(),
        );
    }
    if uses_ymm_or_vex && !simd.avx {
        return Err(
            "instruction requires AVX/YMM (x86-64-v3), which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate"
                .to_string(),
        );
    }
    Ok(())
}

fn mnemonics_match(input: &str, decoded: &str) -> bool {
    let norm_in = normalize_mnemonic(input);
    let norm_dec = normalize_mnemonic(decoded);
    if norm_in == norm_dec {
        return true;
    }
    // Allow AT&T size suffixes (b/w/l/q) when stripping matches the decoded mnemonic.
    if let Some(stripped) = input.strip_suffix(['b', 'w', 'l', 'q']) {
        return normalize_mnemonic(stripped) == norm_dec;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicorn_engine::unicorn_const::Prot;

    #[test]
    fn test_x64_execution() {
        let mut m = Machine::new_from_arch("x64").expect("init x64");
        m.set_sp(0x01300000).expect("set sp");
        m.set_fp(0x10000000).expect("set fp");
        m.mem_map(0, 0x20000000, Prot::ALL).expect("mem map");

        for insn in ["mov rax, 1", "add rax, 2", "push rax", "pop rbx"] {
            let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.write_instruction(encoded.bytes);
        }

        assert_eq!(m.reg_read_by_name("rax").unwrap(), 3);
        assert_eq!(m.reg_read_by_name("rbx").unwrap(), 3);
    }

    #[test]
    fn test_x32_execution() {
        let mut m = Machine::new_from_arch("x32").expect("init x32");
        m.set_sp(0x01300000).expect("set sp");
        m.set_fp(0x10000000).expect("set fp");
        m.mem_map(0, 0x20000000, Prot::ALL).expect("mem map");

        for insn in ["mov eax, 1", "add eax, 2", "push eax", "pop ebx"] {
            let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.write_instruction(encoded.bytes);
        }

        assert_eq!(m.reg_read_by_name("eax").unwrap(), 3);
        assert_eq!(m.reg_read_by_name("ebx").unwrap(), 3);
    }

    #[test]
    fn test_unsupported_arch() {
        assert!(matches!(
            Machine::new_from_arch("arm64"),
            Err(MachineError::Unsupported)
        ));
    }

    #[test]
    fn test_default_intel_decimal_radix() {
        let m = Machine::new_from_arch("x64").expect("init x64");
        assert_eq!(
            m.asm("mov ecx, -11".to_string(), 0).unwrap().bytes,
            vec![0xb9, 0xf5, 0xff, 0xff, 0xff]
        );
        assert_eq!(
            m.asm("mov r8d, 13".to_string(), 0).unwrap().bytes,
            vec![0x41, 0xb8, 0x0d, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            m.asm("mov qword ptr [rsp+32], rax".to_string(), 0)
                .unwrap()
                .bytes,
            vec![0x48, 0x89, 0x44, 0x24, 0x20]
        );
        assert_eq!(
            m.asm("mov eax, 0x10".to_string(), 0).unwrap().bytes,
            vec![0xb8, 0x10, 0x00, 0x00, 0x00]
        );
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn test_native_win_x64_basic_and_teb_and_exports() {
        let mut m =
            Machine::new_from_arch_with_backend("x64", Backend::Native).expect("init native");

        for insn in ["mov rax, 1", "add rax, 2", "push rax", "pop rbx"] {
            let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.write_instruction(encoded.bytes);
        }
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 3);
        assert_eq!(m.reg_read_by_name("rbx").unwrap(), 3);

        // Verify real Windows TEB access via gs:[0x30]
        let teb_expected = match &m.engine {
            ExecutionEngine::Native(n) => n.teb_address().expect("teb"),
            _ => unreachable!(),
        };
        let encoded = m
            .asm(
                "mov rcx, 0x30; mov rax, qword ptr gs:[rcx]".to_string(),
                m.code_address(),
            )
            .expect("assemble gs read");
        m.write_instruction(encoded.bytes);
        assert_eq!(m.reg_read_by_name("rax").unwrap(), teb_expected);

        // Verify exported Win32 API calls via trampoline: VirtualAlloc + VirtualFree
        let alloc_seq = [
            "sub rsp, 0x28",
            "xor rcx, rcx",    // lpAddress = NULL
            "mov rdx, 0x1000", // dwSize = 4096
            "mov r8d, 0x3000", // MEM_COMMIT | MEM_RESERVE
            "mov r9d, 0x04",   // PAGE_READWRITE
            "call VirtualAlloc",
            "add rsp, 0x28",
        ];
        for insn in alloc_seq {
            let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.write_instruction(encoded.bytes);
        }
        let allocated = m.reg_read_by_name("rax").unwrap();
        assert_ne!(allocated, 0, "VirtualAlloc should return non-null memory");

        let free_seq = [
            "sub rsp, 0x28",
            "mov rcx, rax",    // lpAddress
            "xor rdx, rdx",    // dwSize = 0
            "mov r8d, 0x8000", // MEM_RELEASE
            "call VirtualFree",
            "add rsp, 0x28",
        ];
        for insn in free_seq {
            let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.write_instruction(encoded.bytes);
        }
        assert_ne!(
            m.reg_read_by_name("rax").unwrap(),
            0,
            "VirtualFree should succeed (non-zero BOOL)"
        );

        // Verify QueryPerformanceCounter writes non-zero counter to stack slot
        let qpc_seq = [
            "sub rsp, 0x38",
            "lea rcx, [rsp+0x28]",
            "mov qword ptr [rcx], 0",
            "call QueryPerformanceCounter",
            "mov rdx, qword ptr [rsp+0x28]",
            "add rsp, 0x38",
        ];
        for insn in qpc_seq {
            let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.write_instruction(encoded.bytes);
        }
        assert_ne!(m.reg_read_by_name("rax").unwrap(), 0);
        assert_ne!(m.reg_read_by_name("rdx").unwrap(), 0);

        // Verify GetStdHandle(-11) + WriteFile("AB\n") captured via child stdout pipe
        let print_seq = [
            "sub rsp, 0x48",
            "mov ecx, 0xfffffff5", // STD_OUTPUT_HANDLE = -11
            "call GetStdHandle",
            "mov rcx, rax",
            "mov dword ptr [rsp+0x30], 0x000a4241", // "AB\n\0"
            "lea rdx, [rsp+0x30]",
            "mov r8d, 3",
            "lea r9, [rsp+0x38]",
            "mov qword ptr [rsp+0x20], 0",
            "call WriteFile",
            "add rsp, 0x48",
        ];
        for insn in print_seq {
            let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.write_instruction(encoded.bytes);
        }
        assert_ne!(m.reg_read_by_name("rax").unwrap(), 0);
        assert_eq!(m.drain_child_output(), b"AB\n");
    }

    #[cfg(any(
        all(windows, target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    ))]
    #[test]
    fn test_native_x32_unsupported() {
        assert!(matches!(
            Machine::new_from_arch_with_backend("x32", Backend::Native),
            Err(MachineError::Unsupported)
        ));
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn test_native_win_nasm_rodata_bss_utf16_and_readonly_protection() {
        let mut m =
            Machine::new_from_arch_with_backend("x64", Backend::Native).expect("init native");

        m.apply_directive("section .rdata").unwrap();
        m.apply_directive(r#"msg db `Hello, world!\n\0`"#).unwrap();
        m.apply_directive("msg_len equ $ - msg - 1").unwrap();
        let wmsg = m.apply_directive(r#"wmsg dw __utf16__(`Hi\0`)"#).unwrap();
        let wmsg_addr = match wmsg {
            DirectiveOutcome::AllocatedData { address, .. } => address,
            _ => panic!("expected AllocatedData"),
        };
        assert_eq!(m.read_mem(wmsg_addr, 6).unwrap(), b"H\0i\0\0\0");

        m.apply_directive("section .bss").unwrap();
        let bss = m.apply_directive("written resq 1").unwrap();
        let written_addr = match bss {
            DirectiveOutcome::ReservedBss { address, .. } => address,
            _ => panic!("expected ReservedBss"),
        };

        m.apply_directive("section .text").unwrap();
        let cmd = "sub rsp, 40; mov ecx, -11; call GetStdHandle; mov rcx, rax; lea rdx, [rel msg]; mov r8d, msg_len; lea r9, [rel written]; mov qword ptr [rsp+32], NULL; call WriteFile; add rsp, 40";
        let encoded = m.asm(cmd.to_string(), m.code_address()).expect("assemble");
        m.execute_instruction(encoded.bytes).expect("execute");

        assert_eq!(m.drain_child_output(), b"Hello, world!\n");
        let written_bytes = m.read_mem(written_addr, 4).unwrap();
        assert_eq!(u32::from_le_bytes(written_bytes.try_into().unwrap()), 14);

        // Verify .rdata is genuinely PAGE_READONLY (writing triggers ACCESS_VIOLATION 0xc0000005)
        let bad = m
            .asm("mov byte ptr [rel msg], 0x41".to_string(), m.code_address())
            .expect("assemble ro write");
        let err = m
            .execute_instruction(bad.bytes)
            .expect_err("write to .rdata must fault");
        assert!(
            err.contains("c0000005"),
            "expected ACCESS_VIOLATION (0xc0000005), got: {}",
            err
        );

        // Verify child recovers cleanly after the fault
        let ok_insn = m
            .asm("mov rax, 0x42".to_string(), m.code_address())
            .expect("assemble recovery");
        m.execute_instruction(ok_insn.bytes).expect("recover");
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 0x42);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn test_native_win_python_style_functions_loops_and_forward_jumps() {
        let mut m =
            Machine::new_from_arch_with_backend("x64", Backend::Native).expect("init native");

        // 1. Function block ending with `ret`: stored in .text, not executed yet
        let def_res = m
            .run_text_block(&[
                "add_two:".to_string(),
                "add rax, 2".to_string(),
                "ret".to_string(),
            ])
            .expect("define add_two");
        assert!(matches!(
            def_res,
            BlockResult::DefinedFunction { ref name, .. } if name == "add_two"
        ));
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 0);

        // Call `add_two` twice from subsequent instructions
        for insn in ["mov rax, 10", "call add_two", "call add_two"] {
            let enc = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.execute_instruction(enc.bytes).expect("exec");
        }
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 14);

        // 2. Loop block (no `ret`): runs immediately
        let setup = m
            .asm("mov rcx, 5; xor rax, rax".to_string(), m.code_address())
            .expect("setup");
        m.execute_instruction(setup.bytes).expect("exec setup");
        let loop_res = m
            .run_text_block(&[
                "loop_start:".to_string(),
                "add rax, rcx".to_string(),
                "dec rcx".to_string(),
                "jnz loop_start".to_string(),
            ])
            .expect("run loop");
        assert!(matches!(
            loop_res,
            BlockResult::Executed {
                exec_error: None,
                ..
            }
        ));
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 15);
        assert_eq!(m.reg_read_by_name("rcx").unwrap(), 0);

        // 3. Forward jump block using `\` continuation
        let fwd_res = m
            .run_text_block(&[
                "cmp rax, 15 \\".to_string(),
                "je is_fifteen".to_string(),
                "mov rbx, 1".to_string(),
                "jmp done".to_string(),
                "is_fifteen:".to_string(),
                "mov rbx, 99".to_string(),
                "done:".to_string(),
                "nop".to_string(),
            ])
            .expect("run forward jump");
        assert!(matches!(
            fwd_res,
            BlockResult::Executed {
                exec_error: None,
                ..
            }
        ));
        assert_eq!(m.reg_read_by_name("rbx").unwrap(), 99);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn test_native_win_stdin_readfile_and_echo() {
        let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
            .expect("spawn native win64 child");

        m.apply_directive("section .bss").unwrap();
        let buf_addr = match m.apply_directive("buf resb 64").unwrap() {
            DirectiveOutcome::ReservedBss { address, .. } => address,
            other => panic!("unexpected outcome: {:?}", other),
        };
        m.apply_directive("nread resq 1").unwrap();
        m.apply_directive("nwritten resq 1").unwrap();
        m.apply_directive("section .text").unwrap();

        let payload = b"Halo dari stdin!\n";
        let queued = m.write_child_stdin(payload).expect("write child stdin");
        assert_eq!(queued, payload.len());

        let script = [
            "sub rsp, 40",
            "mov ecx, -10",
            "call GetStdHandle",
            "mov rcx, rax",
            "lea rdx, [rel buf]",
            "mov r8d, 64",
            "lea r9, [rel nread]",
            "mov qword ptr [rsp+32], NULL",
            "call ReadFile",
            "mov r12, rax",
            "mov ecx, -11",
            "call GetStdHandle",
            "mov rcx, rax",
            "lea rdx, [rel buf]",
            "lea rax, [rel nread]",
            "mov r8d, dword ptr [rax]",
            "mov r13d, r8d",
            "lea r9, [rel nwritten]",
            "mov qword ptr [rsp+32], NULL",
            "call WriteFile",
            "add rsp, 40",
        ];
        for insn in script {
            let enc = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.execute_instruction(enc.bytes).expect("exec");
        }

        assert_eq!(m.reg_read_by_name("r12").unwrap(), 1);
        assert_eq!(m.reg_read_by_name("r13").unwrap() as usize, payload.len());
        let mem = m.read_mem(buf_addr, payload.len()).expect("read buf");
        assert_eq!(mem, payload);
        let out = m.drain_child_output();
        assert_eq!(out, payload);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn test_native_win_async_poll_live_stdin_and_interrupt() {
        let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
            .expect("spawn native win64 child");

        m.apply_directive("section .bss").unwrap();
        let buf_addr = match m.apply_directive("buf resb 64").unwrap() {
            DirectiveOutcome::ReservedBss { address, .. } => address,
            other => panic!("unexpected outcome: {:?}", other),
        };
        m.apply_directive("nread resq 1").unwrap();
        m.apply_directive("section .text").unwrap();

        // Set up ReadFile(STD_INPUT_HANDLE, buf, 64, &nread, NULL) WITHOUT pre-queuing stdin
        for insn in [
            "sub rsp, 40",
            "mov ecx, -10",
            "call GetStdHandle",
            "mov rcx, rax",
            "lea rdx, [rel buf]",
            "mov r8d, 64",
            "lea r9, [rel nread]",
            "mov qword ptr [rsp+32], NULL",
        ] {
            let enc = m.asm(insn.to_string(), m.code_address()).expect("assemble");
            m.execute_instruction(enc.bytes).expect("exec setup");
        }

        // Start `call ReadFile` asynchronously -> child blocks waiting for live stdin!
        let call_read = m
            .asm("call ReadFile".to_string(), m.code_address())
            .expect("assemble ReadFile");
        let handle = match m.start_execute_instruction(call_read.bytes) {
            StartExecResult::Running(h) => h,
            StartExecResult::Immediate(res) => {
                panic!(
                    "expected ReadFile to block waiting for stdin, got {:?}",
                    res
                )
            }
        };
        assert_eq!(m.poll_execution(&handle, 10), ExecPoll::Running);

        // Now send live stdin while child is blocked inside ReadFile!
        let live_input = b"Live input!\n";
        m.write_child_stdin(live_input).expect("send live stdin");
        let mut finished = None;
        for _ in 0..50 {
            if let ExecPoll::Finished(res) = m.poll_execution(&handle, 20) {
                finished = Some(res);
                break;
            }
        }
        assert_eq!(finished, Some(Ok(())));
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 1);
        assert_eq!(
            m.read_mem(buf_addr, live_input.len()).expect("read buf"),
            live_input
        );

        let cleanup = m
            .asm("add rsp, 40".to_string(), m.code_address())
            .expect("assemble cleanup");
        m.execute_instruction(cleanup.bytes).expect("cleanup");

        // Test live Ctrl-C interrupt on an infinite loop + recovery
        let loop_handle = match m
            .start_text_block(&["inf_loop:".to_string(), "jmp inf_loop".to_string()])
            .expect("start inf_loop")
        {
            StartBlockResult::Running { handle, .. } => handle,
            _ => panic!("expected infinite loop to stay Running"),
        };
        assert_eq!(m.poll_execution(&loop_handle, 10), ExecPoll::Running);
        m.interrupt_execution(&loop_handle);

        // Verify child recovers cleanly after interrupt
        let recover = m
            .asm("mov rax, 42".to_string(), m.code_address())
            .expect("assemble recovery");
        m.execute_instruction(recover.bytes)
            .expect("execute after interrupt");
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 42);
    }

    #[test]
    fn test_asm_verified_rejects_zero_byte_and_decodes_roundtrip() {
        let m = Machine::new_from_arch("x64").expect("init x64");
        let addr = 0x1000;

        let err1 = m.asm_verified("mov qword 32[rsp], 0", addr).unwrap_err();
        assert!(err1.contains("0 bytes"), "unexpected error: {}", err1);

        let err2 = m.asm_verified("mov qword [rsp+32], 0", addr).unwrap_err();
        assert!(err2.contains("0 bytes"), "unexpected error: {}", err2);

        let ok1 = m
            .asm_verified("mov qword ptr [rsp+32], 0", addr)
            .expect("valid qword ptr mov");
        assert!(!ok1.bytes.is_empty());
        assert!(ok1.disassembly.to_ascii_lowercase().contains("mov"));
        assert!(ok1.warning.is_none());

        let ok2 = m.asm_verified("mov ecx, -10", addr).expect("mov ecx, -10");
        assert_eq!(ok2.hex, "b9f6ffffff");
        assert!(ok2.disassembly.to_ascii_lowercase().contains("mov ecx"));
        assert!(ok2.warning.is_none());
    }

    #[test]
    fn test_flags_include_if_tf_ac() {
        let mut m = Machine::new_from_arch("x64").expect("init x64");
        let snap = m.capture_registers();
        let names: Vec<&str> = snap.flags.iter().map(|f| f.name).collect();
        assert!(names.contains(&"if"));
        assert!(names.contains(&"tf"));
        assert!(names.contains(&"ac"));
    }

    #[test]
    fn test_undo_and_reset_unicorn() {
        let mut m = Machine::new_from_arch("x64").expect("init x64");
        m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
            .expect("configure unicorn");

        for insn in ["mov rax, 10", "push rax", "add rax, 5"] {
            m.push_undo_snapshot();
            let v = m.asm_verified(insn, m.code_address()).expect("assemble");
            m.execute_instruction(v.bytes).expect("exec");
        }
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 15);
        assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000 - 8);

        assert_eq!(m.undo().unwrap(), 2);
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);
        assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000 - 8);

        assert_eq!(m.undo().unwrap(), 1);
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);
        assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000);

        m.reset().expect("reset unicorn");
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 0);
        assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000);
        assert!(m.undo().is_err());
    }

    #[test]
    fn test_mem_dump_disasm_reg_and_annotate() {
        let mut m = Machine::new_from_arch("x64").expect("init x64");
        m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
            .expect("configure unicorn");

        m.apply_directive("section .rdata").unwrap();
        let msg_addr = match m.apply_directive(r#"msg db "Hello", 0"#).unwrap() {
            DirectiveOutcome::AllocatedData { address, .. } => address,
            other => panic!("unexpected outcome: {:?}", other),
        };
        m.apply_directive("section .text").unwrap();

        m.reg_write_by_name("rax", 0x1234).unwrap();
        assert_eq!(m.resolve_expr_u64("rax").unwrap(), 0x1234);
        assert_eq!(m.resolve_expr_u64("msg").unwrap(), msg_addr);
        assert_eq!(m.resolve_expr_u64("0x40").unwrap(), 64);
        assert_eq!(m.resolve_expr_u64("-1").unwrap(), u64::MAX);

        assert_eq!(m.annotate_address(msg_addr).as_deref(), Some("msg"));
        assert_eq!(m.annotate_address(msg_addr + 2).as_deref(), Some("msg+0x2"));
        assert_eq!(m.annotate_address(0x01300000).as_deref(), Some("[stack]"));

        let dump = m.format_mem_dump(msg_addr, 16).unwrap();
        assert!(dump.len() >= 2);
        assert!(dump[1].contains("Hello"));

        let enc = m.asm_verified("mov rax, 42", m.code_address()).unwrap();
        m.write_code_at(0, &enc.bytes).unwrap();
        let dis = m.format_disasm(m.code_address(), 2).unwrap();
        assert!(!dis.is_empty());
        assert!(dis[0].to_ascii_lowercase().contains("mov rax"));
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn test_native_win_undo_and_reset() {
        let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
            .expect("spawn native win64 child");

        m.apply_directive("section .data").unwrap();
        let val_addr = match m.apply_directive("val dq 100").unwrap() {
            DirectiveOutcome::AllocatedData { address, .. } => address,
            other => panic!("unexpected outcome: {:?}", other),
        };
        m.apply_directive("section .text").unwrap();

        m.push_undo_snapshot();
        for insn in [
            "lea rax, [rel val]",
            "mov qword ptr [rax], 999",
            "mov rbx, 55",
        ] {
            let enc = m.asm_verified(insn, m.code_address()).unwrap();
            m.execute_instruction(enc.bytes).unwrap();
        }
        assert_eq!(m.reg_read_by_name("rbx").unwrap(), 55);
        assert_eq!(
            u64::from_le_bytes(m.read_mem(val_addr, 8).unwrap().try_into().unwrap()),
            999
        );

        assert_eq!(m.undo().unwrap(), 0);
        assert_eq!(m.reg_read_by_name("rbx").unwrap(), 0);
        assert_eq!(
            u64::from_le_bytes(m.read_mem(val_addr, 8).unwrap().try_into().unwrap()),
            100
        );

        m.reset().expect("reset native win64 child");
        let enc = m.asm_verified("mov rax, 77", m.code_address()).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
        assert_eq!(m.reg_read_by_name("rax").unwrap(), 77);
    }

    #[test]
    fn test_unicorn_xmm_sse_and_undo() {
        let mut m = Machine::new_from_arch("x64").expect("init x64");
        m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
            .expect("configure unicorn");

        let init_snap = m.capture_xmm();
        assert_eq!(init_snap.regs.len(), 16);
        assert_eq!(init_snap.regs[0].value, 0);

        m.push_undo_snapshot();
        for insn in [
            "mov rax, 0x1122334455667788",
            "movq xmm0, rax",
            "punpcklqdq xmm0, xmm0",
            "paddq xmm0, xmm0",
        ] {
            let enc = m.asm_verified(insn, m.code_address()).unwrap();
            m.execute_instruction(enc.bytes).unwrap();
        }

        let after = m.capture_xmm();
        let expected = 0x2244_6688_aacc_ef10_2244_6688_aacc_ef10_u128;
        assert_eq!(after.regs[0].value, expected);
        assert!(after.regs[0].changed);

        m.write_reg_from_str("xmm1", "0x0123456789abcdef_fedcba9876543210")
            .unwrap();
        let after_write = m.capture_xmm();
        assert_eq!(
            after_write.regs[1].value,
            0x0123456789abcdef_fedcba9876543210u128
        );

        m.undo().unwrap();
        let undone = m.capture_xmm();
        assert_eq!(undone.regs[0].value, 0);
        assert_eq!(undone.regs[1].value, 0);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn test_native_win_xmm_sse_and_undo() {
        let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
            .expect("spawn native win64 child");

        let _ = m.capture_xmm();
        m.push_undo_snapshot();
        for insn in [
            "mov rax, 0x1122334455667788",
            "movq xmm0, rax",
            "punpcklqdq xmm0, xmm0",
            "paddq xmm0, xmm0",
        ] {
            let enc = m.asm_verified(insn, m.code_address()).unwrap();
            m.execute_instruction(enc.bytes).unwrap();
        }

        let after = m.capture_xmm();
        assert_eq!(
            after.regs[0].value,
            0x2244_6688_aacc_ef10_2244_6688_aacc_ef10_u128
        );
        assert!(after.regs[0].changed);

        m.write_reg_from_str("xmm2", "0xdeadbeefcafebabe_0102030405060708")
            .unwrap();
        let after_write = m.capture_xmm();
        assert_eq!(
            after_write.regs[2].value,
            0xdeadbeefcafebabe_0102030405060708u128
        );

        m.undo().unwrap();
        let undone = m.capture_xmm();
        assert_eq!(undone.regs[0].value, 0);
        assert_eq!(undone.regs[2].value, 0);
    }

    #[test]
    fn test_leading_colon_does_not_hang_keystone() {
        let m = Machine::new_from_arch("x64").expect("init x64");
        assert!(m.asm(":ymm".to_string(), m.code_address()).is_err());
        assert!(m.asm_verified(":ymm", m.code_address()).is_err());
        assert!(m.asm_verified("nop; :bad", m.code_address()).is_err());
    }

    #[test]
    fn test_native_simd_capability_guard() {
        let m = Machine::new_from_arch("x64").expect("init x64");
        let sse_bytes = m
            .asm("addps xmm0, xmm1".to_string(), 0)
            .expect("assemble sse")
            .bytes;
        let avx_bytes = m
            .asm("vaddps ymm0, ymm1, ymm2".to_string(), 0)
            .expect("assemble avx")
            .bytes;
        let avx512_bytes = m
            .asm("vaddps zmm0, zmm1, zmm2".to_string(), 0)
            .expect("assemble avx512")
            .bytes;

        let decode_one = |bytes: &[u8]| {
            let mut dec = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
            let instr = dec.decode();
            assert!(!instr.is_invalid());
            instr
        };
        let sse_instr = decode_one(&sse_bytes);
        let avx_instr = decode_one(&avx_bytes);
        let avx512_instr = decode_one(&avx512_bytes);

        let v2 = HostSimdSupport {
            avx: false,
            avx512: false,
        };
        let v3 = HostSimdSupport {
            avx: true,
            avx512: false,
        };
        let v4 = HostSimdSupport {
            avx: true,
            avx512: true,
        };

        assert!(check_native_simd_support(&sse_instr, v2).is_ok());
        assert!(check_native_simd_support(&avx_instr, v2).is_err());
        assert!(check_native_simd_support(&avx512_instr, v2).is_err());

        assert!(check_native_simd_support(&sse_instr, v3).is_ok());
        assert!(check_native_simd_support(&avx_instr, v3).is_ok());
        assert!(check_native_simd_support(&avx512_instr, v3).is_err());

        assert!(check_native_simd_support(&sse_instr, v4).is_ok());
        assert!(check_native_simd_support(&avx_instr, v4).is_ok());
        assert!(check_native_simd_support(&avx512_instr, v4).is_ok());
    }
}
