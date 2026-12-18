use keystone::{AsmResult, Error};
use nu_ansi_term::Color::{Blue, Purple, Yellow};
use std::collections::HashMap;
use unicorn_engine::Unicorn;
use unicorn_engine::unicorn_const::{Prot, SECOND_SCALE, uc_error};

use super::cpu;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use super::native_unix::NativeUnix64;
#[cfg(all(windows, target_arch = "x86_64"))]
use super::native_win::{ExportedSymbol, NativeWin64};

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
pub struct StackRow {
    pub address: u64,
    pub words: Vec<(String, bool)>,
}

#[derive(Clone, Debug)]
pub struct StackSnapshot {
    pub rows: Vec<StackRow>,
    pub byte_size: usize,
    pub error: Option<String>,
}

pub struct Machine<'a> {
    pub register_map: HashMap<&'a str, i32>,
    pub assembler: keystone::Keystone,
    pub engine: ExecutionEngine,
    pub sorted_reg_names: Vec<&'a str>,
    pub byte_size: usize,
    pub previous_reg_value: HashMap<&'a str, u64>,
    pub cpu: (cpu::Arch, cpu::Mode),
    pub sp: i32, // stack pointer
    pub fp: i32, // stack frame
    pub sp_name: &'static str,
    pub fp_name: &'static str,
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

        let (engine, prev_reg_value) = match backend {
            Backend::Unicorn => {
                let emu = Self::init_unicorn(arch, mode)?;
                let prev = arch_meta.dump_registers(&emu);
                (ExecutionEngine::Unicorn(emu), prev)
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
                (ExecutionEngine::Native(Box::new(native)), prev)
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
                (ExecutionEngine::Native(Box::new(native)), prev)
            }
        };

        Ok(Self {
            engine,
            assembler,

            register_map,
            sorted_reg_names,
            byte_size: arch_meta.int_size(),
            previous_reg_value: prev_reg_value,
            cpu: arch_meta.cpu(),

            sp: arch_meta.sp_reg(),
            fp: arch_meta.fp_reg(),
            sp_name,
            fp_name,
        })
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

    pub fn code_address(&self) -> u64 {
        match &self.engine {
            ExecutionEngine::Unicorn(_) => 0,
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.code_base(),
        }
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

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn exports(&self) -> &[ExportedSymbol] {
        match &self.engine {
            ExecutionEngine::Native(native) => native.exports(),
            ExecutionEngine::Unicorn(_) => &[],
        }
    }

    pub fn drain_child_output(&self) -> Vec<u8> {
        match &self.engine {
            ExecutionEngine::Unicorn(_) => Vec::new(),
            #[cfg(any(
                all(windows, target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64")
            ))]
            ExecutionEngine::Native(native) => native.drain_output(),
        }
    }

    pub fn status_summary(&self) -> String {
        let mut s = format!("{:?} {:?} | {:?}", self.cpu.0, self.cpu.1, self.backend());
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
            s.push_str(&format!(" | {} APIs", native.exports().len()));
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let ExecutionEngine::Native(native) = &self.engine {
            s.push_str(&format!(
                " (PID {}) | code=0x{:x} | fs_base=0x{:x}",
                native.pid(),
                native.code_base(),
                native.fs_base()
            ));
        }
        s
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
                "exported Win32 APIs: {} (type ':exports' to list)",
                native.exports().len()
            );
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let ExecutionEngine::Native(native) = &self.engine {
            println!(
                "child pid: {} code_base: 0x{:016x} fs_base: 0x{:016x}",
                native.pid(),
                native.code_base(),
                native.fs_base()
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
        #[cfg(all(windows, target_arch = "x86_64"))]
        let input = match &self.engine {
            ExecutionEngine::Native(native) => native.resolve_symbols(&str),
            ExecutionEngine::Unicorn(_) => str,
        };
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        let input = str;

        self.assembler.asm(input, address)
    }

    pub fn execute_instruction(&mut self, byte_arr: Vec<u8>) -> Result<(), String> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let address = 0x0000;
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
            ExecutionEngine::Native(native) => native.execute(&byte_arr),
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

        let flag_bits: [(&'static str, u32); 7] = [
            ("cf", 0),
            ("zf", 6),
            ("of", 11),
            ("sf", 7),
            ("pf", 2),
            ("af", 4),
            ("df", 10),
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
            for offset in 0..4 {
                let start_pos = idx + offset * self.byte_size;
                let end_pos = start_pos + self.byte_size;
                let mut cur = mem_data[start_pos..end_pos].to_vec();
                cur.reverse();
                let is_sp = (start_address + start_pos as u64) == cur_sp_val;
                words.push((hex::encode(cur), is_sp));
            }
            rows.push(StackRow {
                address: row_addr,
                words,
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
        let flag_names = vec!["cf", "zf", "of", "sf", "pf", "af", "df"];
        let name_to_bit = vec![
            ("cf", 0),
            ("pf", 2),
            ("af", 4),
            ("zf", 6),
            ("sf", 7),
            ("df", 10),
            ("of", 11),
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
}
