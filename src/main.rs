use std::io::{self, BufRead, IsTerminal, Write};

use crate::engine::machine::{Backend, BlockResult, Machine, MachineError};
use crate::engine::statics::{
    BlockLineAction, DirectiveOutcome, PendingBlock, SectionKind, SectionLineAction, SectionScope,
    parse_stdin_command, starts_multiline_block,
};
use clap::Parser;
use keystone::{OptionType, OptionValue};
use nu_ansi_term::Color::Red;
use unicorn_engine::unicorn_const::Prot;

pub mod engine;
mod tui;

#[derive(clap::ValueEnum, Clone, Debug, PartialEq)]
#[allow(clippy::upper_case_acronyms)]

enum AssemblerSyntax {
    INTEL,
    ATT,
    GAS,
    MASM,
    NASM,
}

#[cfg(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64")
))]
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum BackendArg {
    Native,
    Unicorn,
}

#[derive(clap::Parser, Debug)]
struct Args {
    #[arg(short, long)]
    arch: Option<String>,

    #[arg(short, long, value_enum)]
    syntax: Option<AssemblerSyntax>,

    #[cfg(any(
        all(windows, target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    ))]
    #[arg(short, long, value_enum)]
    backend: Option<BackendArg>,

    #[arg(long)]
    no_tui: bool,

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[arg(long, hide = true)]
    internal_stub: bool,

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[arg(long, hide = true)]
    internal_stub: Option<i32>,

    #[arg(long, default_value_t = 0x01300000)]
    initial_sp: u64,
    #[arg(long, default_value_t = 0x10000000)]
    initial_fp: u64,

    #[arg(long, default_value_t = 0)]
    initial_mem_begin: u64,
    #[arg(long, default_value_t = 0x20000000)]
    initial_mem_size: u64,

    #[arg(long, default_value_t = String::from("ALL"))]
    initial_mem_prot: String,
}

fn get_machine(arch_name: &str, backend: Backend) -> Result<Machine<'static>, MachineError> {
    Machine::new_from_arch_with_backend(arch_name, backend)
}

fn parse_permission(prot: &str) -> Prot {
    match prot {
        "READ" => Prot::READ,
        "WRITE" => Prot::WRITE,
        "EXEC" => Prot::EXEC,
        "NONE" => Prot::NONE,
        _ => Prot::ALL,
    }
}

fn flush_plain_block(m: &mut Machine<'_>, lines: &[String], stdout: &mut io::Stdout) {
    match m.run_text_block(lines) {
        Ok(BlockResult::DefinedFunction {
            name,
            address,
            bytes_len,
            hex,
        }) => {
            println!(
                "[.text] defined function '{}' @ 0x{:016x} ({} bytes: {})",
                name, address, bytes_len, hex
            );
        }
        Ok(BlockResult::Executed {
            label,
            address,
            hex,
            exec_error,
        }) => {
            if let Some(name) = label {
                println!(
                    "[.text] {} @ 0x{:016x} {} : {}",
                    name,
                    address,
                    Red.paint("hex"),
                    hex
                );
            } else {
                println!("[block] {} : {}", Red.paint("hex"), hex);
            }
            if let Some(err) = exec_error {
                println!("execution error: {}", err);
            }
            let out = m.drain_child_output();
            if !out.is_empty() {
                print!("{}", String::from_utf8_lossy(&out));
                let _ = stdout.flush();
            }
            m.print_register();
            m.print_stack();
        }
        Err(e) => println!("failed to assemble block, err: {}", e),
    }
}

/// Process a single top-level line in the plain REPL. Returns `true` if the REPL should exit.
fn handle_plain_top_level_line(
    m: &mut Machine<'_>,
    line: &str,
    pending_block: &mut Option<PendingBlock>,
    section_scope: &mut Option<SectionScope>,
    stdout: &mut io::Stdout,
) -> bool {
    if let Some(mut scope) = section_scope.take() {
        match scope.check_line(line) {
            SectionLineAction::Stay { .. } | SectionLineAction::StayFlat => {
                *section_scope = Some(scope);
            }
            SectionLineAction::ExitToText => {
                m.statics.set_active_section(SectionKind::Text);
                println!("[section] active section -> .text");
                return false;
            }
            SectionLineAction::ExitToTextAndReplay => {
                m.statics.set_active_section(SectionKind::Text);
                println!("[section] active section -> .text");
            }
        }
    }

    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return false;
    }

    if let Some(stdin_res) = parse_stdin_command(trimmed) {
        match stdin_res {
            Ok(bytes) => match m.write_child_stdin(&bytes) {
                Ok(n) => println!("[stdin] queued {} bytes ({})", n, hex::encode(&bytes)),
                Err(e) => println!("stdin error: {:?}", e),
            },
            Err(err) => println!("stdin syntax error: {}", err),
        }
        return false;
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    if trimmed == ":exports" {
        m.print_exports();
        return false;
    }
    if matches!(trimmed, ":statics" | ":sections") {
        m.print_statics();
        return false;
    }
    if matches!(trimmed, ":q" | ":quit" | ":exit") {
        return true;
    }

    if m.statics.active_section() == SectionKind::Text && starts_multiline_block(trimmed) {
        let (block, _) = PendingBlock::start(line);
        *pending_block = Some(block);
        return false;
    }

    match m.apply_directive(line) {
        Ok(DirectiveOutcome::NotDirective) => {}
        Ok(DirectiveOutcome::SectionChanged(sec)) => {
            println!("[section] active section -> {}", sec.label());
            if sec == SectionKind::Text {
                *section_scope = None;
            } else {
                *section_scope = Some(SectionScope::start(line).0);
            }
            return false;
        }
        Ok(DirectiveOutcome::DefinedConst { name, value }) => {
            println!("[equ] {} = {} (0x{:x})", name, value, value as u64);
            return false;
        }
        Ok(DirectiveOutcome::AllocatedData {
            section,
            name,
            address,
            bytes,
        }) => {
            println!(
                "[{}] {} @ 0x{:016x} ({} bytes: {})",
                section.label(),
                name.as_deref().unwrap_or("<anon>"),
                address,
                bytes.len(),
                hex::encode(&bytes)
            );
            return false;
        }
        Ok(DirectiveOutcome::ReservedBss {
            name,
            address,
            size,
        }) => {
            println!(
                "[.bss] {} @ 0x{:016x} ({} bytes zeroed)",
                name.as_deref().unwrap_or("<anon>"),
                address,
                size
            );
            return false;
        }
        Err(err) => {
            println!("directive error: {}", err);
            return false;
        }
    }

    if m.statics.active_section() != SectionKind::Text {
        println!(
            "section error: cannot execute instructions in {} (only .text is executable); dedent or switch to section .text",
            m.statics.active_section().label()
        );
        return false;
    }

    match m.asm_verified(trimmed, m.code_address()) {
        Ok(r) => {
            if r.disassembly.is_empty() {
                println!(
                    "{} : {} {} : {}",
                    Red.paint("mnemonic"),
                    trimmed,
                    Red.paint("hex"),
                    r.hex
                );
            } else {
                println!(
                    "{} : {} {} : {} (= {})",
                    Red.paint("mnemonic"),
                    trimmed,
                    Red.paint("hex"),
                    r.hex,
                    r.disassembly
                );
            }
            if let Some(w) = r.warning {
                println!("decode warning: {}", w);
            }
            m.write_instruction(r.bytes);
            let out = m.drain_child_output();
            if !out.is_empty() {
                print!("{}", String::from_utf8_lossy(&out));
                let _ = stdout.flush();
            }
            m.print_register();
            m.print_stack();
        }
        Err(e) => println!("failed to assemble, err: {}", e),
    }
    false
}

fn run_plain_repl(m: &mut Machine<'_>) {
    m.print_machine();
    m.print_register();
    m.print_stack();

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut pending_block: Option<PendingBlock> = None;
    let mut section_scope: Option<SectionScope> = None;
    for line_res in stdin.lock().lines() {
        let prompt = if pending_block.is_some() || section_scope.is_some() {
            "... "
        } else {
            ">> "
        };
        let _ = write!(stdout, "{}", Red.paint(prompt));
        let _ = stdout.flush();
        match line_res {
            Ok(line) => {
                if let Some(mut block) = pending_block.take() {
                    match block.feed_line(&line) {
                        BlockLineAction::Continue { .. } => {
                            pending_block = Some(block);
                        }
                        BlockLineAction::Finish(block_lines) => {
                            flush_plain_block(m, &block_lines, &mut stdout);
                        }
                        BlockLineAction::FinishAndReplay(block_lines) => {
                            flush_plain_block(m, &block_lines, &mut stdout);
                            if handle_plain_top_level_line(
                                m,
                                &line,
                                &mut pending_block,
                                &mut section_scope,
                                &mut stdout,
                            ) {
                                break;
                            }
                        }
                        BlockLineAction::IndentationError(msg) => {
                            println!("IndentationError: {}", msg);
                        }
                    }
                    continue;
                }

                if handle_plain_top_level_line(
                    m,
                    &line,
                    &mut pending_block,
                    &mut section_scope,
                    &mut stdout,
                ) {
                    break;
                }
            }
            Err(err) => {
                println!("Error: {:?}", err);
                break;
            }
        }
    }
    if let Some(block) = pending_block.take() {
        match block.finish_eof() {
            Ok(block_lines) => flush_plain_block(m, &block_lines, &mut stdout),
            Err(msg) => println!("IndentationError: {}", msg),
        }
    }
}

fn main() {
    #[cfg(all(windows, target_arch = "x86_64"))]
    if std::env::args().any(|a| a == "--internal-stub") {
        crate::engine::native_win::run_stub();
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let mut raw_args = std::env::args().skip(1);
        while let Some(arg) = raw_args.next() {
            if arg == "--internal-stub" {
                let fd: i32 = raw_args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .expect("missing pipe fd for --internal-stub");
                crate::engine::native_unix::run_stub(fd);
            }
        }
    }

    #[cfg(windows)]
    let _ = nu_ansi_term::enable_ansi_support();

    // let args: Vec<String> = env::args().collect();
    let args = Args::parse();

    let arch_name = match args.arch {
        Some(r) => r,
        None => "x64".to_string(),
    };

    #[cfg(any(
        all(windows, target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    ))]
    let backend = match args.backend {
        Some(BackendArg::Native) => Backend::Native,
        Some(BackendArg::Unicorn) => Backend::Unicorn,
        None => {
            if arch_name == "x64" {
                Backend::Native
            } else {
                Backend::Unicorn
            }
        }
    };
    #[cfg(not(any(
        all(windows, target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    let backend = Backend::Unicorn;

    let syntax = args.syntax.unwrap_or(AssemblerSyntax::INTEL);

    let mut m: Machine = match get_machine(&arch_name, backend) {
        Ok(machine) => machine,
        Err(err) => {
            eprintln!(
                "failed to initialize machine (arch={}, backend={:?}): {:?}",
                arch_name, backend, err
            );
            std::process::exit(1);
        }
    };

    // machine init
    if m.backend() == Backend::Unicorn {
        m.set_sp(args.initial_sp)
            .expect("failed to write stack pointer");
        m.set_fp(args.initial_fp)
            .expect("failed to write stack frame");

        let mem_prot = parse_permission(&args.initial_mem_prot);
        m.mem_map(args.initial_mem_begin, args.initial_mem_size, mem_prot)
            .expect("failed to mem map");
    }

    // Workaround for upstream Keystone bug (`ks.cpp` calls `MAI->setRadix(16)` at the start
    // of `ks_option`). `ks_open` already defaults to Intel syntax with decimal (radix 10),
    // so skip calling `option(SYNTAX, INTEL)` to preserve decimal bare integers (`-11`, `32`).
    if syntax != AssemblerSyntax::INTEL {
        let ass_syntax = match syntax {
            AssemblerSyntax::INTEL => unreachable!(),
            AssemblerSyntax::ATT => OptionValue::SYNTAX_ATT,
            AssemblerSyntax::GAS => OptionValue::SYNTAX_GAS,
            AssemblerSyntax::MASM => OptionValue::SYNTAX_MASM,
            AssemblerSyntax::NASM => OptionValue::SYNTAX_NASM,
        };
        m.assembler
            .option(OptionType::SYNTAX, ass_syntax)
            .expect("failed to change assembler syntax");
    }

    let use_tui = !args.no_tui && io::stdin().is_terminal() && io::stdout().is_terminal();
    if use_tui {
        if let Err(err) = tui::run_tui(&mut m, format!("{:?}", syntax)) {
            eprintln!("TUI error: {}", err);
            std::process::exit(1);
        }
    } else {
        println!("ass_syntax: {:?}", syntax);
        if m.backend() == Backend::Unicorn {
            println!("initial: sp={:?} fp={:?}", args.initial_sp, args.initial_fp);
            println!("permission: {:?}", parse_permission(&args.initial_mem_prot));
        }
        run_plain_repl(&mut m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_permission() {
        assert_eq!(parse_permission("READ"), Prot::READ);
        assert_eq!(parse_permission("WRITE"), Prot::WRITE);
        assert_eq!(parse_permission("EXEC"), Prot::EXEC);
        assert_eq!(parse_permission("NONE"), Prot::NONE);
        assert_eq!(parse_permission("ALL"), Prot::ALL);
        assert_eq!(parse_permission("OTHER"), Prot::ALL);
    }
}
