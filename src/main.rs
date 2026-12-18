use std::io::{self, BufRead, IsTerminal, Write};

use crate::engine::machine::{Backend, Machine, MachineError};
use clap::Parser;
use keystone::{Error, OptionType, OptionValue};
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

fn run_plain_repl(m: &mut Machine<'_>) {
    m.print_machine();
    m.print_register();
    m.print_stack();

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        let _ = write!(stdout, "{}", Red.paint(">> "));
        let _ = stdout.flush();
        match line_res {
            Ok(line) => {
                #[cfg(all(windows, target_arch = "x86_64"))]
                if line.trim() == ":exports" {
                    m.print_exports();
                    continue;
                }
                if matches!(line.trim(), ":q" | ":quit" | ":exit") {
                    break;
                }

                let result = m.asm(line.to_string(), m.code_address());
                if line.is_empty() {
                    println!(
                        "failed to assemble, err: {:?}",
                        Err::<Error, MachineError>(MachineError::Unsupported)
                    );
                }
                match result {
                    Ok(r) => {
                        println!(
                            "{} : {} {} : {}",
                            Red.paint("mnemonic"),
                            line.trim(),
                            Red.paint("hex"),
                            r
                        );
                        m.write_instruction(r.bytes);
                        let out = m.drain_child_output();
                        if !out.is_empty() {
                            print!("{}", String::from_utf8_lossy(&out));
                            let _ = stdout.flush();
                        }
                        m.print_register();
                        m.print_stack();
                    }
                    Err(e) => println!("failed to assemble, err: {:?}", e),
                }
            }
            Err(err) => {
                println!("Error: {:?}", err);
                break;
            }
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
