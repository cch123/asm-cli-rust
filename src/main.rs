use crate::engine::machine::MachineError;
use clap::Parser;
use keystone::{Error, OptionType, OptionValue};
use nu_ansi_term::Color::Red;
use rustyline::error::ReadlineError;
use rustyline::{Cmd, DefaultEditor, KeyCode, KeyEvent, Modifiers};
use unicorn_engine::unicorn_const::Prot;

pub mod engine;

use crate::engine::machine::Machine;

#[derive(clap::ValueEnum, Clone, Debug, PartialEq)]
#[allow(clippy::upper_case_acronyms)]

enum AssemblerSyntax {
    INTEL,
    ATT,
    GAS,
    MASM,
    NASM,
}

#[derive(clap::Parser, Debug)]
struct Args {
    #[arg(short, long)]
    arch: Option<String>,

    #[arg(short, long, value_enum)]
    syntax: Option<AssemblerSyntax>,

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

fn get_machine(arch_name: String) -> Machine<'static> {
    Machine::new_from_arch(arch_name.as_str()).unwrap()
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

fn main() {
    #[cfg(windows)]
    let _ = nu_ansi_term::enable_ansi_support();

    // let args: Vec<String> = env::args().collect();
    let args = Args::parse();

    let arch_name = match args.arch {
        Some(r) => r,
        None => "x64".to_string(),
    };
    let syntax = args.syntax.unwrap_or(AssemblerSyntax::INTEL);
    let ass_syntax = match syntax {
        AssemblerSyntax::INTEL => OptionValue::SYNTAX_INTEL,
        AssemblerSyntax::ATT => OptionValue::SYNTAX_ATT,
        AssemblerSyntax::GAS => OptionValue::SYNTAX_GAS,
        AssemblerSyntax::MASM => OptionValue::SYNTAX_MASM,
        AssemblerSyntax::NASM => OptionValue::SYNTAX_NASM,
    };

    let mut m: Machine = get_machine(arch_name);

    // machine init
    println!("initial: sp={:?} fp={:?}", args.initial_sp, args.initial_fp);
    println!("ass_syntax: {:?}", syntax);

    m.set_sp(args.initial_sp)
        .expect("failed to write stack pointer");
    m.set_fp(args.initial_fp)
        .expect("failed to write stack frame");

    let mem_prot = parse_permission(&args.initial_mem_prot);
    println!("permission: {:?}", mem_prot);
    m.emu
        .mem_map(args.initial_mem_begin, args.initial_mem_size, mem_prot)
        .expect("failed to mem map");
    m.assembler
        .option(OptionType::SYNTAX, ass_syntax)
        .expect("failed to change assembler syntax");

    m.print_machine();
    m.print_register();
    m.print_stack();

    let mut rl = DefaultEditor::new().expect("failed to initialize readline editor");
    rl.bind_sequence(KeyEvent(KeyCode::Down, Modifiers::NONE), Cmd::NextHistory);
    rl.bind_sequence(KeyEvent(KeyCode::Up, Modifiers::NONE), Cmd::PreviousHistory);

    loop {
        let input = rl.readline(Red.paint(">> ").to_string().as_str());
        match input {
            Ok(line) => {
                let result = m.asm(line.to_string(), 0);
                if line.is_empty() {
                    println!(
                        "failed to assemble, err: {:?}",
                        Err::<Error, MachineError>(MachineError::Unsupported)
                    );
                }
                match result {
                    Ok(r) => {
                        let _ = rl.add_history_entry(line.as_str());
                        println!(
                            "{} : {} {} : {}",
                            Red.paint("mnemonic"),
                            line.trim(),
                            Red.paint("hex"),
                            r
                        );
                        m.write_instruction(r.bytes);
                        m.print_register();
                        m.print_stack();
                    }
                    Err(e) => println!("failed to assemble, err: {:?}", e),
                }
            }
            Err(ReadlineError::Interrupted) => {
                println!("CTRL-C");
                break;
            }
            Err(ReadlineError::Eof) => {
                println!("CTRL-D");
                break;
            }
            Err(err) => {
                println!("Error: {:?}", err);
                break;
            }
        }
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
