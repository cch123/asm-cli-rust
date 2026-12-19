#[cfg(all(windows, target_arch = "x86_64"))]
use std::collections::VecDeque;
use std::io;
#[cfg(all(windows, target_arch = "x86_64"))]
use std::sync::{Arc, Mutex};
#[cfg(all(windows, target_arch = "x86_64"))]
use std::thread;
#[cfg(not(all(windows, target_arch = "x86_64")))]
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Position};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::engine::machine::{
    ExecPoll, Machine, RegisterSnapshot, RunningExecution, StackSnapshot, StartBlockResult,
    StartExecResult, XmmSnapshot,
};
#[cfg(all(windows, target_arch = "x86_64"))]
use crate::engine::native_win::{IocpEvent, IocpNotifier};
use crate::engine::statics::{
    BlockLineAction, DirectiveOutcome, PendingBlock, SectionKind, SectionLineAction, SectionScope,
    parse_stdin_command, starts_multiline_block,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogKind {
    Command,
    Info,
    Error,
}

#[derive(Clone, Debug)]
struct LogLine {
    kind: LogKind,
    text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConsoleKind {
    Output,
    Input,
}

#[derive(Clone, Debug)]
struct ConsoleLine {
    kind: ConsoleKind,
    text: String,
}

struct TuiApp {
    syntax_label: String,
    regs: RegisterSnapshot,
    xmm: XmmSnapshot,
    show_xmm: bool,
    stack: StackSnapshot,
    logs: Vec<LogLine>,
    log_scroll_from_bottom: usize,
    console_lines: Vec<ConsoleLine>,
    input: String,
    cursor: usize,
    pending_block: Option<PendingBlock>,
    section_scope: Option<SectionScope>,
    active_run: Option<RunningExecution>,
    queued_replay: Option<String>,
    session_lines: Vec<String>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    iocp_notifier: Option<Arc<Mutex<IocpNotifier>>>,
    history: Vec<String>,
    history_idx: Option<usize>,
    saved_draft: String,
    should_quit: bool,
}

impl TuiApp {
    fn new(machine: &mut Machine<'_>, syntax_label: String) -> Self {
        let regs = machine.capture_registers();
        let xmm = machine.capture_xmm();
        let stack = machine.capture_stack(8);
        let mut logs = vec![LogLine {
            kind: LogKind::Info,
            text: format!(
                "Ready ({}) | syntax: {}",
                machine.status_summary(),
                syntax_label
            ),
        }];
        #[cfg(all(windows, target_arch = "x86_64"))]
        if !machine.exports().is_empty() {
            logs.push(LogLine {
                kind: LogKind::Info,
                text: format!(
                    "Loaded {} Win32 API exports (type ':exports' to list)",
                    machine.exports().len()
                ),
            });
        }

        Self {
            syntax_label,
            regs,
            xmm,
            show_xmm: false,
            stack,
            logs,
            log_scroll_from_bottom: 0,
            console_lines: Vec::new(),
            input: String::new(),
            cursor: 0,
            pending_block: None,
            section_scope: None,
            active_run: None,
            queued_replay: None,
            session_lines: Vec::new(),
            #[cfg(all(windows, target_arch = "x86_64"))]
            iocp_notifier: None,
            history: Vec::new(),
            history_idx: None,
            saved_draft: String::new(),
            should_quit: false,
        }
    }

    fn push_log(&mut self, kind: LogKind, text: impl Into<String>) {
        self.logs.push(LogLine {
            kind,
            text: text.into(),
        });
        if self.logs.len() > 2000 {
            let overflow = self.logs.len() - 2000;
            self.logs.drain(0..overflow);
        }
        self.log_scroll_from_bottom = 0;
    }

    fn push_console(&mut self, kind: ConsoleKind, text: impl Into<String>) {
        self.console_lines.push(ConsoleLine {
            kind,
            text: text.into(),
        });
        if self.console_lines.len() > 2000 {
            let overflow = self.console_lines.len() - 2000;
            self.console_lines.drain(0..overflow);
        }
    }

    fn handle_key(&mut self, key: KeyEvent, machine: &mut Machine<'_>) {
        // Ignore key release/repeat on Windows so characters are not duplicated.
        if key.kind == KeyEventKind::Release {
            return;
        }

        match (key.code, key.modifiers) {
            (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
                if let Some(handle) = self.active_run.take() {
                    machine.interrupt_execution(&handle);
                    self.drain_and_log_stdout(machine);
                    self.push_log(LogKind::Error, "[execution interrupted (Ctrl-C)]");
                    self.regs = machine.capture_registers();
                    self.xmm = machine.capture_xmm();
                    self.stack = machine.capture_stack(8);
                    self.queued_replay = None;
                    self.input.clear();
                    self.cursor = 0;
                } else if self.pending_block.is_some() {
                    self.pending_block = None;
                    self.input.clear();
                    self.cursor = 0;
                    self.push_log(LogKind::Info, "[block cancelled]");
                } else {
                    self.should_quit = true;
                }
            }
            (KeyCode::Esc, _) if self.active_run.is_some() => {
                if let Some(handle) = self.active_run.take() {
                    machine.interrupt_execution(&handle);
                    self.drain_and_log_stdout(machine);
                    self.push_log(LogKind::Error, "[execution interrupted (Esc)]");
                    self.regs = machine.capture_registers();
                    self.xmm = machine.capture_xmm();
                    self.stack = machine.capture_stack(8);
                    self.queued_replay = None;
                    self.input.clear();
                    self.cursor = 0;
                }
            }
            (KeyCode::Esc, _) if self.pending_block.is_some() => {
                self.pending_block = None;
                self.input.clear();
                self.cursor = 0;
                self.push_log(LogKind::Info, "[block cancelled]");
            }
            (KeyCode::Esc, _) if self.section_scope.is_some() => {
                self.section_scope = None;
                machine.statics.set_active_section(SectionKind::Text);
                self.input.clear();
                self.cursor = 0;
                self.push_log(LogKind::Info, "[section] active section -> .text");
            }
            (KeyCode::Char('d'), KeyModifiers::CONTROL) => {
                if let Some(handle) = self.active_run.take() {
                    machine.interrupt_execution(&handle);
                }
                self.should_quit = true;
            }
            (KeyCode::Char('u'), KeyModifiers::CONTROL) => {
                self.input.clear();
                self.cursor = 0;
                self.history_idx = None;
            }
            (KeyCode::Enter, _) => {
                let line = std::mem::take(&mut self.input);
                self.cursor = 0;
                self.history_idx = None;
                self.saved_draft.clear();
                if self.active_run.is_some() {
                    self.send_live_stdin(line, machine);
                } else {
                    self.submit_line(line, machine);
                }
            }
            (KeyCode::Tab, _) => {
                if self.input[..self.cursor].bytes().all(|b| b == b' ') {
                    self.input.insert_str(self.cursor, "    ");
                    self.cursor += 4;
                    self.history_idx = None;
                } else {
                    self.complete_token(machine);
                }
            }
            (KeyCode::BackTab, _) => {
                let leading_spaces = self.input.bytes().take_while(|&b| b == b' ').count();
                let remove = leading_spaces.min(4);
                if remove > 0 {
                    self.input.drain(0..remove);
                    self.cursor = self.cursor.saturating_sub(remove);
                }
            }
            (KeyCode::Backspace, _) => {
                if self.cursor > 0 {
                    if self.input[..self.cursor].bytes().all(|b| b == b' ') {
                        let remove = ((self.cursor - 1) % 4) + 1;
                        let start = self.cursor - remove;
                        self.input.drain(start..self.cursor);
                        self.cursor = start;
                    } else {
                        let prev = prev_char_boundary(&self.input, self.cursor);
                        self.input.drain(prev..self.cursor);
                        self.cursor = prev;
                    }
                }
            }
            (KeyCode::Delete, _) => {
                if self.cursor < self.input.len() {
                    let next = next_char_boundary(&self.input, self.cursor);
                    self.input.drain(self.cursor..next);
                }
            }
            (KeyCode::Left, _) => {
                if self.cursor > 0 {
                    self.cursor = prev_char_boundary(&self.input, self.cursor);
                }
            }
            (KeyCode::Right, _) => {
                if self.cursor < self.input.len() {
                    self.cursor = next_char_boundary(&self.input, self.cursor);
                }
            }
            (KeyCode::Home, _) => {
                self.cursor = 0;
            }
            (KeyCode::End, _) => {
                self.cursor = self.input.len();
            }
            (KeyCode::Up, _) => {
                self.history_prev();
            }
            (KeyCode::Down, _) => {
                self.history_next();
            }
            (KeyCode::PageUp, _) => {
                self.log_scroll_from_bottom = self
                    .log_scroll_from_bottom
                    .saturating_add(5)
                    .min(self.logs.len());
            }
            (KeyCode::PageDown, _) => {
                self.log_scroll_from_bottom = self.log_scroll_from_bottom.saturating_sub(5);
            }
            (KeyCode::Char(c), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                self.input.insert(self.cursor, c);
                self.cursor += c.len_utf8();
                self.history_idx = None;
            }
            _ => {}
        }
    }

    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_idx {
            None => {
                self.saved_draft = self.input.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.history_idx = Some(next_idx);
        self.input = self.history[next_idx].clone();
        self.cursor = self.input.len();
    }

    fn history_next(&mut self) {
        let Some(curr) = self.history_idx else {
            return;
        };
        if curr + 1 < self.history.len() {
            let next_idx = curr + 1;
            self.history_idx = Some(next_idx);
            self.input = self.history[next_idx].clone();
            self.cursor = self.input.len();
        } else {
            self.history_idx = None;
            self.input = std::mem::take(&mut self.saved_draft);
            self.cursor = self.input.len();
        }
    }

    fn complete_token(&mut self, machine: &Machine<'_>) {
        let before = &self.input[..self.cursor];
        let start = before
            .rfind(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '=' | '+' | '-'))
            .map(|idx| idx + before[idx..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        let prefix = &self.input[start..self.cursor];
        if prefix.is_empty() {
            self.input.insert_str(self.cursor, "    ");
            self.cursor += 4;
            return;
        }
        let lower_prefix = prefix.to_ascii_lowercase();
        const COMMANDS: &[&str] = &[
            ":exports",
            ":statics",
            ":sections",
            ":stdin",
            ":mem",
            ":dis",
            ":reg",
            ":xmm",
            ":undo",
            ":reset",
            ":save",
            ":load",
            ":clear",
            ":quit",
            ":end",
        ];
        const MNEMONICS: &[&str] = &[
            "mov", "movzx", "movsx", "lea", "add", "sub", "mul", "imul", "div", "idiv", "inc",
            "dec", "and", "or", "xor", "not", "neg", "shl", "shr", "sar", "cmp", "test", "jmp",
            "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jae", "jb", "jbe", "call",
            "ret", "push", "pop", "nop", "syscall", "int", "section", "db", "dw", "dd", "dq",
            "resb", "resw", "resd", "resq", "equ", "times",
        ];

        let mut matches: Vec<String> = Vec::new();
        for &cmd in COMMANDS {
            if cmd.starts_with(&lower_prefix) {
                matches.push(cmd.to_string());
            }
        }
        if !prefix.starts_with(':') {
            for &m in MNEMONICS {
                if m.starts_with(&lower_prefix) {
                    matches.push(m.to_string());
                }
            }
            for cand in machine.completion_candidates() {
                if cand.to_ascii_lowercase().starts_with(&lower_prefix) {
                    matches.push(cand);
                }
            }
        }
        matches.sort();
        matches.dedup();

        match matches.len() {
            0 => {}
            1 => {
                let replacement = &matches[0];
                self.input.replace_range(start..self.cursor, replacement);
                self.cursor = start + replacement.len();
                self.history_idx = None;
            }
            _ => {
                let lcp = longest_common_prefix(&matches);
                if lcp.len() > prefix.len() {
                    self.input.replace_range(start..self.cursor, &lcp);
                    self.cursor = start + lcp.len();
                    self.history_idx = None;
                }
                let shown: Vec<&str> = matches.iter().take(12).map(String::as_str).collect();
                let suffix = if matches.len() > 12 { " ..." } else { "" };
                self.push_log(
                    LogKind::Info,
                    format!("[complete] {}{}", shown.join("  "), suffix),
                );
            }
        }
    }

    fn submit_line(&mut self, line: String, machine: &mut Machine<'_>) {
        self.submit_line_inner(line, machine, true);
    }

    fn submit_line_inner(&mut self, line: String, machine: &mut Machine<'_>, allow_load: bool) {
        let trimmed = line.trim();

        // Strict Python-style indentation continuation mode (`...`).
        if let Some(mut block) = self.pending_block.take() {
            match block.feed_line(&line) {
                BlockLineAction::Continue { next_indent } => {
                    if !trimmed.starts_with(';')
                        && self.history.last().is_none_or(|last| last != trimmed)
                    {
                        self.history.push(trimmed.to_string());
                    }
                    self.push_log(LogKind::Command, format!("... {}", line.trim_end()));
                    self.pending_block = Some(block);
                    self.input = " ".repeat(next_indent);
                    self.cursor = self.input.len();
                }
                BlockLineAction::Finish(block_lines) => {
                    self.finish_block(block_lines, machine);
                }
                BlockLineAction::FinishAndReplay(block_lines) => {
                    self.finish_block(block_lines, machine);
                    if self.active_run.is_some() {
                        self.queued_replay = Some(line);
                    } else {
                        self.submit_line(line, machine);
                    }
                }
                BlockLineAction::IndentationError(msg) => {
                    self.push_log(LogKind::Error, format!("IndentationError: {}", msg));
                }
            }
            return;
        }

        // Non-`.text` indented section scope: blank line or dedent automatically returns to `.text`.
        let mut section_next_indent: Option<usize> = None;
        if let Some(mut scope) = self.section_scope.take() {
            match scope.check_line(&line) {
                SectionLineAction::Stay { next_indent } => {
                    self.section_scope = Some(scope);
                    section_next_indent = Some(next_indent);
                }
                SectionLineAction::StayFlat => {
                    self.section_scope = Some(scope);
                }
                SectionLineAction::ExitToText => {
                    machine.statics.set_active_section(SectionKind::Text);
                    self.push_log(LogKind::Info, "[section] active section -> .text");
                    return;
                }
                SectionLineAction::ExitToTextAndReplay => {
                    machine.statics.set_active_section(SectionKind::Text);
                    self.push_log(LogKind::Info, "[section] active section -> .text");
                }
            }
        }

        if trimmed.is_empty() || trimmed.starts_with(';') {
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if self.history.last().is_none_or(|last| last != trimmed) {
            self.history.push(trimmed.to_string());
        }

        if let Some(stdin_res) = parse_stdin_command(trimmed) {
            self.push_log(LogKind::Command, format!(">> {}", trimmed));
            match stdin_res {
                Ok(bytes) => match machine.write_child_stdin(&bytes) {
                    Ok(n) => {
                        self.push_log(
                            LogKind::Info,
                            format!("[stdin] queued {} bytes ({})", n, hex::encode(&bytes)),
                        );
                        let text = String::from_utf8_lossy(&bytes).replace('\0', "");
                        for s in text.lines() {
                            self.push_console(ConsoleKind::Input, format!("> {}", s));
                        }
                    }
                    Err(e) => self.push_log(LogKind::Error, format!("stdin error: {:?}", e)),
                },
                Err(err) => self.push_log(LogKind::Error, format!("stdin syntax error: {}", err)),
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        match trimmed {
            ":q" | ":quit" | ":exit" => {
                self.should_quit = true;
                return;
            }
            ":undo" => {
                match machine.undo() {
                    Ok(left) => {
                        self.regs = machine.capture_registers();
                        self.xmm = machine.capture_xmm();
                        self.stack = machine.capture_stack(8);
                        self.push_log(
                            LogKind::Info,
                            format!("[undo] restored snapshot ({} left)", left),
                        );
                    }
                    Err(err) => self.push_log(LogKind::Error, format!("undo error: {}", err)),
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":xmm" => {
                self.show_xmm = !self.show_xmm;
                self.xmm = machine.capture_xmm();
                self.push_log(
                    LogKind::Info,
                    if self.show_xmm {
                        "[xmm] SSE/XMM panel shown"
                    } else {
                        "[xmm] SSE/XMM panel hidden"
                    },
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":reset" => {
                match machine.reset() {
                    Ok(()) => {
                        #[cfg(all(windows, target_arch = "x86_64"))]
                        if let (Some(shared), Some(new_notifier)) =
                            (&self.iocp_notifier, machine.iocp_notifier())
                            && let Ok(mut guard) = shared.lock()
                        {
                            *guard = new_notifier;
                        }
                        self.pending_block = None;
                        self.section_scope = None;
                        self.active_run = None;
                        self.queued_replay = None;
                        self.session_lines.clear();
                        self.console_lines.clear();
                        self.regs = machine.capture_registers();
                        self.xmm = machine.capture_xmm();
                        self.stack = machine.capture_stack(8);
                        self.push_log(LogKind::Info, "[reset] session restarted");
                    }
                    Err(e) => self.push_log(LogKind::Error, format!("reset error: {:?}", e)),
                }
                return;
            }
            ":clear" => {
                self.logs.clear();
                self.console_lines.clear();
                self.log_scroll_from_bottom = 0;
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":statics" | ":sections" => {
                self.push_log(LogKind::Info, "--- Static Sections & Symbols ---");
                for entry in machine.format_statics() {
                    self.push_log(LogKind::Info, entry);
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            ":exports" => {
                let exports = machine.exports();
                if exports.is_empty() {
                    self.push_log(LogKind::Info, "No exported Win32 APIs in current backend");
                } else {
                    self.push_log(
                        LogKind::Info,
                        format!("--- Exported Win32 APIs ({}) ---", exports.len()),
                    );
                    for sym in exports {
                        self.push_log(
                            LogKind::Info,
                            format!(
                                "{:<30} {:<14} 0x{:016x} (stub 0x{:016x})",
                                sym.name, sym.dll, sym.target_addr, sym.trampoline_addr
                            ),
                        );
                    }
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            _ => {}
        }

        if let Some(rest) = trimmed.strip_prefix(":mem")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.is_empty() {
                self.push_log(LogKind::Error, "usage: :mem <addr|reg|sym> [len]");
            } else {
                match machine.resolve_expr_u64(parts[0]) {
                    Ok(addr) => {
                        let len = parts
                            .get(1)
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(64);
                        match machine.format_mem_dump(addr, len) {
                            Ok(lines) => {
                                for l in lines {
                                    self.push_log(LogKind::Info, l);
                                }
                            }
                            Err(err) => self.push_log(LogKind::Error, err),
                        }
                    }
                    Err(err) => self.push_log(LogKind::Error, err),
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":dis")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let addr_res = if let Some(target) = parts.first() {
                machine.resolve_expr_u64(target)
            } else {
                let ip_reg = if machine.byte_size == 8 { "rip" } else { "eip" };
                machine.resolve_expr_u64(ip_reg)
            };
            match addr_res {
                Ok(addr) => {
                    let count = parts
                        .get(1)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(8);
                    match machine.format_disasm(addr, count) {
                        Ok(lines) => {
                            for l in lines {
                                self.push_log(LogKind::Info, l);
                            }
                        }
                        Err(err) => self.push_log(LogKind::Error, err),
                    }
                }
                Err(err) => self.push_log(LogKind::Error, err),
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":reg")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            match parse_reg_assignment(rest) {
                Ok((name, val_str)) => {
                    machine.push_undo_snapshot();
                    match machine.write_reg_from_str(&name, &val_str) {
                        Ok(summary) => {
                            self.regs = machine.capture_registers();
                            self.xmm = machine.capture_xmm();
                            self.stack = machine.capture_stack(8);
                            self.push_log(LogKind::Info, format!("[reg] {}", summary));
                        }
                        Err(err) => {
                            let _ = machine.undo();
                            self.push_log(LogKind::Error, format!("reg error: {}", err));
                        }
                    }
                }
                Err(err) => self.push_log(LogKind::Error, err),
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":save")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let path = rest.trim();
            if path.is_empty() {
                self.push_log(LogKind::Error, "usage: :save <path>");
            } else {
                let content = format!("{}\n", self.session_lines.join("\n"));
                match std::fs::write(path, content) {
                    Ok(()) => self.push_log(
                        LogKind::Info,
                        format!(
                            "[save] wrote {} lines to {}",
                            self.session_lines.len(),
                            path
                        ),
                    ),
                    Err(e) => self.push_log(LogKind::Error, format!("save error: {}", e)),
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":load")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            if !allow_load {
                self.push_log(LogKind::Error, "nested :load is not allowed");
                return;
            }
            let path = rest.trim();
            if path.is_empty() {
                self.push_log(LogKind::Error, "usage: :load <path>");
            } else {
                match std::fs::read_to_string(path) {
                    Ok(content) => {
                        self.push_log(LogKind::Info, format!("[load] running {}", path));
                        for file_line in content.lines() {
                            self.submit_line_inner(file_line.to_string(), machine, false);
                            if self.should_quit {
                                break;
                            }
                        }
                    }
                    Err(e) => self.push_log(LogKind::Error, format!("load error: {}", e)),
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if trimmed.starts_with(':') {
            let cmd = trimmed.split_whitespace().next().unwrap_or(trimmed);
            let msg = machine
                .unsupported_simd_command_message(cmd)
                .unwrap_or_else(|| {
                    format!(
                        "unknown command '{}' (available: :xmm, :mem, :dis, :reg, :undo, :reset, :save, :load, :stdin, :statics, :exports, :clear, :q)",
                        cmd
                    )
                });
            self.push_log(LogKind::Error, msg);
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        // Start strict Python-style indented block when a `.text` line ends with `:` or `\`.
        if machine.statics.active_section() == SectionKind::Text && starts_multiline_block(trimmed)
        {
            self.push_log(LogKind::Command, format!(">> {}", line.trim_end()));
            let (block, next_indent) = PendingBlock::start(&line);
            self.pending_block = Some(block);
            self.input = " ".repeat(next_indent);
            self.cursor = self.input.len();
            return;
        }

        match machine.apply_directive(trimmed) {
            Ok(DirectiveOutcome::NotDirective) => {}
            Ok(DirectiveOutcome::SectionChanged(sec)) => {
                self.session_lines.push(line.trim_end().to_string());
                self.push_log(
                    LogKind::Info,
                    format!("[section] active section -> {}", sec.label()),
                );
                if sec == SectionKind::Text {
                    self.section_scope = None;
                } else {
                    let (scope, next_indent) = SectionScope::start(&line);
                    self.section_scope = Some(scope);
                    self.input = " ".repeat(next_indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Ok(DirectiveOutcome::DefinedConst { name, value }) => {
                self.session_lines.push(line.trim_end().to_string());
                self.push_log(
                    LogKind::Info,
                    format!("[equ] {} = {} (0x{:x})", name, value, value as u64),
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Ok(DirectiveOutcome::AllocatedData {
                section,
                name,
                address,
                bytes,
            }) => {
                self.session_lines.push(line.trim_end().to_string());
                let sym = name.as_deref().unwrap_or("<anon>");
                self.push_log(
                    LogKind::Info,
                    format!(
                        "[{}] {} @ 0x{:016x} ({} bytes: {})",
                        section.label(),
                        sym,
                        address,
                        bytes.len(),
                        hex::encode(&bytes)
                    ),
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Ok(DirectiveOutcome::ReservedBss {
                name,
                address,
                size,
            }) => {
                self.session_lines.push(line.trim_end().to_string());
                let sym = name.as_deref().unwrap_or("<anon>");
                self.push_log(
                    LogKind::Info,
                    format!(
                        "[.bss] {} @ 0x{:016x} ({} bytes zeroed)",
                        sym, address, size
                    ),
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Err(err) => {
                self.push_log(LogKind::Error, format!("directive error: {}", err));
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
        }

        if machine.statics.active_section() != SectionKind::Text {
            self.push_log(
                LogKind::Error,
                format!(
                    "section error: cannot execute instructions in {} (only .text is executable); dedent or switch to section .text",
                    machine.statics.active_section().label()
                ),
            );
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        match machine.asm_verified(trimmed, machine.code_address()) {
            Ok(verified) => {
                if verified.disassembly.is_empty() {
                    self.push_log(
                        LogKind::Command,
                        format!(">> {}  [{}]", trimmed, verified.hex),
                    );
                } else {
                    self.push_log(
                        LogKind::Command,
                        format!(
                            ">> {}  [{}]  (= {})",
                            trimmed, verified.hex, verified.disassembly
                        ),
                    );
                }
                if let Some(w) = verified.warning {
                    self.push_log(LogKind::Error, format!("decode warning: {}", w));
                }
                machine.push_undo_snapshot();
                self.session_lines.push(trimmed.to_string());
                match machine.start_execute_instruction(verified.bytes) {
                    StartExecResult::Immediate(res) => {
                        if let Err(err) = res {
                            self.push_log(LogKind::Error, format!("execution error: {}", err));
                        }
                        self.drain_and_log_stdout(machine);
                        self.regs = machine.capture_registers();
                        self.xmm = machine.capture_xmm();
                        self.stack = machine.capture_stack(8);
                    }
                    StartExecResult::Running(handle) => {
                        self.drain_and_log_stdout(machine);
                        self.active_run = Some(handle);
                    }
                }
            }
            Err(e) => {
                self.push_log(
                    LogKind::Error,
                    format!("assemble error ({}): {}", trimmed, e),
                );
            }
        }
    }

    fn log_stdout_bytes(&mut self, out: &[u8]) {
        if !out.is_empty() {
            let text = String::from_utf8_lossy(out).replace('\0', "");
            for out_line in text.lines() {
                self.push_console(ConsoleKind::Output, out_line);
            }
        }
    }

    fn drain_and_log_stdout(&mut self, machine: &mut Machine<'_>) {
        let out = machine.drain_child_output();
        self.log_stdout_bytes(&out);
    }

    fn on_async_exec_finished(&mut self, res: Result<(), String>, machine: &mut Machine<'_>) {
        if let Some(handle) = self.active_run.take() {
            machine.commit_running_label(&handle);
        }
        if let Err(err) = res {
            self.push_log(LogKind::Error, format!("execution error: {}", err));
        }
        self.drain_and_log_stdout(machine);
        self.regs = machine.capture_registers();
        self.xmm = machine.capture_xmm();
        self.stack = machine.capture_stack(8);
        if let Some(replay) = self.queued_replay.take() {
            self.submit_line(replay, machine);
        }
    }

    fn send_live_stdin(&mut self, line: String, machine: &mut Machine<'_>) {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        match machine.write_child_stdin(&bytes) {
            Ok(_) => {
                self.push_console(ConsoleKind::Input, format!("> {}", line));
            }
            Err(err) => {
                self.push_log(LogKind::Error, format!("stdin error: {:?}", err));
            }
        }
        self.poll_active_run(machine, 20);
    }

    fn poll_active_run(&mut self, machine: &mut Machine<'_>, wait_ms: u32) {
        self.drain_and_log_stdout(machine);
        let Some(handle) = self.active_run.clone() else {
            return;
        };
        match machine.poll_execution(&handle, wait_ms) {
            ExecPoll::Running => {
                self.drain_and_log_stdout(machine);
            }
            ExecPoll::Finished(res) => {
                self.on_async_exec_finished(res, machine);
            }
        }
    }

    fn finish_block(&mut self, lines: Vec<String>, machine: &mut Machine<'_>) {
        machine.push_undo_snapshot();
        match machine.start_text_block(&lines) {
            Ok(StartBlockResult::DefinedFunction {
                name,
                address,
                bytes_len,
                hex,
            }) => {
                self.session_lines.extend(lines.iter().cloned());
                self.session_lines.push(String::new());
                self.push_log(
                    LogKind::Info,
                    format!(
                        "[.text] defined function '{}' @ 0x{:016x} ({} bytes: {})",
                        name, address, bytes_len, hex
                    ),
                );
            }
            Ok(StartBlockResult::Immediate {
                label,
                address,
                hex,
                exec_error,
            }) => {
                self.session_lines.extend(lines.iter().cloned());
                self.session_lines.push(String::new());
                if let Some(name) = label {
                    self.push_log(
                        LogKind::Info,
                        format!("[.text] {} @ 0x{:016x} [{}]", name, address, hex),
                    );
                } else {
                    self.push_log(LogKind::Info, format!("[block] [{}]", hex));
                }
                if let Some(err) = exec_error {
                    self.push_log(LogKind::Error, format!("execution error: {}", err));
                }
                self.drain_and_log_stdout(machine);
                self.regs = machine.capture_registers();
                self.xmm = machine.capture_xmm();
                self.stack = machine.capture_stack(8);
            }
            Ok(StartBlockResult::Running {
                label,
                address,
                hex,
                handle,
            }) => {
                if let Some(name) = label {
                    self.push_log(
                        LogKind::Info,
                        format!("[.text] {} @ 0x{:016x} [{}]", name, address, hex),
                    );
                } else {
                    self.push_log(LogKind::Info, format!("[block] [{}]", hex));
                }
                self.drain_and_log_stdout(machine);
                self.active_run = Some(handle);
            }
            Err(e) => {
                self.push_log(LogKind::Error, format!("assemble block error: {}", e));
            }
        }
    }

    fn draw(&self, frame: &mut Frame<'_>, machine: &Machine<'_>) {
        let area = frame.area();
        let reg_height = (self.regs.rows.len() as u16 + 3).clamp(6, 12);
        let xmm_cols = if area.width >= 170 { 4 } else { 2 };
        let xmm_rows = self.xmm.regs.len().div_ceil(xmm_cols) as u16;
        let xmm_height = if self.show_xmm {
            (xmm_rows + 3).min(area.height.saturating_sub(reg_height + 12))
        } else {
            0
        };

        let (header_area, reg_area, xmm_area, middle_area, input_area) = if xmm_height > 0 {
            let outer = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),          // Header
                    Constraint::Length(reg_height), // CPU Registers (in-place)
                    Constraint::Length(xmm_height), // SSE / XMM Context
                    Constraint::Min(7),             // Stack + Log/Output
                    Constraint::Length(3),          // Input box
                ])
                .split(area);
            (outer[0], outer[1], Some(outer[2]), outer[3], outer[4])
        } else {
            let outer = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),          // Header
                    Constraint::Length(reg_height), // CPU Registers (in-place)
                    Constraint::Min(7),             // Stack + Log/Output
                    Constraint::Length(3),          // Input box
                ])
                .split(area);
            (outer[0], outer[1], None, outer[2], outer[3])
        };

        // 1. Header
        let header_text = format!(
            " {} | syntax: {} ",
            machine.status_summary(),
            self.syntax_label
        );
        let header = Paragraph::new(Line::from(Span::styled(
            header_text,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" asm-cli-rust "),
        );
        frame.render_widget(header, header_area);

        // 2. CPU Registers + Flags (updated in-place)
        let mut reg_lines: Vec<Line<'_>> = Vec::with_capacity(self.regs.rows.len() + 1);
        for row in &self.regs.rows {
            let mut spans: Vec<Span<'_>> = Vec::new();
            for entry in row {
                let padded = format!("{:<5}", entry.name);
                let val_str = match self.regs.byte_size {
                    4 => format!("0x{:08x}", entry.value),
                    8 => format!("0x{:016x}", entry.value),
                    _ => format!("0x{:x}", entry.value),
                };
                spans.push(Span::styled(padded, Style::default().fg(Color::DarkGray)));
                spans.push(Span::raw(": "));
                let val_style = if entry.changed {
                    Style::default()
                        .fg(Color::LightCyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                spans.push(Span::styled(val_str, val_style));
                spans.push(Span::raw("  "));
            }
            reg_lines.push(Line::from(spans));
        }

        // Flags line
        let mut flag_spans = vec![Span::styled("flags: ", Style::default().fg(Color::Yellow))];
        for f in &self.regs.flags {
            let text = format!("{}({}) ", f.name, usize::from(f.set));
            let style = if f.set {
                Style::default()
                    .fg(Color::LightCyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            flag_spans.push(Span::styled(text, style));
        }
        reg_lines.push(Line::from(flag_spans));

        let regs_widget =
            Paragraph::new(reg_lines).block(Block::default().borders(Borders::ALL).title(
                Span::styled(" CPU Context ", Style::default().fg(Color::Yellow)),
            ));
        frame.render_widget(regs_widget, reg_area);

        // 2b. Optional SSE / XMM Context panel (:xmm toggle)
        if let Some(x_area) = xmm_area {
            let mut xmm_lines: Vec<Line<'_>> = Vec::with_capacity(xmm_rows as usize + 1);
            for chunk in self.xmm.regs.chunks(xmm_cols) {
                let mut spans: Vec<Span<'_>> = Vec::new();
                for entry in chunk {
                    spans.push(Span::styled(
                        format!("{:<5}", entry.name),
                        Style::default().fg(Color::DarkGray),
                    ));
                    spans.push(Span::raw(": "));
                    let val_style = if entry.changed {
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    spans.push(Span::styled(format!("0x{:032x}", entry.value), val_style));
                    spans.push(Span::raw("  "));
                }
                xmm_lines.push(Line::from(spans));
            }
            let mxcsr_style = if self.xmm.mxcsr_changed {
                Style::default()
                    .fg(Color::LightCyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let mut mx_spans = vec![
                Span::styled("mxcsr: ", Style::default().fg(Color::Yellow)),
                Span::styled(format!("0x{:08x}  ", self.xmm.mxcsr), mxcsr_style),
            ];
            for (name, bit) in [
                ("ie", 0),
                ("de", 1),
                ("ze", 2),
                ("oe", 3),
                ("ue", 4),
                ("pe", 5),
            ] {
                let set = ((self.xmm.mxcsr >> bit) & 1) == 1;
                let style = if set {
                    Style::default()
                        .fg(Color::LightCyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::DarkGray)
                };
                mx_spans.push(Span::styled(
                    format!("{}({}) ", name, usize::from(set)),
                    style,
                ));
            }
            xmm_lines.push(Line::from(mx_spans));
            let xmm_widget = Paragraph::new(xmm_lines).block(
                Block::default().borders(Borders::ALL).title(Span::styled(
                    " SSE / XMM Context (:xmm) ",
                    Style::default().fg(Color::Yellow),
                )),
            );
            frame.render_widget(xmm_widget, x_area);
        }

        // 3. Middle split: Stack | Log/Output
        let middle = if area.width >= 108 {
            Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                .split(middle_area)
        } else {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(middle_area)
        };

        // 3a. Stack panel
        let mut stack_lines: Vec<Line<'_>> = Vec::new();
        if let Some(err) = &self.stack.error {
            stack_lines.push(Line::from(Span::styled(
                err.clone(),
                Style::default().fg(Color::Red),
            )));
        } else {
            for row in &self.stack.rows {
                let (marker, marker_style) = if row.has_sp && row.has_bp {
                    (
                        "←sp/bp ",
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD),
                    )
                } else if row.has_sp {
                    (
                        "←rsp   ",
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD),
                    )
                } else if row.has_bp {
                    (
                        "←rbp   ",
                        Style::default()
                            .fg(Color::LightMagenta)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    ("       ", Style::default().fg(Color::DarkGray))
                };
                let addr_str = match self.stack.byte_size {
                    4 => format!("{:08x} : ", row.address),
                    8 => format!("{:016x} : ", row.address),
                    _ => format!("{:x} : ", row.address),
                };
                let mut spans = vec![
                    Span::styled(marker, marker_style),
                    Span::styled(addr_str, Style::default().fg(Color::DarkGray)),
                ];
                for word in &row.words {
                    let style = if word.is_sp {
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD)
                    } else if word.is_bp {
                        Style::default()
                            .fg(Color::LightMagenta)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    spans.push(Span::styled(format!("{} ", word.hex), style));
                }
                if !row.annotations.is_empty() {
                    spans.push(Span::styled(
                        format!("; {}", row.annotations.join(", ")),
                        Style::default().fg(Color::DarkGray),
                    ));
                }
                stack_lines.push(Line::from(spans));
            }
        }
        let stack_widget =
            Paragraph::new(stack_lines).block(Block::default().borders(Borders::ALL).title(
                Span::styled(" Stack Context ", Style::default().fg(Color::Magenta)),
            ));
        frame.render_widget(stack_widget, middle[0]);

        // 3b. Right side split vertically: Log (top) + dynamic Console panel (bottom)
        let is_running = self.active_run.is_some();
        let total_h = middle[1].height;
        let console_height = if total_h < 10 {
            (total_h / 2).max(3)
        } else {
            let extra = if is_running { 3 } else { 2 };
            let desired_console = (self.console_lines.len() as u16 + extra).max(6);
            let min_console = (total_h * 38 / 100).max(6);
            let max_console = (total_h * 58 / 100).max(min_console);
            desired_console
                .clamp(min_console, max_console)
                .min(total_h.saturating_sub(4))
        };
        let right_panels = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(console_height)])
            .split(middle[1]);

        // Log panel (commands, info, errors; auto-scrolls to bottom by exact wrapped visual lines)
        let log_inner_width = right_panels[0].width.saturating_sub(2).max(1) as usize;
        let log_inner_height = right_panels[0].height.saturating_sub(2) as usize;

        let mut wrapped_lines: Vec<Line<'_>> = Vec::new();
        for entry in &self.logs {
            let style = match entry.kind {
                LogKind::Command => Style::default().fg(Color::White),
                LogKind::Info => Style::default().fg(Color::DarkGray),
                LogKind::Error => Style::default().fg(Color::LightRed),
            };
            for chunk in wrap_text(&entry.text, log_inner_width) {
                wrapped_lines.push(Line::from(Span::styled(chunk, style)));
            }
        }
        let total_visual_lines = wrapped_lines.len();
        let max_scroll = total_visual_lines.saturating_sub(log_inner_height);
        let top_idx = max_scroll.saturating_sub(self.log_scroll_from_bottom.min(max_scroll));
        let end_idx = (top_idx + log_inner_height).min(total_visual_lines);

        let visible_lines = wrapped_lines[top_idx..end_idx].to_vec();
        let log_widget =
            Paragraph::new(visible_lines).block(Block::default().borders(Borders::ALL).title(
                Span::styled(" Log (PgUp/PgDn) ", Style::default().fg(Color::Cyan)),
            ));
        frame.render_widget(log_widget, right_panels[0]);

        // Dedicated small Console panel (stdin/stdout/stderr) below Log
        let console_inner_width = right_panels[1].width.saturating_sub(2).max(1) as usize;
        let console_inner_height = right_panels[1].height.saturating_sub(2) as usize;
        let output_style = Style::default()
            .fg(Color::LightGreen)
            .add_modifier(Modifier::BOLD);
        let input_style = Style::default().fg(Color::LightYellow);
        let mut wrapped_console: Vec<Line<'_>> = Vec::new();
        for entry in &self.console_lines {
            let style = match entry.kind {
                ConsoleKind::Output => output_style,
                ConsoleKind::Input => input_style,
            };
            for chunk in wrap_text(&entry.text, console_inner_width) {
                wrapped_console.push(Line::from(Span::styled(chunk, style)));
            }
        }
        let console_total = wrapped_console.len();
        let console_start = console_total.saturating_sub(console_inner_height);
        let (console_title, console_border_style) = if is_running {
            (
                Span::styled(
                    " Console ",
                    Style::default()
                        .fg(Color::LightYellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Style::default().fg(Color::LightYellow),
            )
        } else {
            (
                Span::styled(" Console ", Style::default().fg(Color::Green)),
                Style::default(),
            )
        };
        let console_widget = Paragraph::new(wrapped_console[console_start..console_total].to_vec())
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(console_border_style)
                    .title(console_title),
            );
        frame.render_widget(console_widget, right_panels[1]);

        // 4. Input bar
        let help_hint = if is_running {
            " Child running — type stdin & press Enter to send | Ctrl-C/Esc: interrupt "
        } else if self.pending_block.is_some() {
            " Tab/Shift-Tab: indent | Empty Enter or dedent: finish | Ctrl-C/Esc: cancel "
        } else if self.section_scope.is_some() {
            " Tab/Shift-Tab: indent | Empty Enter, dedent, or Esc: return to .text "
        } else if cfg!(all(windows, target_arch = "x86_64")) {
            " Enter: run | Tab: complete | :xmm :mem :dis :reg :undo :reset :save :load :exports | :q "
        } else {
            " Enter: run | Tab: complete | :xmm :mem :dis :reg :undo :reset :save :load :statics | :q "
        };
        let active_sec = machine.statics.active_section();
        let prompt_prefix = if is_running {
            "[stdin] > ".to_string()
        } else if self.pending_block.is_some() {
            "... ".to_string()
        } else if active_sec == SectionKind::Text {
            ">> ".to_string()
        } else if self.section_scope.is_some() {
            format!("[{}] ... ", active_sec.label())
        } else {
            format!("[{}] >> ", active_sec.label())
        };
        let prompt_color = if is_running {
            Color::LightYellow
        } else {
            Color::LightRed
        };
        let input_title = if is_running {
            Span::styled(
                " Stdin (child running) ",
                Style::default()
                    .fg(Color::LightYellow)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw(" Assembly ")
        };
        let input_line = Line::from(vec![
            Span::styled(
                prompt_prefix.as_str(),
                Style::default()
                    .fg(prompt_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(self.input.as_str()),
        ]);
        let input_widget = Paragraph::new(input_line).block(
            Block::default()
                .borders(Borders::ALL)
                .title(input_title)
                .title_bottom(Line::from(Span::styled(
                    help_hint,
                    Style::default().fg(Color::DarkGray),
                ))),
        );
        frame.render_widget(input_widget, input_area);

        // Position blinking cursor inside the input box
        let cursor_cols = self.input[..self.cursor].chars().count() as u16;
        let max_x = input_area.x + input_area.width.saturating_sub(2);
        let cursor_x = (input_area.x + 1 + prompt_prefix.len() as u16 + cursor_cols).min(max_x);
        let cursor_y = input_area.y + 1;
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

pub fn run_tui(machine: &mut Machine<'_>, syntax_label: String) -> io::Result<()> {
    let mut app = TuiApp::new(machine, syntax_label);

    // Windows Native Proactor mode: zero-polling IOCP event loop (GetQueuedCompletionStatus(INFINITE)).
    #[cfg(all(windows, target_arch = "x86_64"))]
    if let Some(notifier) = machine.iocp_notifier() {
        let shared_notifier = Arc::new(Mutex::new(notifier));
        app.iocp_notifier = Some(Arc::clone(&shared_notifier));
        let tx_notifier = Arc::clone(&shared_notifier);
        let input_queue: Arc<Mutex<VecDeque<KeyEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
        let tx_queue = Arc::clone(&input_queue);
        let _input_thread = thread::Builder::new()
            .name("tui-console-input".to_string())
            .spawn(move || {
                while let Ok(ev) = event::read() {
                    if let Event::Key(key) = ev {
                        if let Ok(mut q) = tx_queue.lock() {
                            q.push_back(key);
                        }
                        if let Ok(n) = tx_notifier.lock() {
                            n.notify();
                        }
                    }
                }
            });

        return ratatui::run(|terminal| {
            loop {
                terminal.draw(|frame| app.draw(frame, machine))?;
                if app.should_quit {
                    break Ok(());
                }
                match machine.wait_iocp_event(u32::MAX) {
                    Some(IocpEvent::Stdout(bytes)) => {
                        app.log_stdout_bytes(&bytes);
                    }
                    Some(IocpEvent::ExecDone(res)) => {
                        app.on_async_exec_finished(res, machine);
                    }
                    Some(IocpEvent::UserWakeup) => loop {
                        let next_key = input_queue.lock().ok().and_then(|mut q| q.pop_front());
                        let Some(key) = next_key else {
                            break;
                        };
                        app.handle_key(key, machine);
                        if app.should_quit {
                            break;
                        }
                    },
                    None => {}
                }
                if app.should_quit {
                    break Ok(());
                }
            }
        });
    }

    // Unicorn (synchronous) or Linux Native event loop.
    ratatui::run(|terminal| {
        loop {
            terminal.draw(|frame| app.draw(frame, machine))?;
            #[cfg(not(all(windows, target_arch = "x86_64")))]
            if app.active_run.is_some() {
                app.poll_active_run(machine, 20);
                if event::poll(Duration::from_millis(20))?
                    && let Event::Key(key) = event::read()?
                {
                    app.handle_key(key, machine);
                }
            } else if let Event::Key(key) = event::read()? {
                app.handle_key(key, machine);
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            if let Event::Key(key) = event::read()? {
                app.handle_key(key, machine);
            }
            if app.should_quit {
                break Ok(());
            }
        }
    })
}

fn parse_reg_assignment(rest: &str) -> Result<(String, String), String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err("usage: :reg <name>=<val>".to_string());
    }
    if let Some((k, v)) = trimmed.split_once('=') {
        let name = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if name.is_empty() || val.is_empty() {
            return Err("usage: :reg <name>=<val>".to_string());
        }
        return Ok((name, val));
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 2 {
        return Ok((parts[0].to_ascii_lowercase(), parts[1].to_string()));
    }
    Err("usage: :reg <name>=<val>".to_string())
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut len = first.len();
    for item in &items[1..] {
        len = first
            .chars()
            .zip(item.chars())
            .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
            .map(|(a, _)| a.len_utf8())
            .sum::<usize>()
            .min(len);
    }
    first[..len].to_string()
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.saturating_sub(1);
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx + 1;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i.min(s.len())
}

fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let w = width.max(1);
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut out = Vec::new();
    let mut current = String::new();
    let mut count = 0usize;
    for ch in text.chars() {
        if count >= w {
            out.push(std::mem::take(&mut current));
            count = 0;
        }
        current.push(ch);
        count += 1;
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_char_boundary_helpers() {
        let s = "mov rax, 1";
        assert_eq!(prev_char_boundary(s, 3), 2);
        assert_eq!(next_char_boundary(s, 2), 3);
        assert_eq!(prev_char_boundary(s, 0), 0);
        assert_eq!(next_char_boundary(s, s.len()), s.len());
    }

    #[test]
    fn test_wrap_text_exact_chunks() {
        assert_eq!(wrap_text("abcdefg", 3), vec!["abc", "def", "g"]);
        assert_eq!(wrap_text("", 5), vec![""]);
    }
}
