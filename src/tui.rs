use std::io;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Position};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::engine::machine::{Machine, RegisterSnapshot, StackSnapshot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogKind {
    Command,
    Stdout,
    Info,
    Error,
}

#[derive(Clone, Debug)]
struct LogLine {
    kind: LogKind,
    text: String,
}

struct TuiApp {
    syntax_label: String,
    regs: RegisterSnapshot,
    stack: StackSnapshot,
    logs: Vec<LogLine>,
    log_scroll_from_bottom: usize,
    input: String,
    cursor: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    saved_draft: String,
    should_quit: bool,
}

impl TuiApp {
    fn new(machine: &mut Machine<'_>, syntax_label: String) -> Self {
        let regs = machine.capture_registers();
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
            stack,
            logs,
            log_scroll_from_bottom: 0,
            input: String::new(),
            cursor: 0,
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

    fn handle_key(&mut self, key: KeyEvent, machine: &mut Machine<'_>) {
        // Ignore key release/repeat on Windows so characters are not duplicated.
        if key.kind == KeyEventKind::Release {
            return;
        }

        match (key.code, key.modifiers) {
            (KeyCode::Char('c'), KeyModifiers::CONTROL)
            | (KeyCode::Char('d'), KeyModifiers::CONTROL) => {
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
                self.submit_line(line, machine);
            }
            (KeyCode::Backspace, _) => {
                if self.cursor > 0 {
                    let prev = prev_char_boundary(&self.input, self.cursor);
                    self.input.drain(prev..self.cursor);
                    self.cursor = prev;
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

    fn submit_line(&mut self, line: String, machine: &mut Machine<'_>) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }

        if self.history.last().is_none_or(|last| last != trimmed) {
            self.history.push(trimmed.to_string());
        }

        match trimmed {
            ":q" | ":quit" | ":exit" => {
                self.should_quit = true;
                return;
            }
            ":clear" => {
                self.logs.clear();
                self.log_scroll_from_bottom = 0;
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
                return;
            }
            _ => {}
        }

        match machine.asm(trimmed.to_string(), machine.code_address()) {
            Ok(encoded) => {
                self.push_log(LogKind::Command, format!(">> {}  [{}]", trimmed, encoded));
                if let Err(err) = machine.execute_instruction(encoded.bytes) {
                    self.push_log(LogKind::Error, format!("execution error: {}", err));
                }
                let out = machine.drain_child_output();
                if !out.is_empty() {
                    let text = String::from_utf8_lossy(&out).replace('\0', "");
                    for out_line in text.lines() {
                        self.push_log(LogKind::Stdout, format!("[stdout] {}", out_line));
                    }
                }
                self.regs = machine.capture_registers();
                self.stack = machine.capture_stack(8);
            }
            Err(e) => {
                self.push_log(
                    LogKind::Error,
                    format!("assemble error ({}): {:?}", trimmed, e),
                );
            }
        }
    }

    fn draw(&self, frame: &mut Frame<'_>, machine: &Machine<'_>) {
        let area = frame.area();
        let reg_height = (self.regs.rows.len() as u16 + 3).clamp(6, 12);

        let outer = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),          // Header
                Constraint::Length(reg_height), // CPU Registers (in-place)
                Constraint::Min(7),             // Stack + Log/Output
                Constraint::Length(3),          // Input box
            ])
            .split(area);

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
        frame.render_widget(header, outer[0]);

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
        frame.render_widget(regs_widget, outer[1]);

        // 3. Middle split: Stack | Log/Output
        let middle = if area.width >= 108 {
            Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                .split(outer[2])
        } else {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(outer[2])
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
                let addr_str = match self.stack.byte_size {
                    4 => format!("{:08x} : ", row.address),
                    8 => format!("{:016x} : ", row.address),
                    _ => format!("{:x} : ", row.address),
                };
                let mut spans = vec![Span::styled(addr_str, Style::default().fg(Color::DarkGray))];
                for (word, is_sp) in &row.words {
                    let style = if *is_sp {
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    spans.push(Span::styled(format!("{} ", word), style));
                }
                stack_lines.push(Line::from(spans));
            }
        }
        let stack_widget =
            Paragraph::new(stack_lines).block(Block::default().borders(Borders::ALL).title(
                Span::styled(" Stack Context ", Style::default().fg(Color::Magenta)),
            ));
        frame.render_widget(stack_widget, middle[0]);

        // 3b. Log / Output panel (auto-scrolls to bottom by exact wrapped visual lines)
        let log_inner_width = middle[1].width.saturating_sub(2).max(1) as usize;
        let log_inner_height = middle[1].height.saturating_sub(2) as usize;

        let mut wrapped_lines: Vec<Line<'_>> = Vec::new();
        for entry in &self.logs {
            let style = match entry.kind {
                LogKind::Command => Style::default().fg(Color::White),
                LogKind::Stdout => Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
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
        let log_widget = Paragraph::new(visible_lines).block(
            Block::default().borders(Borders::ALL).title(Span::styled(
                " Output / Log (PgUp/PgDn) ",
                Style::default().fg(Color::Green),
            )),
        );
        frame.render_widget(log_widget, middle[1]);

        // 4. Input bar
        let help_hint = if cfg!(all(windows, target_arch = "x86_64")) {
            " Enter: run | Up/Down: history | :exports | :clear | Ctrl-C/:q: quit "
        } else {
            " Enter: run | Up/Down: history | :clear | Ctrl-C/:q: quit "
        };
        let prompt_prefix = ">> ";
        let input_line = Line::from(vec![
            Span::styled(
                prompt_prefix,
                Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(self.input.as_str()),
        ]);
        let input_widget = Paragraph::new(input_line).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Assembly ")
                .title_bottom(Line::from(Span::styled(
                    help_hint,
                    Style::default().fg(Color::DarkGray),
                ))),
        );
        frame.render_widget(input_widget, outer[3]);

        // Position blinking cursor inside the input box
        let cursor_cols = self.input[..self.cursor].chars().count() as u16;
        let max_x = outer[3].x + outer[3].width.saturating_sub(2);
        let cursor_x = (outer[3].x + 1 + prompt_prefix.len() as u16 + cursor_cols).min(max_x);
        let cursor_y = outer[3].y + 1;
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

pub fn run_tui(machine: &mut Machine<'_>, syntax_label: String) -> io::Result<()> {
    let mut app = TuiApp::new(machine, syntax_label);
    ratatui::run(|terminal| {
        loop {
            terminal.draw(|frame| app.draw(frame, machine))?;
            if let Event::Key(key) = event::read()? {
                app.handle_key(key, machine);
            }
            if app.should_quit {
                break Ok(());
            }
        }
    })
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
