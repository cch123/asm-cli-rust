use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionKind {
    Text,
    Rodata,
    Data,
    Bss,
}

impl SectionKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Text => ".text",
            Self::Rodata => {
                if cfg!(windows) {
                    ".rdata"
                } else {
                    ".rodata"
                }
            }
            Self::Data => ".data",
            Self::Bss => ".bss",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct StaticLayout {
    pub rodata_base: u64,
    pub rodata_size: usize,
    pub data_base: u64,
    pub data_size: usize,
    pub bss_base: u64,
    pub bss_size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StaticSymbolKind {
    SectionData {
        section: SectionKind,
        address: u64,
        size: usize,
    },
    Constant(i64),
}

#[derive(Clone, Debug)]
pub struct StaticSymbol {
    pub name: String,
    pub kind: StaticSymbolKind,
}

impl StaticSymbol {
    pub fn numeric_value(&self) -> i64 {
        match self.kind {
            StaticSymbolKind::SectionData { address, .. } => address as i64,
            StaticSymbolKind::Constant(v) => v,
        }
    }
}

/// Action resulting from parsing a single REPL line for NASM directives.
#[derive(Debug, PartialEq, Eq)]
pub enum DirectiveOutcome {
    /// Not a NASM section/data/equ directive; treat as normal assembly instruction.
    NotDirective,
    /// Switched active section (`section .rdata`, `section .bss`, etc.).
    SectionChanged(SectionKind),
    /// Defined an `equ` constant (`msg_len equ $ - msg`).
    DefinedConst { name: String, value: i64 },
    /// Allocated initialized bytes in `.rodata` or `.data`.
    AllocatedData {
        section: SectionKind,
        name: Option<String>,
        address: u64,
        bytes: Vec<u8>,
    },
    /// Reserved zero-initialized bytes in `.bss`.
    ReservedBss {
        name: Option<String>,
        address: u64,
        size: usize,
    },
}

#[derive(Clone, Debug)]
pub struct StaticManager {
    layout: StaticLayout,
    active_section: SectionKind,
    rodata_cursor: usize,
    data_cursor: usize,
    bss_cursor: usize,
    last_data_section: SectionKind,
    symbols: Vec<StaticSymbol>,
    symbol_index: HashMap<String, usize>,
}

impl StaticManager {
    pub fn new(layout: StaticLayout) -> Self {
        let mut mgr = Self {
            layout,
            active_section: SectionKind::Text,
            rodata_cursor: 0,
            data_cursor: 0,
            bss_cursor: 0,
            last_data_section: SectionKind::Rodata,
            symbols: Vec::new(),
            symbol_index: HashMap::new(),
        };
        // Pre-define NULL = 0 (NASM has no built-in NULL or stringz directive).
        mgr.define_symbol("NULL".to_string(), StaticSymbolKind::Constant(0));
        mgr
    }

    pub fn layout(&self) -> StaticLayout {
        self.layout
    }

    pub fn active_section(&self) -> SectionKind {
        self.active_section
    }

    pub fn set_active_section(&mut self, sec: SectionKind) {
        self.active_section = sec;
        if sec != SectionKind::Text {
            self.last_data_section = sec;
        }
    }

    pub fn symbols(&self) -> &[StaticSymbol] {
        &self.symbols
    }

    pub fn data_used(&self) -> usize {
        self.data_cursor
    }

    pub fn bss_used(&self) -> usize {
        self.bss_cursor
    }

    pub fn lookup_symbol_u64(&self, name: &str) -> Option<u64> {
        self.symbol_index
            .get(name)
            .map(|&idx| match self.symbols[idx].kind {
                StaticSymbolKind::SectionData { address, .. } => address,
                StaticSymbolKind::Constant(v) => v as u64,
            })
    }

    pub fn define_text_label(&mut self, name: String, address: u64, size: usize) {
        self.define_symbol(
            name,
            StaticSymbolKind::SectionData {
                section: SectionKind::Text,
                address,
                size,
            },
        );
    }

    fn current_cursor_address(&self) -> u64 {
        let sec = match self.active_section {
            SectionKind::Text => self.last_data_section,
            other => other,
        };
        match sec {
            SectionKind::Rodata => self.layout.rodata_base + self.rodata_cursor as u64,
            SectionKind::Data => self.layout.data_base + self.data_cursor as u64,
            SectionKind::Bss => self.layout.bss_base + self.bss_cursor as u64,
            SectionKind::Text => self.layout.rodata_base + self.rodata_cursor as u64,
        }
    }

    fn define_symbol(&mut self, name: String, kind: StaticSymbolKind) {
        if let Some(&idx) = self.symbol_index.get(&name) {
            self.symbols[idx].kind = kind;
        } else {
            let idx = self.symbols.len();
            self.symbol_index.insert(name.clone(), idx);
            self.symbols.push(StaticSymbol { name, kind });
        }
    }

    fn lookup_value(&self, name: &str) -> Option<i64> {
        self.symbol_index
            .get(name)
            .map(|&idx| self.symbols[idx].numeric_value())
    }

    /// Try to parse and apply a NASM directive (`section`, `equ`, `db/dw/dd/dq`, `resb/resw/resd/resq`).
    /// Returns `Ok(DirectiveOutcome::NotDirective)` if the line is an ordinary instruction.
    pub fn try_apply_directive(&mut self, raw_line: &str) -> Result<DirectiveOutcome, String> {
        let line = strip_nasm_comment(raw_line).trim();
        if line.is_empty() {
            return Ok(DirectiveOutcome::NotDirective);
        }

        // 1. `section .rodata` / `section .rdata` / `section .data` / `section .bss` / `section .text`
        if let Some(sec) = parse_section_directive(line)? {
            self.active_section = sec;
            if sec != SectionKind::Text {
                self.last_data_section = sec;
            }
            return Ok(DirectiveOutcome::SectionChanged(sec));
        }

        // Tokenize leading label / directive keyword cleanly.
        let (label, rest) = split_optional_label_and_directive(line);
        let (keyword, operands) = split_first_word(rest);
        let kw_lower = keyword.to_ascii_lowercase();

        // 2. `name equ expr`
        if kw_lower == "equ" {
            let name = label.ok_or_else(|| "equ requires a symbol name".to_string())?;
            let expr_str = operands.trim();
            if expr_str.is_empty() {
                return Err("equ requires an expression".to_string());
            }
            let val = self.eval_expr(expr_str)?;
            self.define_symbol(name.clone(), StaticSymbolKind::Constant(val));
            return Ok(DirectiveOutcome::DefinedConst { name, value: val });
        }

        // 3. Optional `times <count>` prefix before db/dw/dd/dq
        let (repeat_count, kw_final, ops_final) = if kw_lower == "times" {
            let (count_expr, after_count) = split_times_prefix(operands)?;
            let count = self.eval_expr(count_expr)?;
            if count < 0 {
                return Err(format!("times count cannot be negative: {}", count));
            }
            let (k2, o2) = split_first_word(after_count);
            (count as usize, k2.to_ascii_lowercase(), o2)
        } else {
            (1usize, kw_lower, operands)
        };

        // 4. Initialized data directives: db / dw / dd / dq
        if let Some(elem_size) = data_directive_size(&kw_final) {
            let target_section = match self.active_section {
                SectionKind::Rodata | SectionKind::Data => self.active_section,
                SectionKind::Text => {
                    return Err(
                        "cannot define data/strings (db/dw/dd/dq) in .text; switch to section .rdata/.rodata or section .data"
                            .to_string(),
                    );
                }
                SectionKind::Bss => {
                    return Err(
                        "cannot use db/dw/dd/dq in .bss; switch to section .rdata/.data or use resb/resw/resd/resq"
                            .to_string(),
                    );
                }
            };

            let unit_bytes = self.parse_data_items(ops_final, elem_size)?;
            if unit_bytes.is_empty() && repeat_count > 0 {
                return Err(format!("{} requires at least one operand", kw_final));
            }
            let total_size = unit_bytes
                .len()
                .checked_mul(repeat_count)
                .ok_or_else(|| "static allocation size overflow".to_string())?;
            let mut bytes = Vec::with_capacity(total_size);
            for _ in 0..repeat_count {
                bytes.extend_from_slice(&unit_bytes);
            }

            let address = self.alloc_in_section(target_section, bytes.len(), elem_size)?;
            self.last_data_section = target_section;
            if let Some(ref sym_name) = label {
                self.define_symbol(
                    sym_name.clone(),
                    StaticSymbolKind::SectionData {
                        section: target_section,
                        address,
                        size: bytes.len(),
                    },
                );
            }
            return Ok(DirectiveOutcome::AllocatedData {
                section: target_section,
                name: label,
                address,
                bytes,
            });
        }

        // 5. Uninitialized .bss directives: resb / resw / resd / resq
        if let Some(elem_size) = res_directive_size(&kw_final) {
            if self.active_section != SectionKind::Bss {
                return Err(format!(
                    "cannot use resb/resw/resd/resq in {}; switch to section .bss",
                    self.active_section.label()
                ));
            }
            let count_expr = ops_final.trim();
            if count_expr.is_empty() {
                return Err(format!("{} requires an element count", kw_final));
            }
            let count = self.eval_expr(count_expr)?;
            if count <= 0 {
                return Err(format!(
                    "{} count must be positive, got {}",
                    kw_final, count
                ));
            }
            let total_size = (count as usize)
                .checked_mul(elem_size)
                .checked_mul_or_err(repeat_count)?;
            let address = self.alloc_in_section(SectionKind::Bss, total_size, elem_size)?;
            self.last_data_section = SectionKind::Bss;
            if let Some(ref sym_name) = label {
                self.define_symbol(
                    sym_name.clone(),
                    StaticSymbolKind::SectionData {
                        section: SectionKind::Bss,
                        address,
                        size: total_size,
                    },
                );
            }
            return Ok(DirectiveOutcome::ReservedBss {
                name: label,
                address,
                size: total_size,
            });
        }

        Ok(DirectiveOutcome::NotDirective)
    }

    /// Resolve static labels, `equ` constants (including `NULL`), and NASM `[rel sym]`
    /// inside an assembly line before passing it to Keystone.
    pub fn resolve_symbols_in_asm(&self, asm_line: &str) -> String {
        self.resolve_symbols_in_asm_skip(asm_line, &HashSet::new())
    }

    /// Resolve static symbols while leaving any locally defined labels untouched so
    /// Keystone can resolve intra-block jumps/calls natively.
    pub fn resolve_symbols_in_asm_skip(
        &self,
        asm_line: &str,
        skip_labels: &HashSet<String>,
    ) -> String {
        let mut out = String::with_capacity(asm_line.len());
        let mut chars = asm_line.char_indices().peekable();
        let mut in_quote: Option<char> = None;
        let mut bracket_depth: usize = 0;

        while let Some((start, ch)) = chars.next() {
            if let Some(q) = in_quote {
                out.push(ch);
                if ch == '\\' && q == '`' {
                    if let Some((_, esc)) = chars.next() {
                        out.push(esc);
                    }
                } else if ch == q {
                    in_quote = None;
                }
                continue;
            }
            if ch == '"' || ch == '\'' || ch == '`' {
                in_quote = Some(ch);
                out.push(ch);
                continue;
            }
            if ch == '[' {
                bracket_depth += 1;
                out.push(ch);
                continue;
            }
            if ch == ']' {
                bracket_depth = bracket_depth.saturating_sub(1);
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
                let ident = &asm_line[start..end];
                // Do not replace a label definition itself (`foo:`).
                if matches!(chars.peek(), Some(&(_, ':'))) {
                    out.push_str(ident);
                    continue;
                }
                // Strip NASM `rel` keyword inside `[rel sym]` so Keystone encodes
                // RIP-relative addressing from the resolved target address.
                if bracket_depth > 0 && ident.eq_ignore_ascii_case("rel") {
                    while let Some(&(_, ws)) = chars.peek() {
                        if ws.is_ascii_whitespace() {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
                if !skip_labels.contains(ident)
                    && let Some(val) = self.lookup_value(ident)
                {
                    if val < 0 {
                        out.push_str(&format!("-0x{:x}", val.unsigned_abs()));
                    } else {
                        out.push_str(&format!("0x{:x}", val as u64));
                    }
                } else {
                    out.push_str(ident);
                }
            } else {
                out.push(ch);
            }
        }

        out
    }

    fn alloc_in_section(
        &mut self,
        section: SectionKind,
        size: usize,
        align: usize,
    ) -> Result<u64, String> {
        let align = align.max(1);
        let (base, cap, cursor) = match section {
            SectionKind::Rodata => (
                self.layout.rodata_base,
                self.layout.rodata_size,
                &mut self.rodata_cursor,
            ),
            SectionKind::Data => (
                self.layout.data_base,
                self.layout.data_size,
                &mut self.data_cursor,
            ),
            SectionKind::Bss => (
                self.layout.bss_base,
                self.layout.bss_size,
                &mut self.bss_cursor,
            ),
            SectionKind::Text => return Err("cannot allocate static data in .text".to_string()),
        };

        let aligned_off = (*cursor + (align - 1)) & !(align - 1);
        let new_cursor = aligned_off
            .checked_add(size)
            .ok_or_else(|| "section offset overflow".to_string())?;
        if new_cursor > cap {
            return Err(format!(
                "section {} out of space (requested {} bytes, {} remaining)",
                section.label(),
                size,
                cap.saturating_sub(aligned_off)
            ));
        }
        *cursor = new_cursor;
        Ok(base + aligned_off as u64)
    }

    fn parse_data_items(&self, operands: &str, elem_size: usize) -> Result<Vec<u8>, String> {
        let items = split_comma_items(operands)?;
        let mut out = Vec::new();
        for item in items {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            // Wide / UTF-16 / UTF-32 NASM conversion functions:
            // __utf16__(...), __utf16le__(...), __utf16be__(...),
            // __utf32__(...), __utf32le__(...), __utf32be__(...)
            if let Some(encoded) = parse_utf_function(item)? {
                out.extend_from_slice(&encoded);
                continue;
            }
            // String literal: "...", '...', or `...`
            if is_quoted_literal(item) {
                let s = parse_string_literal(item)?;
                let raw = s.as_bytes();
                out.extend_from_slice(raw);
                // Match NASM: dw/dd/dq pads string literals to a multiple of elem_size.
                if elem_size > 1 {
                    let rem = raw.len() % elem_size;
                    if rem != 0 {
                        out.resize(out.len() + (elem_size - rem), 0);
                    }
                }
                continue;
            }
            // Integer expression
            let val = self.eval_expr(item)?;
            match elem_size {
                1 => out.push(val as u8),
                2 => out.extend_from_slice(&(val as u16).to_le_bytes()),
                4 => out.extend_from_slice(&(val as u32).to_le_bytes()),
                8 => out.extend_from_slice(&(val as u64).to_le_bytes()),
                _ => unreachable!(),
            }
        }
        Ok(out)
    }

    fn eval_expr(&self, expr: &str) -> Result<i64, String> {
        let tokens = tokenize_expr(expr)?;
        let mut parser = ExprParser {
            tokens: &tokens,
            pos: 0,
            mgr: self,
        };
        let val = parser.parse_add_sub()?;
        if parser.pos != parser.tokens.len() {
            return Err(format!("unexpected token in expression: '{}'", expr));
        }
        Ok(val)
    }
}

trait CheckedMulExt {
    fn checked_mul_or_err(self, rhs: usize) -> Result<usize, String>;
}

impl CheckedMulExt for Option<usize> {
    fn checked_mul_or_err(self, rhs: usize) -> Result<usize, String> {
        self.and_then(|v| v.checked_mul(rhs))
            .ok_or_else(|| "static allocation size overflow".to_string())
    }
}

fn data_directive_size(kw: &str) -> Option<usize> {
    match kw {
        "db" => Some(1),
        "dw" => Some(2),
        "dd" => Some(4),
        "dq" => Some(8),
        _ => None,
    }
}

fn res_directive_size(kw: &str) -> Option<usize> {
    match kw {
        "resb" => Some(1),
        "resw" => Some(2),
        "resd" => Some(4),
        "resq" => Some(8),
        _ => None,
    }
}

fn parse_section_directive(line: &str) -> Result<Option<SectionKind>, String> {
    let (kw, rest) = split_first_word(line);
    if !kw.eq_ignore_ascii_case("section") && !kw.eq_ignore_ascii_case("segment") {
        return Ok(None);
    }
    let name = rest.split_whitespace().next().unwrap_or("");
    match name.to_ascii_lowercase().as_str() {
        ".text" | "text" => Ok(Some(SectionKind::Text)),
        ".rodata" | ".rdata" | "rodata" | "rdata" => Ok(Some(SectionKind::Rodata)),
        ".data" | "data" => Ok(Some(SectionKind::Data)),
        ".bss" | "bss" => Ok(Some(SectionKind::Bss)),
        "" => Err(
            "section directive requires a section name (.text, .rodata/.rdata, .data, .bss)"
                .to_string(),
        ),
        other => Err(format!(
            "unsupported section '{}'; supported: .text, .rodata, .rdata, .data, .bss",
            other
        )),
    }
}

fn strip_nasm_comment(line: &str) -> &str {
    let mut in_quote: Option<char> = None;
    let mut chars = line.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if let Some(q) = in_quote {
            if ch == '\\' && q == '`' {
                let _ = chars.next();
            } else if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' || ch == '`' {
            in_quote = Some(ch);
        } else if ch == ';' {
            return &line[..idx];
        }
    }
    line
}

fn split_first_word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(|c: char| c.is_whitespace()) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn is_directive_keyword(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "db" | "dw" | "dd" | "dq" | "resb" | "resw" | "resd" | "resq" | "equ" | "times"
    )
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '.')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

fn split_optional_label_and_directive(line: &str) -> (Option<String>, &str) {
    let (first, rest) = split_first_word(line);
    if is_directive_keyword(first) {
        return (None, line);
    }
    let clean_label = first.strip_suffix(':').unwrap_or(first);
    let (second, _) = split_first_word(rest);
    if is_valid_ident(clean_label) && is_directive_keyword(second) {
        (Some(clean_label.to_string()), rest)
    } else {
        (None, line)
    }
}

fn split_times_prefix(operands: &str) -> Result<(&str, &str), String> {
    // Find the first directive keyword (`db`/`dw`/`dd`/`dq`/`res*`) after `times <expr>`.
    let mut idx = 0usize;
    let bytes = operands.as_bytes();
    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let word_start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let word = &operands[word_start..idx];
        if word_start > 0 && is_directive_keyword(word) {
            return Ok((operands[..word_start].trim(), &operands[word_start..]));
        }
    }
    Err("times requires a count followed by db/dw/dd/dq/res*".to_string())
}

fn split_comma_items(s: &str) -> Result<Vec<&str>, String> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_quote: Option<char> = None;
    let mut paren_depth: usize = 0;
    let mut chars = s.char_indices();

    while let Some((idx, ch)) = chars.next() {
        if let Some(q) = in_quote {
            if ch == '\\' && q == '`' {
                let _ = chars.next();
            } else if ch == q {
                in_quote = None;
            }
        } else {
            match ch {
                '"' | '\'' | '`' => in_quote = Some(ch),
                '(' => paren_depth += 1,
                ')' => paren_depth = paren_depth.saturating_sub(1),
                ',' if paren_depth == 0 => {
                    items.push(&s[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    if in_quote.is_some() {
        return Err("unterminated string literal".to_string());
    }
    if paren_depth != 0 {
        return Err("unmatched '(' in data operand".to_string());
    }
    items.push(&s[start..]);
    Ok(items)
}

fn is_quoted_literal(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && ((b[0] == b'"' && b[b.len() - 1] == b'"')
            || (b[0] == b'\'' && b[b.len() - 1] == b'\'')
            || (b[0] == b'`' && b[b.len() - 1] == b'`'))
}

fn parse_string_literal(s: &str) -> Result<String, String> {
    if !is_quoted_literal(s) {
        return Err(format!("expected quoted string literal, got '{}'", s));
    }
    let quote = s.as_bytes()[0] as char;
    let inner = &s[1..s.len() - 1];
    if quote != '`' {
        // NASM "..." and '...' strings do not interpret backslash escapes.
        return Ok(inner.to_string());
    }
    unescape_nasm_backtick(inner)
}

fn unescape_nasm_backtick(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err("trailing backslash in backtick string".to_string());
        };
        match esc {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'v' => out.push('\x0b'),
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            '`' => out.push('`'),
            'x' => {
                let h1 = chars
                    .next()
                    .ok_or_else(|| "incomplete \\x escape".to_string())?;
                let h2 = chars
                    .next()
                    .ok_or_else(|| "incomplete \\x escape".to_string())?;
                let hex = format!("{}{}", h1, h2);
                let byte = u8::from_str_radix(&hex, 16)
                    .map_err(|_| format!("invalid \\x escape: \\x{}", hex))?;
                out.push(byte as char);
            }
            'u' | 'U' => {
                let digits = if esc == 'u' { 4 } else { 8 };
                let mut hex = String::with_capacity(digits);
                for _ in 0..digits {
                    hex.push(
                        chars
                            .next()
                            .ok_or_else(|| format!("incomplete \\{} escape", esc))?,
                    );
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("invalid \\{} escape: {}", esc, hex))?;
                let c = char::from_u32(code)
                    .ok_or_else(|| format!("invalid Unicode scalar U+{:X}", code))?;
                out.push(c);
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Ok(out)
}

fn parse_utf_function(item: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(open) = item.find('(') else {
        return Ok(None);
    };
    if !item.ends_with(')') {
        return Ok(None);
    }
    let func_name = item[..open].trim().to_ascii_lowercase();
    let arg = item[open + 1..item.len() - 1].trim();
    match func_name.as_str() {
        "__utf16__" | "__utf16le__" => {
            let s = parse_string_literal(arg)?;
            let mut bytes = Vec::with_capacity(s.len() * 2);
            for unit in s.encode_utf16() {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(Some(bytes))
        }
        "__utf16be__" => {
            let s = parse_string_literal(arg)?;
            let mut bytes = Vec::with_capacity(s.len() * 2);
            for unit in s.encode_utf16() {
                bytes.extend_from_slice(&unit.to_be_bytes());
            }
            Ok(Some(bytes))
        }
        "__utf32__" | "__utf32le__" => {
            let s = parse_string_literal(arg)?;
            let mut bytes = Vec::with_capacity(s.len() * 4);
            for ch in s.chars() {
                bytes.extend_from_slice(&(ch as u32).to_le_bytes());
            }
            Ok(Some(bytes))
        }
        "__utf32be__" => {
            let s = parse_string_literal(arg)?;
            let mut bytes = Vec::with_capacity(s.len() * 4);
            for ch in s.chars() {
                bytes.extend_from_slice(&(ch as u32).to_be_bytes());
            }
            Ok(Some(bytes))
        }
        _ => Ok(None),
    }
}

#[derive(Debug, Clone)]
enum ExprTok {
    Num(i64),
    Ident(String),
    Dollar,
    Plus,
    Minus,
    Star,
    Slash,
    LParen,
    RParen,
}

fn tokenize_expr(expr: &str) -> Result<Vec<ExprTok>, String> {
    let mut tokens = Vec::new();
    let mut chars = expr.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        match ch {
            '+' => tokens.push(ExprTok::Plus),
            '-' => tokens.push(ExprTok::Minus),
            '*' => tokens.push(ExprTok::Star),
            '/' => tokens.push(ExprTok::Slash),
            '(' => tokens.push(ExprTok::LParen),
            ')' => tokens.push(ExprTok::RParen),
            '$' => tokens.push(ExprTok::Dollar),
            '\'' => {
                // Single-char literal like 'A'
                let mut end = start + 1;
                let mut closed = false;
                for (i, c) in chars.by_ref() {
                    if c == '\'' {
                        end = i;
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated char literal in expression".to_string());
                }
                let inner = &expr[start + 1..end];
                let mut val = 0u64;
                for (i, b) in inner.as_bytes().iter().take(8).enumerate() {
                    val |= u64::from(*b) << (i * 8);
                }
                tokens.push(ExprTok::Num(val as i64));
            }
            c if c.is_ascii_digit() => {
                let mut end = start + c.len_utf8();
                while let Some(&(idx, nc)) = chars.peek() {
                    if nc.is_ascii_alphanumeric() || nc == '_' {
                        end = idx + nc.len_utf8();
                        chars.next();
                    } else {
                        break;
                    }
                }
                let raw = expr[start..end].replace('_', "");
                let num = parse_int_literal(&raw)?;
                tokens.push(ExprTok::Num(num));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut end = start + c.len_utf8();
                while let Some(&(idx, nc)) = chars.peek() {
                    if nc.is_ascii_alphanumeric() || nc == '_' {
                        end = idx + nc.len_utf8();
                        chars.next();
                    } else {
                        break;
                    }
                }
                tokens.push(ExprTok::Ident(expr[start..end].to_string()));
            }
            other => {
                return Err(format!(
                    "unexpected character '{}' in expression '{}'",
                    other, expr
                ));
            }
        }
    }
    Ok(tokens)
}

fn parse_int_literal(s: &str) -> Result<i64, String> {
    let lower = s.to_ascii_lowercase();
    let parsed = if let Some(hex) = lower.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)
    } else if let Some(bin) = lower.strip_prefix("0b") {
        u64::from_str_radix(bin, 2)
    } else if let Some(hex) = lower.strip_suffix('h') {
        u64::from_str_radix(hex, 16)
    } else if let Some(bin) = lower.strip_suffix('b') {
        u64::from_str_radix(bin, 2)
    } else {
        lower.parse::<u64>()
    };
    parsed
        .map(|v| v as i64)
        .map_err(|_| format!("invalid integer literal '{}'", s))
}

struct ExprParser<'a> {
    tokens: &'a [ExprTok],
    pos: usize,
    mgr: &'a StaticManager,
}

impl<'a> ExprParser<'a> {
    fn parse_add_sub(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_mul_div()?;
        while self.pos < self.tokens.len() {
            match self.tokens[self.pos] {
                ExprTok::Plus => {
                    self.pos += 1;
                    lhs = lhs.wrapping_add(self.parse_mul_div()?);
                }
                ExprTok::Minus => {
                    self.pos += 1;
                    lhs = lhs.wrapping_sub(self.parse_mul_div()?);
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul_div(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_unary()?;
        while self.pos < self.tokens.len() {
            match self.tokens[self.pos] {
                ExprTok::Star => {
                    self.pos += 1;
                    lhs = lhs.wrapping_mul(self.parse_unary()?);
                }
                ExprTok::Slash => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0 {
                        return Err("division by zero in expression".to_string());
                    }
                    lhs = lhs.wrapping_div(rhs);
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i64, String> {
        if self.pos < self.tokens.len() {
            match self.tokens[self.pos] {
                ExprTok::Plus => {
                    self.pos += 1;
                    return self.parse_unary();
                }
                ExprTok::Minus => {
                    self.pos += 1;
                    return Ok(self.parse_unary()?.wrapping_neg());
                }
                _ => {}
            }
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<i64, String> {
        if self.pos >= self.tokens.len() {
            return Err("unexpected end of expression".to_string());
        }
        match &self.tokens[self.pos] {
            ExprTok::Num(n) => {
                let v = *n;
                self.pos += 1;
                Ok(v)
            }
            ExprTok::Dollar => {
                self.pos += 1;
                Ok(self.mgr.current_cursor_address() as i64)
            }
            ExprTok::Ident(name) => {
                let name = name.clone();
                self.pos += 1;
                self.mgr
                    .lookup_value(&name)
                    .ok_or_else(|| format!("unknown symbol '{}' in expression", name))
            }
            ExprTok::LParen => {
                self.pos += 1;
                let v = self.parse_add_sub()?;
                if matches!(self.tokens.get(self.pos), Some(ExprTok::RParen)) {
                    self.pos += 1;
                    Ok(v)
                } else {
                    Err("missing closing ')' in expression".to_string())
                }
            }
            other => Err(format!("unexpected token {:?} in expression", other)),
        }
    }
}

/// Parse a `:stdin` REPL command into raw bytes to send to the child's stdin pipe.
///
/// - `:stdin` -> `b"\n"`
/// - `` :stdin `Hello\n\0` `` -> exact unescaped bytes (no implicit `\n`)
/// - `:stdin "Hello"` / `:stdin 'Hello'` -> exact literal bytes (no implicit `\n`)
/// - `:stdin Hello world` -> unescaped bytes with trailing `\n` appended unless already ending in `\n` or `\0`
pub fn parse_stdin_command(raw_line: &str) -> Option<Result<Vec<u8>, String>> {
    let trimmed = raw_line.trim();
    if trimmed == ":stdin" {
        return Some(Ok(b"\n".to_vec()));
    }
    let rest = trimmed.strip_prefix(":stdin")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let payload = rest.trim_start();
    if payload.is_empty() {
        return Some(Ok(b"\n".to_vec()));
    }
    if is_quoted_literal(payload) {
        return Some(parse_string_literal(payload).map(|s| s.into_bytes()));
    }
    Some(unescape_nasm_backtick(payload).map(|s| {
        let mut bytes = s.into_bytes();
        if !matches!(bytes.last(), Some(b'\n' | b'\0')) {
            bytes.push(b'\n');
        }
        bytes
    }))
}

/// Returns true if a line starts with a NASM data/reservation/equ directive (with optional label).
pub fn is_data_or_equ_directive(raw_line: &str) -> bool {
    let line = strip_nasm_comment(raw_line).trim();
    if line.is_empty() {
        return false;
    }
    let (_, rest) = split_optional_label_and_directive(line);
    let (keyword, _) = split_first_word(rest);
    is_directive_keyword(keyword)
}

/// Outcome of checking a raw line against an active non-`.text` indented section scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionLineAction {
    /// Stay in the current data section; process the line and auto-indent next line.
    Stay { next_indent: usize },
    /// Stay in flat (unindented) NASM mode for this data directive.
    StayFlat,
    /// Blank line exited the section scope -> return active section to `.text`.
    ExitToText,
    /// Dedent exited the section scope -> return active section to `.text` and process line in `.text`.
    ExitToTextAndReplay,
}

/// Tracks indentation scope for non-`.text` sections (`.rdata`/`.rodata`, `.data`, `.bss`).
/// Exiting the section's indentation (blank line or dedent) automatically returns to `.text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionScope {
    base_indent: usize,
    has_indented_body: bool,
    last_indent: usize,
}

impl SectionScope {
    pub fn start(raw_line: &str) -> (Self, usize) {
        let base_indent = measure_indent(raw_line);
        let next_indent = base_indent + 4;
        (
            Self {
                base_indent,
                has_indented_body: false,
                last_indent: next_indent,
            },
            next_indent,
        )
    }

    pub fn check_line(&mut self, raw_line: &str) -> SectionLineAction {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return SectionLineAction::ExitToText;
        }
        if trimmed.starts_with(';') {
            return SectionLineAction::Stay {
                next_indent: self.last_indent,
            };
        }
        let indent = measure_indent(raw_line);
        if indent > self.base_indent {
            self.has_indented_body = true;
            self.last_indent = indent;
            SectionLineAction::Stay {
                next_indent: indent,
            }
        } else if !self.has_indented_body && is_data_or_equ_directive(trimmed) {
            SectionLineAction::StayFlat
        } else {
            SectionLineAction::ExitToTextAndReplay
        }
    }
}

/// Measure leading indentation width in columns (`' '` = 1, `'\t'` = next multiple of 4).
pub fn measure_indent(raw_line: &str) -> usize {
    let mut cols = 0usize;
    for ch in raw_line.chars() {
        match ch {
            ' ' => cols += 1,
            '\t' => cols += 4 - (cols % 4),
            _ => break,
        }
    }
    cols
}

/// Outcome of feeding a raw line into an active Python-style indented `.text` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockLineAction {
    /// Indented line (or comment) accepted into the block; suggests auto-indent width for next line.
    Continue { next_indent: usize },
    /// Block completed cleanly via empty line or `:end`.
    Finish(Vec<String>),
    /// Block completed via dedent (`indent <= base_indent`); flush the block, then replay this line.
    FinishAndReplay(Vec<String>),
    /// Strict Python indentation error (e.g. missing indented body after `label:`).
    IndentationError(String),
}

/// Tracks a Python-style strict-indented multi-line `.text` block (`label:` or trailing `\`).
#[derive(Debug, Clone)]
pub struct PendingBlock {
    header: String,
    base_indent: usize,
    last_indent: usize,
    lines: Vec<String>,
    has_body: bool,
}

impl PendingBlock {
    /// Start a new multi-line block from a header line (`starts_multiline_block(raw_line)` must be true).
    /// Returns the active block and the suggested auto-indent width for the first body line.
    pub fn start(raw_line: &str) -> (Self, usize) {
        let base_indent = measure_indent(raw_line);
        let header = raw_line.trim().to_string();
        let next_indent = base_indent + 4;
        (
            Self {
                header: header.clone(),
                base_indent,
                last_indent: next_indent,
                lines: vec![header],
                has_body: false,
            },
            next_indent,
        )
    }

    /// Feed a raw (untrimmed) line into the pending block following strict Python indentation rules.
    pub fn feed_line(&mut self, raw_line: &str) -> BlockLineAction {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed == ":end" {
            if self.has_body {
                return BlockLineAction::Finish(std::mem::take(&mut self.lines));
            }
            return BlockLineAction::IndentationError(format!(
                "expected an indented block after '{}'",
                self.header
            ));
        }

        // Comment-only lines are ignored by indentation tracking (just like Python).
        if trimmed.starts_with(';') {
            return BlockLineAction::Continue {
                next_indent: self.last_indent,
            };
        }

        let indent = measure_indent(raw_line);
        if indent > self.base_indent {
            self.lines.push(trimmed.to_string());
            self.has_body = true;
            let next_indent = if trimmed.ends_with(':') {
                indent + 4
            } else {
                indent
            };
            self.last_indent = next_indent;
            BlockLineAction::Continue { next_indent }
        } else if self.has_body {
            BlockLineAction::FinishAndReplay(std::mem::take(&mut self.lines))
        } else {
            BlockLineAction::IndentationError(format!(
                "expected an indented block after '{}'",
                self.header
            ))
        }
    }

    /// Finalize the block on EOF (e.g. piped `.asm` file without trailing blank line).
    pub fn finish_eof(self) -> Result<Vec<String>, String> {
        if self.has_body {
            Ok(self.lines)
        } else {
            Err(format!(
                "expected an indented block after '{}'",
                self.header
            ))
        }
    }
}

/// Returns true when a `.text` line opens a Python-style `...` multi-line block:
/// either a label ending with `:` (`loop_start:`, `add_two:`) or an explicit trailing `\`.
pub fn starts_multiline_block(raw_line: &str) -> bool {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.ends_with('\\') {
        return true;
    }
    // Check standalone label (`foo:`) without trailing instructions on the same line.
    if let Some(label) = trimmed.strip_suffix(':') {
        return is_valid_ident(label.trim());
    }
    false
}

/// Extract the leading label name of a multi-line `.text` block, if any.
pub fn leading_label_name(lines: &[String]) -> Option<String> {
    for raw in lines {
        let trimmed = raw.trim().trim_end_matches('\\').trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(colon) = trimmed.find(':') {
            let candidate = trimmed[..colon].trim();
            if is_valid_ident(candidate) {
                return Some(candidate.to_string());
            }
        }
        return None;
    }
    None
}

/// Collect all label definitions (`ident:`) present in a `.text` assembly source.
pub fn collect_defined_labels(source: &str) -> HashSet<String> {
    let mut labels = HashSet::new();
    for part in source.split(['\n', ';']) {
        let mut s = part.trim();
        while let Some(colon) = s.find(':') {
            let candidate = s[..colon].trim();
            if is_valid_ident(candidate) {
                labels.insert(candidate.to_string());
                s = s[colon + 1..].trim_start();
            } else {
                break;
            }
        }
    }
    labels
}

/// Returns true if the assembly source contains any non-label instruction content.
pub fn has_instruction_content(asm_src: &str) -> bool {
    for part in asm_src.split(['\n', ';']) {
        let mut s = part.trim();
        if s.is_empty() {
            continue;
        }
        while let Some(colon) = s.find(':') {
            let candidate = s[..colon].trim();
            if is_valid_ident(candidate) {
                s = s[colon + 1..].trim_start();
            } else {
                break;
            }
        }
        if !s.is_empty() {
            return true;
        }
    }
    false
}

/// Returns true if the last statement in a `.text` block is a return instruction (`ret`/`retq`/`retn`).
pub fn block_ends_with_ret(lines: &[String]) -> bool {
    for raw in lines.iter().rev() {
        let cleaned = raw.trim().trim_end_matches('\\').trim();
        if cleaned.is_empty() {
            continue;
        }
        for stmt in cleaned.split(';').rev() {
            let mut s = stmt.trim();
            while let Some(colon) = s.find(':') {
                let candidate = s[..colon].trim();
                if is_valid_ident(candidate) {
                    s = s[colon + 1..].trim_start();
                } else {
                    break;
                }
            }
            if s.is_empty() {
                continue;
            }
            let mnemonic = s
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            return matches!(mnemonic.as_str(), "ret" | "retq" | "retn");
        }
    }
    false
}

/// Join collected lines of a multi-line `.text` block into Keystone assembly source.
pub fn join_block_lines(lines: &[String]) -> String {
    lines
        .iter()
        .map(|l| l.trim().trim_end_matches('\\').trim())
        .filter(|l| !l.is_empty() && !l.starts_with(';'))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_layout() -> StaticLayout {
        StaticLayout {
            rodata_base: 0x2000_0000,
            rodata_size: 0x10000,
            data_base: 0x2001_0000,
            data_size: 0x10000,
            bss_base: 0x2002_0000,
            bss_size: 0x10000,
        }
    }

    #[test]
    fn test_nasm_rodata_backtick_equ_and_null() {
        let mut mgr = StaticManager::new(test_layout());
        assert_eq!(
            mgr.try_apply_directive("section .rdata").unwrap(),
            DirectiveOutcome::SectionChanged(SectionKind::Rodata)
        );
        // Backtick string with explicit \n and \0 (no implicit NUL)
        let out = mgr
            .try_apply_directive(r#"msg db `Hello, world!\n\0` ; comment"#)
            .unwrap();
        assert_eq!(
            out,
            DirectiveOutcome::AllocatedData {
                section: SectionKind::Rodata,
                name: Some("msg".to_string()),
                address: 0x2000_0000,
                bytes: b"Hello, world!\n\0".to_vec(),
            }
        );

        let eq = mgr.try_apply_directive("msg_len equ $ - msg").unwrap();
        assert_eq!(
            eq,
            DirectiveOutcome::DefinedConst {
                name: "msg_len".to_string(),
                value: 15,
            }
        );

        // Comma-separated string + 10 + NULL (no implicit NUL unless written)
        let out2 = mgr
            .try_apply_directive(r#"plain db "AB", 10, NULL"#)
            .unwrap();
        assert_eq!(
            out2,
            DirectiveOutcome::AllocatedData {
                section: SectionKind::Rodata,
                name: Some("plain".to_string()),
                address: 0x2000_000f,
                bytes: b"AB\n\0".to_vec(),
            }
        );
    }

    #[test]
    fn test_nasm_wide_char_utf16_and_utf32() {
        let mut mgr = StaticManager::new(test_layout());
        mgr.try_apply_directive("section .rdata").unwrap();

        let w = mgr
            .try_apply_directive(r#"wmsg dw __utf16__(`Hi!\n\0`)"#)
            .unwrap();
        let expected: Vec<u8> = "Hi!\n\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(
            w,
            DirectiveOutcome::AllocatedData {
                section: SectionKind::Rodata,
                name: Some("wmsg".to_string()),
                address: 0x2000_0000,
                bytes: expected,
            }
        );

        let w2 = mgr
            .try_apply_directive(r#"wmsg2 dw __utf16__("AB"), NULL"#)
            .unwrap();
        assert_eq!(
            w2,
            DirectiveOutcome::AllocatedData {
                section: SectionKind::Rodata,
                name: Some("wmsg2".to_string()),
                address: 0x2000_000a,
                bytes: vec![b'A', 0, b'B', 0, 0, 0],
            }
        );

        let w32 = mgr
            .try_apply_directive(r#"u32 dd __utf32__("A"), 0"#)
            .unwrap();
        assert_eq!(
            w32,
            DirectiveOutcome::AllocatedData {
                section: SectionKind::Rodata,
                name: Some("u32".to_string()),
                address: 0x2000_0010,
                bytes: vec![b'A', 0, 0, 0, 0, 0, 0, 0],
            }
        );
    }

    #[test]
    fn test_nasm_bss_times_and_symbol_resolution() {
        let mut mgr = StaticManager::new(test_layout());
        mgr.try_apply_directive("section .bss").unwrap();
        let bss = mgr.try_apply_directive("written resq 1").unwrap();
        assert_eq!(
            bss,
            DirectiveOutcome::ReservedBss {
                name: Some("written".to_string()),
                address: 0x2002_0000,
                size: 8,
            }
        );

        mgr.try_apply_directive("section .data").unwrap();
        let pad = mgr.try_apply_directive("zeros times 4 dd 0x11").unwrap();
        assert_eq!(
            pad,
            DirectiveOutcome::AllocatedData {
                section: SectionKind::Data,
                name: Some("zeros".to_string()),
                address: 0x2001_0000,
                bytes: vec![0x11, 0, 0, 0, 0x11, 0, 0, 0, 0x11, 0, 0, 0, 0x11, 0, 0, 0],
            }
        );

        mgr.try_apply_directive("STD_OUT equ -11").unwrap();
        mgr.try_apply_directive("section .text").unwrap();

        assert_eq!(
            mgr.resolve_symbols_in_asm("lea rdx, [rel zeros]"),
            "lea rdx, [0x20010000]"
        );
        assert_eq!(
            mgr.resolve_symbols_in_asm("mov ecx, STD_OUT; mov r9, written; mov [rsp+32], NULL"),
            "mov ecx, -0xb; mov r9, 0x20020000; mov [rsp+32], 0x0"
        );
    }

    #[test]
    fn test_multiline_block_helpers() {
        assert!(starts_multiline_block("loop_start:"));
        assert!(starts_multiline_block("cmp rax, 0 \\"));
        assert!(!starts_multiline_block("mov rax, 1"));
        assert!(!starts_multiline_block("loop_start: add rax, 1"));

        let func = vec![
            "add_two:".to_string(),
            "add rax, 2".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(leading_label_name(&func).as_deref(), Some("add_two"));
        assert!(block_ends_with_ret(&func));

        let lp = vec![
            "loop_start:".to_string(),
            "add rax, rcx".to_string(),
            "dec rcx".to_string(),
            "jnz loop_start".to_string(),
        ];
        assert_eq!(leading_label_name(&lp).as_deref(), Some("loop_start"));
        assert!(!block_ends_with_ret(&lp));

        let src = join_block_lines(&lp);
        assert!(collect_defined_labels(&src).contains("loop_start"));
    }

    #[test]
    fn test_strict_python_pending_block_indentation() {
        assert_eq!(measure_indent("mov rax, 1"), 0);
        assert_eq!(measure_indent("    mov rax, 1"), 4);
        assert_eq!(measure_indent("\tmov rax, 1"), 4);
        assert_eq!(measure_indent("  \tmov rax, 1"), 4);

        // 1. Valid indented function ended by empty line
        let (mut blk, next) = PendingBlock::start("add_two:");
        assert_eq!(next, 4);
        assert_eq!(
            blk.feed_line("    ; comment inside block"),
            BlockLineAction::Continue { next_indent: 4 }
        );
        assert_eq!(
            blk.feed_line("    add rax, 2"),
            BlockLineAction::Continue { next_indent: 4 }
        );
        assert_eq!(
            blk.feed_line("    ret"),
            BlockLineAction::Continue { next_indent: 4 }
        );
        assert_eq!(
            blk.feed_line("    "),
            BlockLineAction::Finish(vec![
                "add_two:".to_string(),
                "add rax, 2".to_string(),
                "ret".to_string(),
            ])
        );

        // 2. Dedent directly ends block and replays the dedented line
        let (mut blk, _) = PendingBlock::start("loop_start:");
        assert_eq!(
            blk.feed_line("    add rax, rcx"),
            BlockLineAction::Continue { next_indent: 4 }
        );
        assert_eq!(
            blk.feed_line("    dec rcx"),
            BlockLineAction::Continue { next_indent: 4 }
        );
        assert_eq!(
            blk.feed_line("    jnz loop_start"),
            BlockLineAction::Continue { next_indent: 4 }
        );
        assert_eq!(
            blk.feed_line("mov rbx, rax"),
            BlockLineAction::FinishAndReplay(vec![
                "loop_start:".to_string(),
                "add rax, rcx".to_string(),
                "dec rcx".to_string(),
                "jnz loop_start".to_string(),
            ])
        );

        // 3. Unindented first body line -> IndentationError
        let (mut blk, _) = PendingBlock::start("bad_fn:");
        assert!(matches!(
            blk.feed_line("add rax, 2"),
            BlockLineAction::IndentationError(_)
        ));

        // 4. Empty line right after header -> IndentationError
        let (mut blk, _) = PendingBlock::start("empty_fn:");
        assert!(matches!(
            blk.feed_line(""),
            BlockLineAction::IndentationError(_)
        ));

        // 5. EOF right after header -> Err; EOF with body -> Ok
        let (blk_empty, _) = PendingBlock::start("eof_empty:");
        assert!(blk_empty.finish_eof().is_err());

        let (mut blk_ok, _) = PendingBlock::start("    indented_fn:");
        assert_eq!(
            blk_ok.feed_line("        ret"),
            BlockLineAction::Continue { next_indent: 8 }
        );
        assert!(blk_ok.finish_eof().is_ok());

        // 6. Nested label inside block increases suggested auto-indent by 4
        let (mut blk_nested, _) = PendingBlock::start("cmp rax, 15 \\");
        assert_eq!(
            blk_nested.feed_line("    is_fifteen:"),
            BlockLineAction::Continue { next_indent: 8 }
        );
        assert_eq!(
            blk_nested.feed_line("        mov rbx, 99"),
            BlockLineAction::Continue { next_indent: 8 }
        );
    }

    #[test]
    fn test_section_scope_exits_to_text_and_stdin_parser() {
        // Section scope: indented directives stay, dedent exits to .text
        let (mut sec, next) = SectionScope::start("section .rdata");
        assert_eq!(next, 4);
        assert_eq!(
            sec.check_line("    msg db `Hi\\n\\0`"),
            SectionLineAction::Stay { next_indent: 4 }
        );
        assert_eq!(
            sec.check_line("    ; comment inside section"),
            SectionLineAction::Stay { next_indent: 4 }
        );
        assert_eq!(
            sec.check_line("add_two:"),
            SectionLineAction::ExitToTextAndReplay
        );

        // Blank line also exits to .text
        let (mut sec2, _) = SectionScope::start("section .bss");
        assert_eq!(
            sec2.check_line("    buf resb 64"),
            SectionLineAction::Stay { next_indent: 4 }
        );
        assert_eq!(sec2.check_line("    "), SectionLineAction::ExitToText);

        // Flat unindented directive right after section stays flat; instruction exits to .text
        let (mut sec3, _) = SectionScope::start("section .data");
        assert_eq!(sec3.check_line("x dd 42"), SectionLineAction::StayFlat);
        assert_eq!(
            sec3.check_line("mov rax, 1"),
            SectionLineAction::ExitToTextAndReplay
        );

        // `:stdin` command parsing
        assert_eq!(parse_stdin_command(":stdin").unwrap().unwrap(), b"\n");
        assert_eq!(
            parse_stdin_command(":stdin Halo dunia!").unwrap().unwrap(),
            b"Halo dunia!\n"
        );
        assert_eq!(
            parse_stdin_command(r":stdin Halo\n").unwrap().unwrap(),
            b"Halo\n"
        );
        assert_eq!(
            parse_stdin_command(r":stdin `AB\x00`").unwrap().unwrap(),
            b"AB\0"
        );
        assert_eq!(
            parse_stdin_command(r#":stdin "raw""#).unwrap().unwrap(),
            b"raw"
        );
        assert!(parse_stdin_command(":statics").is_none());
    }

    #[test]
    fn test_strict_section_directive_permissions() {
        let mut mgr = StaticManager::new(test_layout());
        // Starts in .text: db/dw/dd/dq and res* must error; equ is allowed.
        assert_eq!(mgr.active_section(), SectionKind::Text);
        assert!(mgr.try_apply_directive(r#"msg db `Hello\n\0`"#).is_err());
        assert!(mgr.try_apply_directive("buf resb 16").is_err());
        assert!(mgr.try_apply_directive("CONST equ 42").is_ok());

        // .rdata / .rodata (R-only): db allowed, res* rejected
        mgr.try_apply_directive("section .rdata").unwrap();
        assert!(mgr.try_apply_directive(r#"s db "RO", 0"#).is_ok());
        assert!(mgr.try_apply_directive("bad resb 8").is_err());

        // .data (RW initialized): db allowed, res* rejected
        mgr.try_apply_directive("section .data").unwrap();
        assert!(mgr.try_apply_directive("v dd 123").is_ok());
        assert!(mgr.try_apply_directive("bad resd 1").is_err());

        // .bss (RW zeroed): res* allowed, db rejected
        mgr.try_apply_directive("section .bss").unwrap();
        assert!(mgr.try_apply_directive("z resq 2").is_ok());
        assert!(mgr.try_apply_directive("bad db 1").is_err());
    }

    #[test]
    fn test_has_instruction_content() {
        assert!(!has_instruction_content("loop:"));
        assert!(!has_instruction_content("a: b:"));
        assert!(!has_instruction_content("  \n ; \n"));
        assert!(has_instruction_content("mov rax, 1"));
        assert!(has_instruction_content("loop: add rax, 1"));
    }
}
