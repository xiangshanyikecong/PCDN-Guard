use std::fmt::Write as _;

pub fn human_bytes(mut b: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut u = 0;
    while b >= 1024.0 && u + 1 < UNITS.len() {
        b /= 1024.0;
        u += 1;
    }
    let mut s = String::new();
    if u == 0 {
        write!(&mut s, "{b:.0} {}", UNITS[u]).unwrap();
    } else if b >= 100.0 {
        write!(&mut s, "{b:.0} {}", UNITS[u]).unwrap();
    } else {
        write!(&mut s, "{b:.1} {}", UNITS[u]).unwrap();
    }
    s
}

pub fn human_rate(bytes_per_sec: f64) -> String {
    let mut s = human_bytes(bytes_per_sec);
    s.push_str("/s");
    s
}

pub fn human_mbps(bytes_per_sec: f64) -> String {
    format!("{:.1} Mbps", bytes_per_sec * 8.0 / 1e6)
}

/// Columns a character takes in a console: the East Asian Wide and Fullwidth ranges are two, and
/// everything else — including the Ambiguous range, which a Chinese `conhost` renders wide — is
/// one. Adapter aliases ("以太网"), folder names under `C:\用户\…` and the localized labels this
/// crate prints all land here, and a char count would put every following column out by one.
pub fn char_cols(c: char) -> usize {
    let u = c as u32;
    let wide = matches!(u,
        0x1100..=0x115F
        | 0x2E80..=0x303E
        | 0x3041..=0x33FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xA000..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE10..=0xFE19
        | 0xFE30..=0xFE6B
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1F9FF
    );
    if wide {
        2
    } else if ('\u{200B}'..='\u{200F}').contains(&c) || c == '\u{FEFF}' {
        0
    } else {
        1
    }
}

pub fn str_cols(s: &str) -> usize {
    s.chars().map(char_cols).sum()
}

/// Hard-fit `s` into `w` display columns, padding with spaces so the caller's table still lines
/// up, and cutting with an ellipsis when it does not fit.
pub fn trunc(s: &str, w: usize) -> String {
    let full = str_cols(s);
    if full <= w {
        let mut out = s.to_string();
        for _ in full..w {
            out.push(' ');
        }
        return out;
    }
    // The ellipsis is one column here. A legacy cp936 `conhost` draws it as two, which shifts a
    // truncated cell by one; that is the same trade every CJK CLI makes, and only ever lands on
    // a line that was already too long to print whole.
    let budget = w.saturating_sub(1);
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let c = char_cols(ch);
        if used + c > budget {
            break;
        }
        used += c;
        out.push(ch);
    }
    out.push('…');
    // A wide character that would not fit the last column leaves the row one short.
    out.push_str(&" ".repeat(w.saturating_sub(used + 1)));
    out
}

pub fn pad(s: &str, w: usize) -> String {
    trunc(s, w)
}

/// Ask the console to be UTF-8 for as long as the guard is printing.
///
/// Rust writes a real console through `WriteConsoleW`, so a Chinese line reaches a cp936
/// `conhost` correctly either way. The case that does not work is a *captured* one:
/// `pcdn-guard guard | Tee-Object log.txt` gives us a pipe, we write UTF-8 bytes, and the shell
/// decodes them with an output codepage of its own. This call moves the console to 65001 and
/// restores it on drop — measured against Windows PowerShell 5.1 that is not yet enough on its
/// own, because 5.1 picks up `[Console]::OutputEncoding` once at startup and keeps decoding the
/// child's bytes with cp936 after that. A captured run therefore still needs `chcp 65001` (or
/// `[Console]::OutputEncoding = [Text.Encoding]::UTF8`) *before* the pipeline; with the console
/// already on 65001 the bytes arrive intact and the table lines up.
/// What this does buy is the rest: a console that follows the codepage (a second command in the
/// same session, a shell that re-reads it) sees UTF-8, and a crash leaves it on 65001, which is
/// the more useful state to be stranded in.
pub struct ConsoleUtf8 {
    prev: Option<u32>,
}

pub fn setup_console() -> ConsoleUtf8 {
    use windows::Win32::System::Console::{GetConsoleOutputCP, SetConsoleOutputCP};
    const UTF8: u32 = 65001;
    ConsoleUtf8 {
        prev: match unsafe { GetConsoleOutputCP() } {
            c if c == UTF8 => None,
            0 => None, // no console attached: the call would only change a private state
            c => unsafe { SetConsoleOutputCP(UTF8).ok() }.map(|_| c),
        },
    }
}

impl Drop for ConsoleUtf8 {
    fn drop(&mut self) {
        if let Some(prev) = self.prev {
            use windows::Win32::System::Console::SetConsoleOutputCP;
            let _ = unsafe { SetConsoleOutputCP(prev) };
        }
    }
}

pub fn win_err(code: u32) -> String {
    let name = match code {
        0 => Some("OK"),
        2 => Some("ERROR_FILE_NOT_FOUND"),
        5 => Some("ERROR_ACCESS_DENIED (run elevated)"),
        8 => Some("ERROR_NOT_ENOUGH_MEMORY"),
        87 => Some("ERROR_INVALID_PARAMETER"),
        122 => Some("ERROR_INSUFFICIENT_BUFFER"),
        123 => Some("ERROR_INVALID_NAME"),
        183 => Some("ERROR_ALREADY_EXISTS"),
        234 => Some("ERROR_MORE_DATA"),
        // FwpuClnt HRESULTs (winerror.h).
        0x8032_0001 => Some("FWP_E_CALLOUT_NOT_FOUND"),
        0x8032_0002 => Some("FWP_E_CONDITION_NOT_FOUND"),
        0x8032_0003 => Some("FWP_E_FILTER_NOT_FOUND"),
        0x8032_0004 => Some("FWP_E_LAYER_NOT_FOUND"),
        0x8032_0005 => Some("FWP_E_PROVIDER_NOT_FOUND"),
        0x8032_0007 => Some("FWP_E_SUBLAYER_NOT_FOUND"),
        0x8032_0008 => Some("FWP_E_NOT_FOUND"),
        0x8032_0009 => Some("FWP_E_ALREADY_EXISTS"),
        0x8032_000a => Some("FWP_E_IN_USE"),
        0x8032_000b => Some("FWP_E_DYNAMIC_SESSION_IN_PROGRESS"),
        0x8032_000c => Some("FWP_E_WRONG_SESSION"),
        _ => None,
    };
    match name {
        Some(n) => n.to_string(),
        None => format!("error 0x{code:08x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{human_rate, str_cols, trunc};

    #[test]
    fn cjk_counts_two_columns() {
        assert_eq!(str_cols("以太网"), 6);
        // Two Han characters, then the ASCII tail: 4 + 1 + 2 + 1 + 4.
        assert_eq!(str_cols("上行 12 Mbps"), 2 * 2 + 1 + 2 + 1 + 4);
        assert_eq!(str_cols("ascii"), 5);
        // Fullwidth punctuation, as a localized label would use it.
        assert_eq!(str_cols("「可疑」"), 8);
    }

    /// The old char count gave "以太网" width 3 and every column after it in `nic`/`top` slid
    /// left by three. Fitting means *display* columns here, not chars.
    #[test]
    fn truncation_fits_display_columns() {
        let t = trunc("以太网适配卡", 8);
        assert_eq!(str_cols(&t), 8);
        assert!(t.starts_with("以太"));
        // The cell is padded out to the column width, so the ellipsis is the last *printed*
        // character, not the last byte.
        assert!(t.trim_end().ends_with('…'), "{t:?}");
        let short = trunc("以太网", 8);
        assert_eq!(str_cols(&short), 8);
        // Two spaces, not five: the pad is in display columns, and the Han text already took six.
        assert_eq!(short, "以太网  ");
        // ASCII keeps the previous shape: w-1 chars, then the ellipsis.
        assert_eq!(trunc("abcdefghijklmnopqrstuvwxyz", 10), "abcdefghi…");
        assert_eq!(trunc("abc", 6), "abc   ");
    }

    /// A rate is printed in narrow columns; the unit must not grow when the language does.
    #[test]
    fn rates_stay_ascii() {
        assert_eq!(human_rate(1_500_000.0), "1.4 MiB/s");
    }
}
