//! Fitting text into a limited number of terminal cells.

use ratatui::text::Span;

/// Shorten text to `width` cells, ending in "…" if something is cut off.
pub fn fit(text: &str, width: usize) -> String {
    if cells(text) <= width {
        return text.to_string();
    }
    let mut short = String::new();
    for c in text.chars() {
        short.push(c);
        if cells(&short) >= width {
            short.pop();
            break;
        }
    }
    if width > 0 {
        short.push('…');
    }
    short
}

/// Break text into lines of at most `width` cells, between words if possible.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(2); // room for one wide character
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let line = lines.last_mut().unwrap();
        if !line.is_empty() && cells(line) + 1 + cells(word) <= width {
            line.push(' ');
            line.push_str(word);
            continue;
        }
        if !line.is_empty() {
            lines.push(String::new());
        }
        for c in word.chars() {
            let line = lines.last_mut().unwrap();
            if cells(line) + cells(c.encode_utf8(&mut [0; 4])) > width {
                lines.push(String::new());
            }
            lines.last_mut().unwrap().push(c);
        }
    }
    lines
}

pub fn cells(text: &str) -> usize {
    Span::raw(text).width()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_shortens_only_what_is_too_long() {
        assert_eq!(fit("printer", 7), "printer");
        assert_eq!(fit("printers", 7), "printe…");
        assert_eq!(fit("printer", 1), "…");
        assert_eq!(fit("printer", 0), "");
    }

    #[test]
    fn fit_counts_cells_not_characters() {
        assert_eq!(fit("电视机", 6), "电视机");
        assert_eq!(fit("电视机", 5), "电视…");
        assert_eq!(fit("电视机", 4), "电…");
    }

    #[test]
    fn wrap_breaks_between_words() {
        assert_eq!(wrap("a printer with ink", 9), ["a printer", "with ink"]);
        assert_eq!(wrap("", 9), [""]);
    }

    #[test]
    fn wrap_breaks_words_that_are_too_long() {
        assert_eq!(wrap("see 0123456789", 4), ["see", "0123", "4567", "89"]);
        assert_eq!(wrap("电视", 1), ["电", "视"]);
    }
}
