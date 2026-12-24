#[derive(Clone, Copy, PartialEq, Eq)]
enum Before {
    Nothing,
    Dot,
    Cast,
    As,
    Other,
}

pub(crate) fn bare_names(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let (mut names, mut at, mut before) = (Vec::new(), 0, Before::Nothing);
    while let Some(&c) = bytes.get(at) {
        match c {
            b'\'' | b'"' => {
                at = quoted_end(bytes, at, c);
                before = Before::Other;
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => at = sql[at..].find("*/").map_or(bytes.len(), |end| at + end + 2),
            b'.' => {
                at += 1;
                before = Before::Dot;
            }
            b':' if bytes.get(at + 1) == Some(&b':') => {
                at += 2;
                before = Before::Cast;
            }
            c if c.is_ascii_whitespace() => at += 1,
            c if c == b'_' || c.is_ascii_alphabetic() => {
                let start = at;
                while bytes.get(at).is_some_and(|c| *c == b'_' || *c == b'$' || c.is_ascii_alphanumeric()) {
                    at += 1;
                }
                let name = &sql[start..at];
                let next = skip_space(bytes, at);
                let (called, qualifier) = (bytes.get(next) == Some(&b'('), bytes.get(next) == Some(&b'.'));
                match before {
                    Before::As if called => at = group_end(bytes, next),
                    Before::Nothing | Before::Other if !called && !qualifier && !name.eq_ignore_ascii_case("as") => names.push(name),
                    _ => {}
                }
                before = if name.eq_ignore_ascii_case("as") { Before::As } else { Before::Other };
            }
            _ => {
                at += 1;
                before = Before::Other;
            }
        }
    }
    names
}

/// `sql` with each bare name that `other` knows another text for written so, told what follows it too.
pub(crate) fn with_each_bare(sql: &str, other: impl Fn(&str, &str) -> Option<String>) -> String {
    let (mut out, mut rest) = (String::with_capacity(sql.len()), sql);
    for name in bare_names(sql) {
        let at = name.as_ptr() as usize - rest.as_ptr() as usize;
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        rest = &from[name.len()..];
        out.push_str(&other(name, rest).unwrap_or_else(|| name.to_owned()));
    }
    out.push_str(rest);
    out
}

/// Where `sql` first says `words` itself, past every quoted value, quoted name and comment.
pub(crate) fn find_unquoted(sql: &str, words: &str) -> Option<usize> {
    let (bytes, mut at) = (sql.as_bytes(), 0);
    while let Some(&c) = bytes.get(at) {
        match c {
            _ if bytes[at..].starts_with(words.as_bytes()) => return Some(at),
            b'\'' | b'"' => at = quoted_end(bytes, at, c),
            b'/' if bytes.get(at + 1) == Some(&b'*') => at = sql[at..].find("*/").map_or(bytes.len(), |end| at + end + 2),
            _ => at += 1,
        }
    }
    None
}

fn quoted_end(bytes: &[u8], open: usize, quote: u8) -> usize {
    let mut at = open + 1;
    while let Some(&c) = bytes.get(at) {
        at += 1;
        if c == quote {
            if bytes.get(at) == Some(&quote) {
                at += 1;
            } else {
                return at;
            }
        }
    }
    at
}

fn skip_space(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

pub(crate) fn group_end(bytes: &[u8], open: usize) -> usize {
    let (mut at, mut depth) = (open, 0usize);
    while let Some(&c) = bytes.get(at) {
        match c {
            b'\'' | b'"' => {
                at = quoted_end(bytes, at, c);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::{bare_names, find_unquoted, with_each_bare};

    #[test]
    fn words_are_found_only_where_no_quote_or_comment_holds_them() {
        for (sql, at) in [
            ("a = docs.x", Some(4)),
            ("a = 'my docs.x'", None),
            ("'it''s docs.x' = docs.y", Some(17)),
            ("\"a docs.x\"", None),
            ("/* docs.x */ docs.y", Some(13)),
            ("é = docs.x", Some(5)),
        ] {
            assert_eq!(find_unquoted(sql, "docs."), at, "{sql}");
        }
    }

    #[test]
    fn a_name_is_bare_unless_qualified_a_qualifier_cast_called_quoted_or_defined_by_as() {
        let sql = "EXISTS (SELECT 1 FROM unnest(docs.tags) AS demesne_element(v) WHERE starts_with(demesne_element.v, 'v') AND (v = 'x') AND kind::text = \"v\" AND x IS NULL)";
        assert_eq!(bare_names(sql), ["SELECT", "FROM", "WHERE", "v", "AND", "kind", "AND", "x", "IS", "NULL"]);
    }

    #[test]
    fn an_alias_list_after_as_is_a_definition_however_it_nests() {
        let sql = "(VALUES ('a'), ('b')) AS demesne_pass(v), LATERAL (SELECT * FROM t WHERE r = demesne_pass.v) AS demesne_slot WHERE jsonb_to_recordset(s) AS demesne_slot(kind text, \"x)\" text) OR q";
        assert_eq!(bare_names(sql), ["SELECT", "FROM", "t", "WHERE", "r", "WHERE", "s", "OR", "q"]);
    }

    #[test]
    fn each_bare_name_is_written_as_the_caller_says_and_nothing_else_changes() {
        let named = |name: &str, _: &str| (name == "a").then(|| "r.a".to_owned());
        assert_eq!(bare_names("a = /* b.c is not asked here */ d"), ["a", "d"]);
        assert_eq!(with_each_bare("a = 'a' OR t.a = a::a AND f(a, b) é a", named), "r.a = 'a' OR t.a = r.a::a AND f(r.a, b) é r.a");
    }

    #[test]
    fn a_doubled_quote_stays_inside_its_literal() {
        assert_eq!(bare_names("a = 'it''s v' OR v"), ["a", "OR", "v"]);
        assert_eq!(bare_names("a = 'unclosed v"), ["a"]);
    }
}
