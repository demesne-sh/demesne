const WITH: &str = "(WITH demesne_read_";

pub(crate) fn closing(text: &str) -> usize {
    let (mut depth, mut quoted) = (0usize, false);
    for (at, c) in text.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth = depth.checked_sub(1).unwrap_or_else(|| panic!("balanced: {text:.200}"));
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    panic!("an opening parenthesis closes: {text:.200}")
}

pub(crate) struct Kept {
    pub(crate) reads: Vec<(String, String)>,
    pub(crate) expr: String,
}

pub(crate) fn kept(statement: &str) -> Option<Kept> {
    let rest = statement.strip_prefix("(WITH ")?;
    let end = closing(statement);
    let (mut list, mut reads) = (&rest[..end - "(WITH ".len()], Vec::new());
    loop {
        let (name, after) = list.split_once(" AS MATERIALIZED ")?;
        let close = closing(after);
        let sql = after[..=close].strip_prefix("(SELECT ")?.strip_suffix(" AS v)")?;
        reads.push((name.to_string(), sql.to_string()));
        list = &after[close + 1..];
        if let Some(more) = list.strip_prefix(", ") {
            list = more;
        } else {
            return Some(Kept { reads, expr: list.strip_prefix(" SELECT ")?.to_string() });
        }
    }
}

fn expanded(expr: &str, name: &str, sql: &str) -> String {
    let mention = format!("(SELECT v FROM {name})");
    ["::jsonb", "::text[]"].iter().fold(expr.to_string(), |e, ty| e.replace(&format!("{mention}{ty}"), sql)).replace(&mention, sql)
}

/// The text with each claim a chain's function reads once a call read where the judgment names it.
pub(crate) fn retold(text: &str) -> String {
    let Some((_, told)) = text.split_once(" INTO demesne_c FROM (SELECT ") else { return text.to_string() };
    let read = told.split_once(" AS v OFFSET 0)").expect("the claims are read as one value").0;
    let (mut out, mut lines) = (String::new(), text.split_inclusive('\n'));
    while let Some(line) = lines.next() {
        match line.trim() {
            "demesne_c record;" | "demesne_told boolean := false;" => {}
            "IF NOT demesne_told THEN" => {
                let left: Vec<&str> = lines.by_ref().take(3).map(str::trim).collect();
                assert!(
                    left[0].contains(" INTO demesne_c ") && left[1..] == ["demesne_told := true;", "END IF;"],
                    "the claims are read and nothing else: {left:?}"
                );
            }
            _ => out.push_str(line),
        }
    }
    let mut parts = out.split("demesne_c.\"");
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |before, part| {
        let (claim, after) = part.split_once('"').expect("a claim's name closes");
        format!("{before}(SELECT {read} ->> '{claim}'){after}")
    })
}

pub(crate) fn plain(body: &str) -> String {
    let body = &retold(body);
    let (mut out, mut rest) = (String::new(), body.as_str());
    while let Some(at) = rest.find(WITH) {
        out.push_str(&rest[..at]);
        let end = at + closing(&rest[at..]);
        let k = kept(&rest[at..=end]).unwrap_or_else(|| panic!("a statement's reads are a WITH list: {:.200}", &rest[at..]));
        let expr = k.reads.iter().fold(k.expr, |expr, (name, sql)| expanded(&expr, name, sql));
        out.push_str(&expr);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}
