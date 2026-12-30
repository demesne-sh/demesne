#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Space,
    Word(&'a str),
    Quoted,
    Open,
    Close,
    Semicolon,
    Dots,
    Label,
    Other,
}

fn is(token: Token<'_>, word: &str) -> bool {
    matches!(token, Token::Word(w) if w.eq_ignore_ascii_case(word))
}

fn past(src: &str, from: usize, mark: &str) -> usize {
    src[from..].find(mark).map_or(src.len(), |at| from + at + mark.len())
}

fn past_quotes(src: &str, at: usize, quote: char, escapes: bool) -> usize {
    let mut chars = src[at + 1..].char_indices();
    while let Some((i, c)) = chars.next() {
        if escapes && c == '\\' {
            chars.next();
        } else if c == quote {
            return at + 1 + i + c.len_utf8();
        }
    }
    src.len()
}

fn token(src: &str, at: usize) -> Option<(Token<'_>, usize)> {
    let rest = &src[at..];
    let first = rest.chars().next()?;
    let run = |in_it: fn(char) -> bool| at + rest.find(|c: char| !in_it(c)).unwrap_or(rest.len());
    Some(match first {
        c if c.is_whitespace() => (Token::Space, run(char::is_whitespace)),
        '-' if rest.starts_with("--") => (Token::Space, past(src, at, "\n")),
        '/' if rest.starts_with("/*") => (Token::Space, past(src, at + 2, "*/")),
        '\'' => (Token::Quoted, past_quotes(src, at, '\'', false)),
        '"' => (Token::Quoted, past_quotes(src, at, '"', false)),
        'e' | 'E' if rest[1..].starts_with('\'') => (Token::Quoted, past_quotes(src, at + 1, '\'', true)),
        c if c.is_alphabetic() || c == '_' => {
            let end = run(|c| c.is_alphanumeric() || c == '_' || c == '$');
            (Token::Word(&src[at..end]), end)
        }
        '$' => match rest[1..].find('$').map(|end| &rest[..end + 2]) {
            Some(tag) if tag[1..tag.len() - 1].chars().all(|c| c.is_alphanumeric() || c == '_') => (Token::Quoted, past(src, at + tag.len(), tag)),
            _ => (Token::Other, at + 1),
        },
        '(' => (Token::Open, at + 1),
        ')' => (Token::Close, at + 1),
        ';' => (Token::Semicolon, at + 1),
        '.' if rest.starts_with("..") => (Token::Dots, at + 2),
        '<' if rest.starts_with("<<") => (Token::Label, at + 2),
        c => (Token::Other, at + c.len_utf8()),
    })
}

/// What an `END` followed by `t` is written as, where it closes an `IF`, a `CASE` or a `LOOP`: a loop is left after one turn.
fn inner_end(t: Token<'_>) -> Option<&'static str> {
    if is(t, "if") || is(t, "case") { Some("END IF;") } else { is(t, "loop").then_some("EXIT;\nEND LOOP;") }
}

/// Returns where the first token `stops` accepts outside parentheses and `CASE` starts and ends.
fn first(src: &str, from: usize, stops: impl Fn(Token<'_>) -> bool) -> Option<(usize, usize)> {
    let (mut at, mut within) = (from, 0_usize);
    while let Some((found, end)) = token(src, at) {
        if within == 0 && stops(found) {
            return Some((at, end));
        }
        match found {
            Token::Open => within += 1,
            Token::Word(_) if is(found, "case") => within += 1,
            Token::Close => within = within.checked_sub(1)?,
            Token::Word(_) if is(found, "end") => within = within.checked_sub(1)?,
            _ => {}
        }
        at = end;
    }
    None
}

/// Returns where the parenthesis closes that opens just before `from`.
pub(crate) fn closing(src: &str, from: usize) -> Option<usize> {
    first(src, from, |t| t == Token::Close).map(|(_, end)| end)
}

struct Body<'a> {
    src: &'a str,
    at: usize,
    out: String,
    /// What each `CASE` now open compares, empty where each `WHEN` is a condition of its own.
    cases: Vec<&'a str>,
}

impl<'a> Body<'a> {
    fn take(&mut self) -> Option<Token<'a>> {
        while let Some((found, end)) = token(self.src, self.at) {
            self.at = end;
            if found != Token::Space {
                return Some(found);
            }
        }
        None
    }

    fn peek(&self) -> Option<Token<'a>> {
        Body { src: self.src, at: self.at, out: String::new(), cases: Vec::new() }.take()
    }

    fn up_to(&mut self, word: &str) -> Result<&'a str, String> {
        self.up_to_token(word, |t| is(t, word))
    }

    fn close_inner(&mut self, end: &str) -> Result<(), String> {
        if self.take().is_some_and(|t| is(t, "case")) {
            self.cases.pop();
        }
        self.rest()?;
        self.write(end);
        Ok(())
    }

    fn rest(&mut self) -> Result<&'a str, String> {
        self.up_to_token(";", |t| t == Token::Semicolon)
    }

    fn up_to_token(&mut self, name: &str, stops: impl Fn(Token<'_>) -> bool) -> Result<&'a str, String> {
        let (start, end) = first(self.src, self.at, stops).ok_or_else(|| format!("a statement never comes to its {name}"))?;
        let read = self.src[self.at..start].trim();
        self.at = end;
        Ok(read)
    }

    fn write(&mut self, statement: &str) {
        self.out.push_str(statement);
        self.out.push('\n');
    }

    fn work_out(&mut self, expression: &str) {
        self.write(&format!("demesne_reached := ({}) IS NULL;", expression.trim()));
    }

    fn declarations(&mut self) -> Result<(), String> {
        self.write("DECLARE\ndemesne_reached boolean;");
        while self.peek().is_some_and(|t| !is(t, "begin")) {
            let declared = self.rest()?;
            self.write(&format!("{declared};"));
        }
        Ok(())
    }

    fn loop_once(&mut self) -> Result<(), String> {
        let variable = self.up_to("in")?;
        let over = self.up_to("loop")?;
        if let Some((low_end, high_from)) = first(over, 0, |t| t == Token::Dots) {
            let high_end = first(over, high_from, |t| is(t, "by")).map_or(over.len(), |(at, _)| at);
            self.work_out(&over[..low_end]);
            self.work_out(&over[high_from..high_end]);
            self.write(&format!("FOR {variable} IN 1..1 LOOP"));
        } else if token(over, 0).is_some_and(|(t, _)| is(t, "execute")) {
            return Err("it loops over a query written as it runs".into());
        } else {
            self.write(&format!("SELECT * INTO {variable} FROM ({over}) demesne_rows LIMIT 1;\nLOOP"));
        }
        Ok(())
    }

    fn return_on(&mut self) -> Result<(), String> {
        let query = self.peek().is_some_and(|t| is(t, "query") || is(t, "next"));
        let returned = self.rest()?;
        match returned {
            _ if query => self.write(&format!("RETURN {returned};")),
            "" => self.write("NULL;"),
            _ => self.write(&format!("PERFORM {returned};")),
        }
        Ok(())
    }

    /// Works out what a `WHEN` of the `CASE` now open asks.
    fn when(&mut self) -> Result<(), String> {
        let asked = self.up_to("then")?;
        match self.cases.last().copied() {
            None => return Err("it has a WHEN outside a CASE".into()),
            Some("") => self.work_out(asked),
            Some(compared) => self.work_out(&format!("({compared}) IN ({asked})")),
        }
        self.write("IF true THEN");
        Ok(())
    }

    fn statement(&mut self, from: usize, word: &str) -> Result<(), String> {
        match word.to_ascii_uppercase().as_str() {
            "IF" => {
                let condition = self.up_to("then")?;
                self.work_out(condition);
                self.write("IF true THEN");
            }
            "ELSIF" | "ELSEIF" => {
                let condition = self.up_to("then")?;
                self.write("END IF;");
                self.work_out(condition);
                self.write("IF true THEN");
            }
            "ELSE" => self.write("END IF;\nIF true THEN"),
            "CASE" => {
                let compared = self.up_to("when")?;
                self.cases.push(compared);
                self.when()?;
            }
            "WHEN" => {
                self.write("END IF;");
                self.when()?;
            }
            "FOR" => self.loop_once()?,
            "EXIT" | "CONTINUE" => {
                let left = self.rest()?;
                match first(left, 0, |t| is(t, "when")) {
                    Some((_, asked)) => self.work_out(&left[asked..]),
                    None => self.write("NULL;"),
                }
            }
            "RETURN" => self.return_on()?,
            "RAISE" => {
                self.rest()?;
                self.write("NULL;");
            }
            unread @ ("WHILE" | "FOREACH" | "LOOP" | "EXCEPTION" | "EXECUTE" | "GET" | "OPEN" | "FETCH") => {
                return Err(format!("it has a statement {unread}, which this command doesn't read"));
            }
            _ => {
                self.rest()?;
                let whole = &self.src[from..self.at];
                self.write(whole);
            }
        }
        Ok(())
    }
}

/// Returns a PL/pgSQL body in which every branch is entered: each condition is worked out and then taken as true, a return and
/// an exception go on, as does leaving a block or a loop, and a loop runs once, on its first row or on nulls. `ending` is written
/// before the last `END`.
///
/// # Errors
///
/// The body has a statement of a kind demesne doesn't write.
pub(crate) fn every_branch(src: &str, ending: &str) -> Result<String, String> {
    let directives = src.lines().take_while(|l| l.starts_with('#') || l.trim().is_empty()).map(|l| l.len() + 1).sum::<usize>().min(src.len());
    let mut body = Body { src, at: directives, out: src[..directives].to_string(), cases: Vec::new() };
    let (mut blocks, mut declared) = (0_usize, false);
    loop {
        let from = body.at;
        let word = match body.take() {
            Some(Token::Word(word)) => word,
            Some(Token::Label) => {
                body.up_to_token(">>", |t| t == Token::Other)?;
                body.at += 1;
                continue;
            }
            Some(_) => return Err("a statement of it starts with no word".into()),
            None => return Err("it has no END of its own".into()),
        };
        if word.eq_ignore_ascii_case("declare") {
            body.declarations()?;
            declared = true;
        } else if word.eq_ignore_ascii_case("begin") {
            if !std::mem::replace(&mut declared, true) {
                body.write("DECLARE\ndemesne_reached boolean;");
            }
            body.write("BEGIN");
            blocks += 1;
        } else if word.eq_ignore_ascii_case("end") {
            if let Some(end) = body.peek().and_then(inner_end) {
                body.close_inner(end)?;
                continue;
            }
            blocks = blocks.checked_sub(1).ok_or("it closes a block it never opened")?;
            if blocks == 0 {
                body.write(ending);
                body.write("END");
                return Ok(body.out);
            }
            body.rest()?;
            body.write("END;");
        } else {
            body.statement(from, word)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{closing, every_branch};

    fn reached(src: &str) -> String {
        let out = every_branch(src, "RETURN NULL;").unwrap_or_else(|e| panic!("{e}\n{src}"));
        out.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn every_statement_is_reached() {
        for (src, wanted) in [
            (
                "\n#variable_conflict use_column\nBEGIN\n  RETURN (a) AND b FROM (SELECT 1) c;\nEND",
                "#variable_conflict use_column DECLARE demesne_reached boolean; BEGIN PERFORM (a) AND b FROM (SELECT 1) c; RETURN NULL; END",
            ),
            (
                "BEGIN IF CASE WHEN a THEN b ELSE c END THEN RETURN; ELSIF (d) THEN x := 1; ELSE RAISE EXCEPTION 'THEN; %', e USING ERRCODE = 'x'; END IF; END;",
                "DECLARE demesne_reached boolean; BEGIN demesne_reached := (CASE WHEN a THEN b ELSE c END) IS NULL; IF true THEN NULL; END IF; demesne_reached := ((d)) IS NULL; IF true THEN x := 1; END IF; IF true THEN NULL; END IF; RETURN NULL; END",
            ),
            (
                "DECLARE r record; n int := 0; BEGIN FOR r IN SELECT 'LOOP' AS l FROM t LOOP n := r.l; END LOOP; FOR i IN 1..cardinality(p) BY 50 LOOP RETURN QUERY SELECT p[i:i + 49]; END LOOP; END",
                "DECLARE demesne_reached boolean; r record; n int := 0; BEGIN SELECT * INTO r FROM (SELECT 'LOOP' AS l FROM t) demesne_rows LIMIT 1; LOOP n := r.l; EXIT; END LOOP; demesne_reached := (1) IS NULL; demesne_reached := (cardinality(p)) IS NULL; FOR i IN 1..1 LOOP RETURN QUERY SELECT p[i:i + 49]; EXIT; END LOOP; RETURN NULL; END",
            ),
            (
                "BEGIN -- IF this THEN\n  BEGIN PERFORM $q$ ; $q$, E'\\';', \"odd;\"; END; RETURN NULL; END",
                "DECLARE demesne_reached boolean; BEGIN BEGIN -- IF this THEN PERFORM $q$ ; $q$, E'\\';', \"odd;\"; END; PERFORM NULL; RETURN NULL; END",
            ),
            (
                "DECLARE r record; BEGIN <<a>> BEGIN IF (x) IS NOT TRUE THEN EXIT a; END IF; << b >> BEGIN IF y THEN EXIT b; END IF; EXIT a; END b; RETURN true; END a; RETURN z; END",
                "DECLARE demesne_reached boolean; r record; BEGIN BEGIN demesne_reached := ((x) IS NOT TRUE) IS NULL; IF true THEN NULL; END IF; BEGIN demesne_reached := (y) IS NULL; IF true THEN NULL; END IF; NULL; END; PERFORM true; END; PERFORM z; RETURN NULL; END",
            ),
            (
                "BEGIN FOR r IN SELECT 1 LOOP EXIT WHEN r.a; CONTINUE one WHEN CASE WHEN b THEN c END; CONTINUE; END LOOP; END",
                "DECLARE demesne_reached boolean; BEGIN SELECT * INTO r FROM (SELECT 1) demesne_rows LIMIT 1; LOOP demesne_reached := (r.a) IS NULL; demesne_reached := (CASE WHEN b THEN c END) IS NULL; NULL; EXIT; END LOOP; RETURN NULL; END",
            ),
            (
                "BEGIN CASE c.op WHEN 'a', 'b' THEN x := 1; WHEN 'd' THEN CASE WHEN e THEN x := 2; END CASE; ELSE x := CASE WHEN f THEN 3 END; END CASE; END",
                "DECLARE demesne_reached boolean; BEGIN demesne_reached := ((c.op) IN ('a', 'b')) IS NULL; IF true THEN x := 1; END IF; demesne_reached := ((c.op) IN ('d')) IS NULL; IF true THEN demesne_reached := (e) IS NULL; IF true THEN x := 2; END IF; END IF; IF true THEN x := CASE WHEN f THEN 3 END; END IF; RETURN NULL; END",
            ),
        ] {
            let got = reached(src).replace("-- IF this THEN ", "");
            assert_eq!(got, wanted.replace("-- IF this THEN ", ""), "{src}");
        }
    }

    #[test]
    fn a_statement_it_cannot_read_is_an_error_naming_it() {
        for (src, named) in [
            ("BEGIN WHILE a LOOP b := 1; END LOOP; END", "WHILE"),
            ("BEGIN a := 1; EXCEPTION WHEN others THEN NULL; END", "EXCEPTION"),
            ("BEGIN FOR r IN EXECUTE 'x' LOOP NULL; END LOOP; END", "written as it runs"),
            ("BEGIN IF a; END", "THEN"),
            ("BEGIN a := 1;", "no END"),
        ] {
            let why = every_branch(src, "").expect_err(src);
            assert!(why.to_lowercase().contains(&named.to_lowercase()), "{src}: {why}");
        }
    }

    #[test]
    fn a_call_ends_at_its_own_parenthesis() {
        let src = "f(a, ')', (CASE WHEN b THEN g(c) END)) AND d";
        assert_eq!(closing(src, 2).map(|end| &src[..end]), Some("f(a, ')', (CASE WHEN b THEN g(c) END))"));
        assert_eq!(closing("f(a", 2), None);
    }
}
