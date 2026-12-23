use demesne_emit_sql::Sql;

fn spec(external: &str, clauses: &str) -> String {
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\n{external}object doc {{\n  table docs\n  scoped estate\n  permission view = @scoped @rls maps select\n  {clauses}\n}}\n"
    )
}

fn refusal(src: &str) -> Option<String> {
    match demesne_syntax::parse(src) {
        Ok(s) => demesne_emit_sql::validate(&s).err().map(|e| e.to_string()),
        Err(e) => Some(e.to_string()),
    }
}

const MATCH: &str = "external predicate words_match(tsvector, text)\n";

#[test]
fn a_projection_takes_its_values_as_parameters_and_keeps_its_rule_beside_them() {
    let src = spec(
        MATCH,
        "projection found(id text) given (topic text, states text list, word text) where topic_ids holds topic and words_match(words, word) and marks = states = @claim(\"act\", \"find\")",
    );
    assert_eq!(refusal(&src), None);
    let s = demesne_syntax::parse(&src).expect("parses");
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let f = defs.iter().find(|d| d.name == "found").expect("the projection");
    assert_eq!(f.sig(), "p_topic text, p_states text[], p_word text");
    let head =
        "  SELECT docs.id::text FROM docs WHERE docs.topic_ids @> ARRAY[p_topic] AND auth.words_match(docs.words, p_word) AND docs.marks = p_states AND (";
    assert!(f.body.starts_with(head), "{}", f.body);
    assert!(f.body.contains("estate_id") && f.body.contains("'find'"), "the containment and the rule still stand: {}", f.body);
}

#[test]
fn a_projection_that_takes_no_value_emits_what_it_did() {
    let s = demesne_syntax::parse(&spec("", "projection cards(id text) = @claim(\"act\", \"find\")")).expect("parses");
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let f = defs.iter().find(|d| d.name == "cards").expect("the projection");
    assert_eq!(f.sig(), "");
    assert_eq!(
        f.body,
        "  SELECT docs.id::text FROM docs WHERE estate_id = (SELECT current_setting('request.jwt.claims', true)::json ->> 'estate_id') AND ((SELECT current_setting('request.jwt.claims', true)::json ->> 'act') = 'find');"
    );
}

#[test]
fn a_value_that_could_not_narrow_is_refused() {
    let rule = "= @claim(\"act\", \"find\")";
    let cases = [
        ("a value never read", "", format!("projection p(id text) given (topic text) {rule}"), "never reads"),
        ("a value not taken", "", format!("projection p(id text) where topic_ids holds topic {rule}"), "does not take"),
        ("a value twice", "", format!("projection p(id text) given (topic text, topic text) where topic_ids holds topic {rule}"), "takes \"topic\" twice"),
        ("an unknown type", "", format!("projection p(id text) given (topic money) where topic_ids holds topic {rule}"), "unsupported type \"money\""),
        (
            "an undeclared predicate",
            "",
            format!("projection p(id text) given (word text) where words_match(words, word) {rule}"),
            "no `external predicate words_match",
        ),
        (
            "a predicate of no column",
            MATCH,
            format!("projection p(id text) given (words text, word text) where words_match(words, word) {rule}"),
            "with no column of the row",
        ),
        (
            "one name for a column and a value",
            MATCH,
            format!("projection p(id text) given (word text) where words_match(word, word) {rule}"),
            "with \"word\" twice",
        ),
        ("a predicate short of arguments", MATCH, format!("projection p(id text) given (word text) where words_match(word) {rule}"), "declared with 2"),
    ];
    for (what, external, clauses, want) in cases {
        let err = refusal(&spec(external, &clauses)).unwrap_or_else(|| panic!("{what} is accepted"));
        assert!(err.contains(want), "{what}: {err}");
    }
}

fn found(external: &str, clause: &str) -> String {
    let src = spec(external, &format!("projection found(id text) {clause} = @claim(\"act\", \"find\")"));
    assert_eq!(refusal(&src), None, "{clause}");
    let s = demesne_syntax::parse(&src).expect("parses");
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let body = &defs.iter().find(|d| d.name == "found").expect("the projection").body;
    let (matched, _) = body.split_once(" AND (estate_id").or_else(|| body.split_once(" AND estate_id")).unwrap_or_else(|| panic!("{clause}: {body}"));
    matched.trim_start_matches("  SELECT docs.id::text FROM docs WHERE ").to_string()
}

const WORD: &str = r"'''' || replace(replace(NULLIF(p_word, ''), E'\\', E'\\\\'), '''', '''''') || ''':*'";

#[test]
fn a_text_test_is_written_with_the_operator_an_index_serves() {
    let trigrams = "extension pg_trgm\n";
    let elsewhere = "extension pg_trgm schema \"tools\"\n";
    for (what, external, clause, want) in [
        (
            "a language given",
            "",
            "given (word text, lang text) where words starts word in lang",
            format!("docs.words @@ to_tsquery(p_lang::regconfig, {WORD})"),
        ),
        ("a language named", "", "given (word text) where words starts word in \"simple\"", format!("docs.words @@ to_tsquery('simple'::regconfig, {WORD})")),
        (
            "a language that is no plain name",
            "",
            "given (word text) where words starts word in \"o'dd\"",
            format!("docs.words @@ to_tsquery('o''dd'::regconfig, {WORD})"),
        ),
        ("a nearness", trigrams, "given (word text) where body near word", "docs.body OPERATOR(public.%>) p_word".to_string()),
        ("trigrams in a schema of their own", elsewhere, "given (word text) where body near word", "docs.body OPERATOR(tools.%>) p_word".to_string()),
        (
            "either, beside another test",
            trigrams,
            "given (topic text, word text) where topic_ids holds topic and (words starts word in \"simple\" or body near word or title = word)",
            format!(
                "docs.topic_ids @> ARRAY[p_topic] AND (docs.words @@ to_tsquery('simple'::regconfig, {WORD}) OR docs.body OPERATOR(public.%>) p_word OR docs.title = p_word)"
            ),
        ),
    ] {
        assert_eq!(found(external, clause), want, "{what}");
    }
}

#[test]
fn a_text_test_that_could_not_be_asked_is_refused() {
    let trigrams = "extension pg_trgm\n";
    for (what, external, clause, want) in [
        ("a word not taken", "", "where words starts word in \"simple\"", "does not take"),
        ("a language not taken", "", "given (word text) where words starts word in lang", "reads its words in \"lang\""),
        ("a list of words", "", "given (word text list) where words starts word in \"simple\"", "of type \"text[]\""),
        ("a language that is a number", "", "given (word text, lang integer) where words starts word in lang", "of type \"integer\""),
        ("a near number", trigrams, "given (word integer) where body near word", "of type \"integer\""),
        ("trigrams undeclared", "", "given (word text) where body near word", "declare `extension pg_trgm`"),
        ("trigrams undeclared, in an or", "", "given (word text) where (title = word or body near word)", "declare `extension pg_trgm`"),
        ("a value not taken, in an or", "", "given (word text) where (title = word or topic_ids holds topic)", "does not take"),
        ("an undeclared predicate, in an or", "", "given (word text) where (title = word or like_it(body, word))", "no `external predicate like_it"),
        ("no language", "", "given (word text) where words starts word", "in"),
        ("brackets round one test", "", "given (word text) where (title = word)", "or"),
        ("an or without brackets", "", "given (word text) where title = word or body = word", "or"),
        ("brackets in brackets", "", "given (word text) where (title = word or (body = word or title = word))", "("),
    ] {
        let src = spec(external, &format!("projection found(id text) {clause} = @claim(\"act\", \"find\")"));
        let err = refusal(&src).unwrap_or_else(|| panic!("{what} is accepted"));
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn a_predicate_read_only_in_an_or_counts_as_used() {
    let src = spec(MATCH, "projection found(id text) given (word text) where (title = word or words_match(words, word)) = @claim(\"act\", \"find\")");
    let s = demesne_syntax::parse(&src).expect("parses");
    let unused: Vec<String> = demesne_emit_sql::validate(&s).err().map(|e| e.to_string()).into_iter().collect();
    assert_eq!(unused, Vec::<String>::new());
}

#[test]
fn a_bound_is_written_as_it_stands_and_is_refused_where_nothing_gives_it() {
    let bounds =
        |tests: &str| spec("", &format!("projection seen(id text) given (lower timestamptz, upper timestamptz) where {tests} = @claim(\"act\", \"find\")"));
    for (tests, want) in [
        ("seen_at >= lower and seen_at < upper", "docs.seen_at >= p_lower AND docs.seen_at < p_upper AND ("),
        ("seen_at > lower and seen_at <= upper", "docs.seen_at > p_lower AND docs.seen_at <= p_upper AND ("),
        ("(seen_at < lower or seen_at >= upper)", "(docs.seen_at < p_lower OR docs.seen_at >= p_upper) AND ("),
    ] {
        let src = bounds(tests);
        assert_eq!(refusal(&src), None, "{tests}");
        let s = demesne_syntax::parse(&src).expect("parses");
        let defs = Sql::new(&s).emit_definers().expect("the definers compile");
        let f = defs.iter().find(|d| d.name == "seen").expect("the projection");
        assert_eq!(f.sig(), "p_lower timestamptz, p_upper timestamptz");
        assert!(f.body.contains(&format!("FROM docs WHERE {want}")), "{tests}: {}", f.body);
    }
    for (tests, why) in [
        ("seen_at >= lower", "never reads"),
        ("seen_at >= lower and seen_at < upper and seen_at < later", "does not take"),
        ("seen_at < and seen_at", "expected"),
    ] {
        let said = refusal(&bounds(tests)).unwrap_or_default();
        assert!(said.contains(why), "{tests}: {said}");
    }
}
