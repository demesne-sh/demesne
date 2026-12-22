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
