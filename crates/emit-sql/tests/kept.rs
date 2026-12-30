use demesne_emit_sql::{GenFn, Manifest, Security, Sql, Volatility, definers_sql, granted_to_policies, validate_warnings};
use demesne_syntax::parse;

const LINE: &str = "outline whole claim act except \"plain\"\n";
const OPEN: &str = "@row(state, \"open\")";

fn shelf(line: &str, rule: &str) -> String {
    format!(
        "topology {{ level estate }}
subject member {{ anchor estate; reach self; identifies sub; roles none }}
closure paths(anc, des)
{line}object room {{
  table rooms
  scoped estate
  permission view = @scoped @rls maps select
  permission clearing = @claim(\"act\", \"clear\") and @within(estate) and {OPEN} @rls predicate
}}
object shelf {{
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  relation room: room via object room->clearing on room_id
  relation beneath: member via closure paths(anc, des) on room_id from claim room_id missing deny
  permission view = {rule} @rls maps select
}}
"
    )
}

fn compiled(line: &str, rule: &str) -> (String, Vec<GenFn>) {
    let src = shelf(line, rule);
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    let using = rls.policies.iter().find(|p| p.name == "shelves_select").expect("the select policy").using.clone();
    let made = sql.emit_definers().expect("the functions compile").into_iter().filter(|f| f.name.contains("_kept")).collect();
    (using, made)
}

fn ways() -> String {
    ["sort", "move", "tidy", "fold", "stack"].map(|act| format!("(@claim(\"act\", \"{act}\") and @claim(\"desk\", \"front\") and {OPEN})")).join(" + ")
}

#[test]
fn a_large_rule_goes_whole_into_a_function_that_reads_the_claims_it_is_handed() {
    let (using, made) = compiled(LINE, &format!("@scoped and (keeper + room + {})", ways()));
    let [f] = &*made else { panic!("one function: {made:?}") };
    assert!(
        using.contains("auth.shelves_select_kept((SELECT current_setting('request.jwt.claims', true)::jsonb), ROW(shelves.estate_id, ")
            && !using.contains("shelves.*"),
        "{using}"
    );
    assert!(!using.contains("'front'") && !using.contains("keeper_id = "), "the whole rule has moved: {using}");
    assert!(using.contains("estate_id = "), "what an index can serve stays: {using}");
    assert!(!f.body.contains("current_setting("), "no claim is read inside: {}", f.body);
    assert_eq!((f.security, f.volatility), (Security::Invoker, Volatility::Stable), "it runs as the caller and sees what the statement found");
    let sql = definers_sql(&made);
    assert!(
        sql.contains(
            "FUNCTION auth.shelves_select_kept(demesne_claims jsonb, demesne_row record)\nRETURNS boolean\nLANGUAGE plpgsql\nSTABLE\nSECURITY INVOKER"
        ),
        "{sql}"
    );
    let called = "auth.shelves_select_kept(jsonb, record)";
    let granted = format!("REVOKE EXECUTE ON FUNCTION {called} FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION {called} TO authenticated;");
    assert!(sql.contains(&granted) && !sql.contains("TO PUBLIC"), "the policies' role alone may run it: {sql}");
}

#[test]
fn a_caller_goes_straight_to_the_ways_in_of_its_own_value() {
    let (_, made) = compiled(LINE, &format!("@scoped and (keeper + {} + (@claim(\"desk\", \"back\") and {OPEN}))", ways()));
    let body = &made[0].body;
    let test = "IF (demesne_opened = ANY (ARRAY['plain'])) IS NOT TRUE THEN\n";
    let at = body.find(test).unwrap_or_else(|| panic!("the other values stand behind one test: {body}"));
    assert_eq!(body.matches("IF demesne_opened = ANY (ARRAY[").count(), 5, "each value once: {body}");
    assert!(
        body.find("'back'").is_some_and(|back| back < at) && body.find("= (demesne_claims ->> 'sub')").is_some_and(|own| own < at),
        "a way of any value stands before it: {body}"
    );
}

#[test]
fn a_small_rule_stays_in_its_policy() {
    let (using, made) = compiled(LINE, &format!("@scoped and (keeper + (@claim(\"act\", \"sort\") and {OPEN}))"));
    assert!(made.is_empty() && using.contains("keeper_id") && using.contains("'sort'"), "{using}");
}

#[test]
fn a_rule_that_must_not_be_true_is_asked_the_same_question() {
    let (_, made) = compiled(LINE, &format!("@scoped and keeper and not (room + {})", ways()));
    let body = &made[0].body;
    assert!(body.contains("auth.room_can_clearing(demesne_row.f") && body.contains("RETURN true;\nEND demesne_"), "{body}");
}

fn floored(stable: &str) -> String {
    shelf(&format!("external predicate reached(text) {stable}\n{LINE}"), &format!("@scoped and (keeper + {})", ways())).replace(
        "  permission view = @scoped and (keeper",
        &format!("  require view = @external(reached, id) + keeper + {}\n  permission view = @scoped and (keeper", ways()),
    )
}

#[test]
fn a_rule_that_calls_the_adopters_function_moves_only_where_the_spec_says_it_is_stable() {
    for (stable, moves) in [("", false), ("stable", true)] {
        let src = floored(stable);
        let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        let mut sql = String::new();
        Sql::new(&s).write_all_sql(&mut sql).expect("it compiles");
        assert_eq!(sql.contains("FUNCTION auth.shelves_select_require_kept("), moves, "{sql}");
        assert_eq!(sql.contains("VALUES ('auth.reached(text)')"), moves, "the database is asked whether it is so: {sql}");
        let told: Vec<String> = validate_warnings(&s).iter().map(ToString::to_string).filter(|w| w.contains("stays in its policy")).collect();
        let named = |w: &String| w.contains("an external predicate that isn't declared `stable`: shelves_select_require (");
        assert!(if moves { told.is_empty() } else { told.len() == 1 && told.iter().all(named) }, "what stays is named, with its size: {told:?}");
        let first_policy = sql.find("CREATE POLICY").expect("a policy");
        assert!(!moves || sql.find("pg_proc").is_some_and(|asked| asked < first_policy), "before a policy calls it: {sql}");
        let same = Sql::new(&s).migration(&Sql::new(&s).manifest().expect("a manifest")).expect("a migration");
        assert_eq!(same.contains("provolatile"), moves, "a migration that changes nothing asks again: {same}");
    }
}

/// The policy writes a row by place and the function reads it by place, so two columns changed about would raise nothing.
#[test]
fn the_function_reads_each_column_where_the_policy_puts_it() {
    let (using, made) = compiled(LINE, &format!("@scoped and (keeper + room + {})", ways()));
    let row = using.split_once("ROW(").and_then(|(_, rest)| rest.split_once(')')).unwrap_or_else(|| panic!("a row: {using}")).0;
    let columns: Vec<&str> = row.split(", ").map(|c| c.strip_prefix("shelves.").unwrap_or_else(|| panic!("{c}"))).collect();
    let field = |name: &str| format!("demesne_row.f{}", columns.iter().position(|c| *c == name).unwrap_or_else(|| panic!("{name} in {row}")) + 1);
    let body = &made[0].body;
    for read in [
        format!("{} = 'open'", field("state")),
        format!("{} = (demesne_claims ->> 'sub')", field("keeper_id")),
        format!("auth.room_can_clearing({})", field("room_id")),
        format!("{} = (demesne_claims ->> 'estate_id')", field("estate_id")),
    ] {
        assert!(body.contains(&read), "{read} from ROW({row}): {body}");
    }
    let last = format!("demesne_row.f{}", columns.len() + 1);
    assert!(!body.contains(&last) && !body.contains("demesne_row.f0"), "no place the row lacks: {body}");
}

/// To hand a value over Postgres fetches it, and a rule that only asks whether it is there needs none of it.
#[test]
fn a_column_only_tested_for_a_null_is_handed_over_as_the_test() {
    let (using, made) = compiled(LINE, &format!("@scoped and ((keeper and @row(notes, null)) + (room and not @row(notes, null)) + {})", ways()));
    let body = &made[0].body;
    assert!(using.contains("NULLIF(shelves.notes IS NULL, true)") && !using.contains("shelves.notes,") && !using.contains("shelves.notes)"), "{using}");
    let row = using.split_once("ROW(").map_or_else(|| panic!("a row: {using}"), |(_, row)| row.replace("NULL, true", "NULL true"));
    let at = row.split(", ").position(|c| c.starts_with("NULLIF(shelves.notes IS NULL")).unwrap_or_else(|| panic!("{row}")) + 1;
    assert!(body.contains(&format!("demesne_row.f{at} IS NULL")), "read where it is put: {row}: {body}");
}

/// Postgres reads a condition of a PL/pgSQL function when a caller first comes to it, so a wrong name in the last of them would lie
/// there unseen.
#[test]
fn postgres_reads_every_condition_of_the_function_once_it_is_made() {
    let (_, made) = compiled(LINE, &format!("@scoped and (keeper + room + {})", ways()));
    let sql = definers_sql(&made[..1]);
    let (function, after) = sql.split_once("\nDO $demesne$ BEGIN").expect("the block after the function");
    let read = after.replace("''", "'");
    let asked: Vec<&str> = function
        .split("IF (")
        .skip(1)
        .filter_map(|after| after.split_once(") IS NOT TRUE THEN").or_else(|| after.split_once(") THEN")))
        .map(|(test, _)| test)
        .collect();
    assert!(asked.len() > 4 && read.contains("PREPARE demesne_read_first AS SELECT 1 FROM "), "{sql}");
    for test in asked.iter().filter(|test| !test.contains("demesne_opened")) {
        assert!(read.contains(&format!("(({test}) IS TRUE)")), "{test} is read first: {read}");
    }
}

#[test]
fn what_postgres_reads_first_comes_after_every_function() {
    let src = shelf(LINE, &format!("@scoped and (keeper + room + {})", ways()));
    let sql = definers_sql(&Sql::new(&parse(&src).expect("the spec parses")).emit_definers().expect("the functions compile"));
    let last_made = sql.rfind("CREATE OR REPLACE FUNCTION").expect("a function");
    let first_read = sql.find("PREPARE demesne_read_first").expect("a block");
    assert!(last_made < first_read, "{sql}");
}

/// A borrowed rule is asked of one row, by its id: the row is read once, and its conditions one after another.
#[test]
fn a_function_that_asks_a_large_question_of_one_row_reads_the_row_once() {
    for beside in ["", " + some r in marks clear of cleared (@claim(\"desk\", \"back\") and @element prefix \"a\")"] {
        one_row_is_read_once(beside);
    }
}

fn one_row_is_read_once(beside: &str) {
    let clearing = format!("  permission clearing = @within(estate) and ({}{beside}) @rls predicate\n", ways());
    let src = |line: &str| {
        let spec = shelf(line, &format!("@scoped and (keeper + room + {})", ways()));
        let from = spec.find("  permission clearing").expect("the lent rule");
        let to = from + spec[from..].find('\n').expect("its end") + 1;
        format!("{}{clearing}{}", &spec[..from], &spec[to..])
    };
    let made = |line: &str| {
        let src = src(line);
        let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        let fns = Sql::new(&s).emit_definers().expect("the functions compile");
        definers_sql(&[fns.into_iter().find(|f| f.name == "room_can_clearing").unwrap_or_else(|| panic!("the borrow"))])
    };
    let (today, kept) = (made(""), made(LINE));
    assert!(today.contains("EXISTS (SELECT 1 FROM rooms WHERE") && !today.contains("demesne_row"), "{today}");
    assert_eq!(kept.matches("FOR demesne_row IN SELECT rooms.").count(), 1, "{kept}");
    assert_eq!((today.contains("demesne_present"), kept.contains("demesne_present")), (!beside.is_empty(), false), "one copy, whatever the row holds: {kept}");
    for says in ["END LOOP;\nRETURN false;", "SECURITY DEFINER"] {
        assert!(kept.contains(says), "{says}: {kept}");
    }
    assert!(
        !kept.contains("demesne_call")
            && !kept.contains("RETURN (SELECT EXISTS")
            && !kept.contains("RETURN EXISTS")
            && kept.contains("PREPARE demesne_read_first AS "),
        "{kept}"
    );
}

#[test]
fn whether_anything_is_kept_from_a_second_person_is_asked_only_where_the_claims_name_one() {
    let mut src = shelf(LINE, &format!("@scoped and not @excluded(barred, read) and not @excluded(unsigned, read) and (keeper + {})", ways()));
    let people = ["barred member", "unsigned signer"].map(|who| {
        let (name, person) = who.split_once(' ').expect("two words");
        format!(
            "exclusion {name} {{ table bars scoped estate covers what what_id principal who who_id access read stops person {person} kind \"member\" named }}\n"
        )
    });
    src = src.replace(
        "outline whole",
        &format!("subject signer {{ anchor estate; reach self; identifies signed_by; roles none; transient }}\n{}outline whole", people.concat()),
    );
    src = src.replace("  relation keeper", "  excluded by barred covers \"shelf\" id\n  excluded by unsigned covers \"shelf\" id\n  relation keeper");
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    let using = &rls.policies.iter().find(|p| p.name == "shelves_select").expect("the select policy").using;
    let of_the_second = "->> 'signed_by') IS NOT NULL THEN auth.unsigned_any() ELSE false END)";
    assert!(using.contains("(SELECT auth.barred_any())") && using.contains(of_the_second), "both are handed over: {using}");
    assert_eq!((using.matches("unsigned_any").count(), using.matches("(SELECT CASE WHEN ").count()), (1, 1), "{using}");
    let made: Vec<GenFn> = sql.emit_definers().expect("the functions compile").into_iter().filter(|f| f.name.contains("_kept")).collect();
    let [f] = &*made else { panic!("the rule, which needs no other answer: {made:?}") };
    let look_up = "demesne_given_2";
    assert!(!f.body.contains("unsigned_any") && !f.body.contains("current_setting(") && !f.body.contains("demesne_told"), "{}", f.body);
    let asked = |what: &str| f.body.find(what).unwrap_or_else(|| panic!("{what} is asked: {}", f.body));
    assert!(asked(look_up) < asked("auth.shelves_unsigned("), "a row is asked of only where somebody is named: {}", f.body);
    let first = f.body.split_once("BEGIN\n").expect("the body").1.lines().next().expect("its first question");
    assert!(first.starts_with("IF ") && first.contains("demesne_given_1") && first.contains(look_up) && !first.contains("auth."), "{first}");
}

/// The first question of the function, or none where it goes straight to the ways in.
fn light_half(rule: &str) -> Option<String> {
    let (_, made) = compiled(LINE, rule);
    let body = &made.first().unwrap_or_else(|| panic!("a function: {rule}")).body;
    let first = body.split_once("BEGIN\n").expect("the body").1.lines().next().expect("its first line");
    first.strip_prefix("IF ").and_then(|half| half.strip_suffix(" THEN RETURN true; END IF;")).map(str::to_owned)
}

#[test]
fn what_a_way_in_asks_beside_its_calls_is_asked_before_everything_else() {
    let half = light_half(&format!("@scoped and ({} + (@row(claims, null) and (room + keeper)) + (room and {OPEN}))", ways())).expect("a light half");
    assert!(half.contains("(demesne_claims ->> 'sub')") && half.contains("(demesne_claims ->> 'estate_id')"), "{half}");
    assert!(!half.contains("auth.") && !half.contains("demesne_told"), "nothing is called: {half}");
    assert!(!half.contains("'front'"), "a way in for one value of a claim waits its turn: {half}");
    assert!(!half.contains("'open'"), "a way in that needs the room isn't taken for one without it: {half}");
}

/// A question of the elements of a list may be a `CASE`, which once made one condition of every way in beside it.
#[test]
fn a_way_in_asks_its_light_parts_first_beside_a_case_too() {
    let marks = "some r in marks prefix \"a.\" clear of cleared (keeper + room)";
    let rule = format!("@scoped and (({marks}) + keeper + room + {})", ways());
    let (_, made) = compiled(LINE, &rule);
    let body = &made[0].body;
    let case = body.find("CASE WHEN ").unwrap_or_else(|| panic!("the question is a CASE: {body}"));
    assert!(light_half(&rule).is_some_and(|half| half.contains("->> 'sub')") && !half.contains("CASE")), "{body}");
    assert!(body.find("auth.room_can_clearing(").is_some_and(|call| call < case), "a call is asked before a query: {body}");
}

#[test]
fn under_a_not_what_needs_a_call_is_never_taken_for_a_no() {
    let with = |barred: &str| light_half(&format!("@scoped and (keeper + {}) and not {barred}", ways()));
    assert_eq!(with("room"), None);
    assert_eq!(with(&format!("(room + {OPEN})")), None, "the row may be shut and its room still bars it");
    assert_eq!(with(&format!("({OPEN} + (keeper and room and room))")).map(|half| half.contains("'open') IS NOT TRUE")), Some(true));
    let shut = with(&format!("(room and {OPEN})")).expect("a row that isn't open isn't barred, whatever its room says");
    assert!(shut.contains("'open')) IS NOT TRUE") && !shut.contains("auth."), "{shut}");
    assert_eq!(with(&format!("(keeper and not (room and {OPEN}))")), with("(keeper and not room)"), "twice turned round, a call is a no again: neither says");
}

/// Asked first without the answers of the statement, the function says that it needs them and never that the answer is no.
#[test]
fn an_answer_that_is_not_there_yet_is_waited_for() {
    for rule in [
        format!("(keeper + beneath + {})", ways()),
        format!("keeper and not beneath and ({} + room)", ways()),
        format!("keeper and not (beneath + {})", ways()),
    ] {
        let (_, made) = compiled(LINE, &format!("@scoped and {rule}"));
        let f = made.iter().find(|f| f.name == "shelves_select_kept").expect("the rule's function");
        let lines: Vec<&str> = f.body.lines().collect();
        let asked: Vec<usize> = (0..lines.len()).filter(|i| lines[*i].contains(" = ANY (demesne_told)")).collect();
        assert!(!asked.is_empty(), "{rule}: {}", f.body);
        for i in asked {
            assert_eq!(lines[i - 1], "IF demesne_told IS NULL THEN RETURN NULL; END IF;", "{rule}: {}", f.body);
        }
    }
}

/// Ways in of several values of the claim may ask one question: it is asked for a caller of any of them, and of no other.
#[test]
fn an_answer_is_asked_for_every_value_that_needs_it() {
    let two = |one: &str, other: &str| format!("(beneath and ((@claim(\"act\", \"{one}\") and {OPEN}) + (@claim(\"act\", \"{other}\") and {OPEN})))");
    let rule = format!("@scoped and (keeper + {} + {} + {})", two("sort", "move"), two("tidy", "fold"), ways());
    let (_, made) = compiled(LINE, &rule);
    let told = &made.iter().find(|f| f.name == "shelves_select_kept_told").expect("the answers' function").body;
    assert_eq!(told.matches("auth.paths_descendants(").count(), 1, "one question: {told}");
    assert!(told.contains("IF demesne_opened = ANY (ARRAY['fold', 'move', 'sort', 'tidy']) THEN"), "{told}");
}

#[test]
fn the_manifest_lists_what_a_policy_calls_apart_and_reads_the_list_back() {
    let rule = format!("@scoped and (keeper + room + {})", ways());
    let manifest = |line: &str| {
        let s = parse(&shelf(line, &rule)).expect("the spec parses");
        let (sql, mut script) = (Sql::new(&s), String::new());
        sql.write_all_sql(&mut script).expect("the script compiles");
        (sql.manifest().expect("the manifest"), granted_to_policies(&script))
    };
    let (kept, granted) = manifest(LINE);
    let lists = kept.execute.as_ref().expect("the lists");
    assert!(granted.iter().any(|f| f.starts_with("auth.shelves_select_kept(")), "{granted:?}");
    assert_eq!(lists.for_policies.iter().collect::<Vec<_>>(), granted.iter().collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>());
    assert!(lists.revoked.is_disjoint(&lists.for_policies), "{lists:?}");
    assert_eq!(Manifest::from_json(&kept.to_json()).expect("it reads back"), kept);

    let (plain, granted) = manifest("");
    assert!(granted.is_empty() && !plain.to_json().contains("for_policies"), "a spec without the line writes the lists it did");
}

/// Whatever a value holds is asked word for word: the table's own name, a call, a join of conditions or a test.
#[test]
fn a_value_that_reads_like_sql_is_asked_word_for_word() {
    let values =
        ["my docs.read", "/docs.v1", "it's docs.state", "docs.read", "(SELECT auth.f(a))", "a) OR (b", "a AND b", "a IS TRUE", "a IN b", "/* docs.a", "$$"];
    for (value, table) in values.iter().flat_map(|value| [(value, "shelves"), (value, "rooms")]) {
        let value = value.replace("docs", table);
        let said = format!("'{}'", value.replace('\'', "''"));
        let asked = format!("(@claim(\"plan\", \"{value}\") and {OPEN})");
        let (_, made) = compiled(LINE, &format!("@scoped and (keeper + {asked} + {})", ways()));
        let [f] = &*made else { panic!("one function: {made:?}") };
        assert!(f.body.contains(&said), "{said}: {}", f.body);

        let plain = shelf(LINE, &format!("@scoped and (keeper + room + {})", ways()));
        let lent = "@claim(\"act\", \"clear\") and @within(estate)";
        assert_eq!(plain.matches(lent).count(), 1, "{plain}");
        let s = parse(&plain.replace(lent, &format!("@within(estate) and ({asked} + {})", ways()))).expect("the spec parses");
        let lent = Sql::new(&s).emit_definers().expect("the functions compile").into_iter().find(|f| f.name == "room_can_clearing").expect("the borrow");
        assert!(lent.create_sql().contains("demesne_row") != value.contains('$') && lent.create_sql().contains(&said), "{said}: {}", lent.create_sql());
    }
}

fn asked_once(rule: &str) -> (String, Vec<GenFn>) {
    let src = shelf(LINE, rule).replace("on room_id\n", "on room_id asked once at claim room_written\n");
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let using = sql.emit_rls().expect("the policies compile").policies.iter().find(|p| p.name == "shelves_select").expect("the select policy").using.clone();
    (using, sql.emit_definers().expect("the functions compile").into_iter().filter(|f| f.name.contains("_kept")).collect())
}

#[test]
fn a_row_the_claims_name_is_asked_about_once_for_the_statement() {
    let (using, made) = asked_once(&format!("@scoped and (keeper + room + {})", ways()));
    let [rule, once] = &*made else { panic!("the rule and its answers: {made:?}") };
    assert_eq!((rule.name.as_str(), once.name.as_str()), ("shelves_select_kept", "shelves_select_kept_once"));
    assert_eq!((using.matches("(SELECT auth.shelves_select_kept_once(").count(), using.matches(", NULL::text[], ROW(").count()), (1, 1), "{using}");
    assert_eq!(rule.body.matches("room_can_clearing(").count(), 1, "called for any other row alone: {}", rule.body);
    assert!(
        rule.body.contains(" = ANY (demesne_once) THEN true WHEN '0-' || demesne_row.f")
            && rule.body.contains(" = ANY (demesne_once) THEN false ELSE auth.room_can_clearing(demesne_row.f"),
        "{}",
        rule.body
    );
    assert_eq!(once.body.matches("room_can_clearing(").count(), 1, "{}", once.body);
}

/// The answers of the named row come before the statement's others, which most callers never need.
#[test]
fn the_named_row_s_answers_come_before_the_statement_s_others() {
    let (using, made) = asked_once(&format!("@scoped and (keeper + room + beneath + {})", ways()));
    assert_eq!(made.len(), 3, "the rule and both kinds of answer: {made:?}");
    let at = |text: &str| using.find(text).unwrap_or_else(|| panic!("no {text}: {using}"));
    assert!(at("NULL::text[], NULL::text[], ROW(") < at("_kept_once("), "{using}");
    assert!(at("_kept_once(") < at("_kept_told("), "{using}");
}

/// A function would ask of every row the setting names again for each row it judges. A policy asks once a statement.
#[test]
fn a_rule_that_asks_the_named_rows_together_stays_in_its_policy() {
    let rule = format!("@scoped and (keeper + room + {})", ways());
    let words = " asked together in setting rooms_named";
    for (words, stays) in [("", false), (words, true), (" asked once at claim room_written and together in setting rooms_named", true)] {
        let src = shelf(LINE, &rule).replace("on room_id\n", &format!("on room_id{words}\n"));
        let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        let sql = Sql::new(&s);
        let using = sql.emit_rls().expect("the policies compile").policies.iter().find(|p| p.name == "shelves_select").expect("a policy").using.clone();
        let made = sql.emit_definers().expect("the functions compile");
        assert_eq!(made.iter().any(|f| f.name.starts_with("shelves_select_kept")), !stays, "{words:?}: {using}");
        assert_eq!(using.contains("room_id IN (SELECT auth.room_can_clearing_named_in_rooms_named())"), stays, "{words:?}: {using}");
        let told: Vec<String> = validate_warnings(&s).iter().map(ToString::to_string).filter(|w| w.contains("stays in its policy")).collect();
        assert_eq!(told.len(), usize::from(stays), "{words:?}: {told:?}");
        assert!(told.iter().all(|w| w.contains("`asked together in setting`") && w.contains("shelves_select (")), "{told:?}");
    }
}
