use postgres::{Client, NoTls};

const ROWS: &str = "demesne_own_key_rows";
const AUTH: &str = "demesne_own_key_auth";

const RULES: &str = r#"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject picked { anchor estate; reach self; identifies picks; roles none; transient set }
object part {
  table docs
  pk root_id
  scoped estate
  relation named: picked via id
  permission carried = @within(estate) and named @rls predicate
}
object doc {
  table docs
  scoped estate
  relation owner: member via owner_id
  relation named: picked via id
  relation whole: member via object part->carried on id
  permission view = owner @rls maps select
  permission seen = @within(estate) and (named + whole) @rls predicate
  projection docs_with_wholes(id text) = @within(estate) and (named + whole)
  projection docs_for_an_act(id text) = @within(estate) and ((@claim("act", "join") and whole) + named)
  projection docs_owned_or_whole(id text) = @within(estate) and (owner + whole)
  projection docs_not_whole(id text) = @within(estate) and not whole
}
object note {
  table notes
  scoped estate
  relation of: member via object doc->seen on doc_id
  permission view = of @rls maps select
  projection notes_of_wholes(id text) = @within(estate) and of
  projection notes_kept(id text) keeps one plan = @within(estate) and of
  projection notes_without(id text) keeps one plan = @within(estate) and not of
  projection notes_by_the_row(id text) = @within(estate) and not of
}
"#;

const LISTED: &str = "docs.id = ANY(ARRAY(SELECT demesne_borrowed.key FROM demesne_rule_0 demesne_borrowed WHERE demesne_borrowed.key IS NOT NULL))";
const ASKED: &str = "EXISTS (SELECT 1 FROM demesne_rule_0 demesne_borrowed WHERE demesne_borrowed.key = docs.id)";

fn install(db: &mut Client) -> Vec<demesne_emit_sql::GenFn> {
    install_in(db, ROWS, AUTH)
}

fn install_in(db: &mut Client, rows: &str, auth: &str) -> Vec<demesne_emit_sql::GenFn> {
    let s = demesne_syntax::parse(&format!("definers schema \"{auth}\"\ntables schema \"{rows}\"\n{RULES}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let defs = demesne_emit_sql::Sql::new(&s).emit_definers().expect("the definers compile");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         SET search_path = {rows};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text NOT NULL, root_id text, owner_id text);
         INSERT INTO docs SELECT 'd' || n, CASE WHEN n % 10 = 0 THEN 'e2' ELSE 'e1' END, CASE WHEN n % 2 = 0 THEN 'd' || (n / 2) END, 'u' || (n % 50)
           FROM generate_series(1, 6000) n;
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text NOT NULL, doc_id text);
         INSERT INTO notes SELECT 'n' || n, 'e1', CASE WHEN n % 5 > 0 THEN 'd' || n END FROM generate_series(1, 6000) n;
         CREATE INDEX ON notes (doc_id);
         ANALYZE docs; ANALYZE notes;"
    ))
    .expect("fresh schemas and a table");
    db.batch_execute(&demesne_emit_sql::definers_sql(&defs)).expect("the functions are made");
    defs
}

fn shown(db: &mut Client, function: &str) -> Vec<String> {
    shown_by(db, AUTH, function)
}

fn shown_by(db: &mut Client, auth: &str, function: &str) -> Vec<String> {
    let rows = db.query(&format!("SELECT id FROM {auth}.{function}() ORDER BY id"), &[]).unwrap_or_else(|e| panic!("{function}: {e:?}"));
    rows.iter().map(|r| r.get(0)).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_borrowed_row_looked_up_by_its_key_is_the_row_asked_for_one_by_one() {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    let mut db = Client::connect(&url, NoTls).expect("connect");
    let defs = install(&mut db);
    let made = |name: &str| defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name}")).clone();
    let changed = ["docs_with_wholes", "docs_for_an_act", "notes_of_wholes"];
    for name in changed {
        let sql = made(name).create_sql();
        assert_eq!(sql.matches(LISTED).count(), 1, "{sql}");
        let twin = sql.replace(LISTED, ASKED).replace(&format!("{AUTH}.{name}("), &format!("{AUTH}.{name}_asked("));
        db.batch_execute(&twin).unwrap_or_else(|e| panic!("{e:?}\n{twin}"));
    }
    for name in ["docs_owned_or_whole", "docs_not_whole"] {
        assert!(made(name).body.contains(ASKED) && !made(name).body.contains("demesne_borrowed.key IS NOT NULL"), "{}", made(name).body);
    }

    let most = format!("[{}]", (1..=3000).map(|n| format!("\"d{}\"", n * 2)).collect::<Vec<_>>().join(","));
    let lists = ["", "[]", "[null]", r#"["d1"]"#, r#"["d8"]"#, r#"["d8", null, "d1", "nowhere"]"#, r#"["d20"]"#, r#"["d18"]"#, r#"["d40", "d5996"]"#, &most];
    let mut seen = 0;
    for (list, act) in lists.iter().flat_map(|list| ["join", "part"].map(|act| (list, act))) {
        let picks = if list.is_empty() { String::new() } else { format!(r#","picks":{list}"#) };
        let claims = format!(r#"{{"sub":"u1","estate_id":"e1","act":"{act}"{picks}}}"#);
        db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&claims]).expect("the claims");
        for name in changed {
            let (looked_up, asked) = (shown(&mut db, name), shown(&mut db, &format!("{name}_asked")));
            assert_eq!(looked_up, asked, "{name}: {act} {list:.60}");
            seen += looked_up.len();
        }
    }
    assert!(seen > 6000, "rows were compared: {seen}");

    db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&r#"{"sub":"u1","estate_id":"e1","act":"join","picks":["d8"]}"#]).expect("the claims");
    assert_eq!(shown(&mut db, "docs_with_wholes"), ["d4", "d8"], "the one named and the one it is a part of");
    assert_eq!(shown(&mut db, "notes_of_wholes"), ["n4", "n8"], "the notes of those two");
    let mut plan = |body: &str| {
        let lines = db.query(&format!("EXPLAIN {}", body.trim()), &[]).unwrap_or_else(|e| panic!("{e:?}\n{body}"));
        lines.iter().map(|r| r.get::<_, String>(0)).collect::<Vec<_>>().join("\n")
    };
    for name in ["docs_with_wholes", "notes_of_wholes"] {
        let body = made(name).body;
        assert!(!plan(&body).contains("Seq Scan"), "an index finds the rows:\n{}", plan(&body));
    }
    let asked = made("docs_with_wholes").body.replace(LISTED, ASKED);
    assert!(plan(&asked).contains("Seq Scan on docs"), "asked one by one, the whole table is read");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_projection_that_keeps_one_plan_answers_every_caller_as_one_that_plans_for_each() {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    let mut db = Client::connect(&url, NoTls).expect("connect");
    let defs = install_in(&mut db, "demesne_one_plan_rows", "demesne_one_plan_auth");
    let body = &defs.iter().find(|d| d.name == "notes_kept").expect("the projection").body;
    assert!(body.contains("RETURN QUERY") && !body.contains("EXISTS (SELECT 1 FROM demesne_rule_"), "each borrow is a list of few keys:\n{body}");
    let without = &defs.iter().find(|d| d.name == "notes_without").expect("the projection").body;
    assert!(without.contains("demesne_borrowed.key = notes.doc_id"), "what keeps out is asked of the row:\n{without}");
    let callers =
        [("", "e1"), ("[]", "e1"), ("[null]", "e1"), (r#"["d8"]"#, "e1"), (r#"["d8",null,"d1","nowhere"]"#, "e1"), (r#"["d20"]"#, "e2"), (r#"["d20"]"#, "e1")];
    let mut seen = 0;
    for _ in 0..2 {
        for (list, estate) in callers {
            let picks = if list.is_empty() { String::new() } else { format!(r#","picks":{list}"#) };
            db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&format!(r#"{{"sub":"u1","estate_id":"{estate}"{picks}}}"#)])
                .expect("the claims");
            for (kept, planned) in [("notes_kept", "notes_of_wholes"), ("notes_without", "notes_by_the_row")] {
                let answer = shown_by(&mut db, "demesne_one_plan_auth", kept);
                assert_eq!(answer, shown_by(&mut db, "demesne_one_plan_auth", planned), "{kept}: {estate} {list}");
                seen += answer.len();
            }
        }
    }
    assert!(seen > 6000, "rows were compared: {seen}");
}
