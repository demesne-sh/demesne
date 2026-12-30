use postgres::{Client, NoTls};

const ROWS: &str = "demesne_edges_of_a_set_rows";
const AUTH: &str = "demesne_edges_of_a_set_auth";
const CALLER: &str = "demesne_edges_of_a_set_caller";

const NEVER_SAID: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member"}"#;
const SAID_AS_NULL: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":null}"#;
const NO_ONE_BEFORE: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":[]}"#;
const ONCE_ANN: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":["zed","ann"]}"#;
const ONCE_ANN_AS_TEXT: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":"[\"ann\"]"}"#;
const SOMEBODY_ELSE: &str = r#"{"sub":"cat","estate_id":"e1","kind":"member","were":["zed",null]}"#;
const ONCE_ANN_AND_UNKNOWN: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":["ann",null]}"#;
const ONCE_UNKNOWN: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":[null]}"#;
const ANN: &str = r#"{"sub":"ann","estate_id":"e1","kind":"member"}"#;

fn object(name: &str, view: &str) -> String {
    format!(
        "object {name} {{
  table {name}s
  scoped estate
  relation named: member via edge edges(who_id, what_id) key rule where kind = \"person\"
  relation named_before: past_self via edge edges(who_id, what_id) key rule where kind = \"person\"
  relation slotted: member via edge edges(who_id, what_id) key rule slot slot
  relation slotted_before: past_self via edge edges(who_id, what_id) key rule slot slot
  permission view = {view} @rls maps select
}}
"
    )
}

fn spec() -> String {
    let barred = "some r in rules_live (@kind(\"member\") and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"named\") and (slotted + slotted_before)))";
    format!(
        "definers schema \"{AUTH}\"
tables schema \"{ROWS}\"
topology {{ level estate }}
subject member {{ anchor estate; reach self; identifies sub; roles none }}
subject past_self {{ anchor estate; reach self; identifies were; roles none; transient set }}
object held_note {{
  table held_notes
  scoped estate
  relation keeper: member via keeper_id
  relation hidden: past_self via hidden_from
  permission view = keeper and not hidden @rls maps select
}}
{}{}{}{}{}",
        object("barred_note", barred),
        object("excused_note", "some r in rules_live (@kind(\"member\") and not (named + (named_before and not @claim(\"were\", null))))"),
        object("shelved_note", &barred.replace("slotted_before", "(slotted_before and not @claim(\"were\", null))")),
        object("other_note", "some r in rules_live (@kind(\"member\") and not (named + named_before))"),
        object("named_note", "some r in rules_live (named + named_before)"),
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to ask the edges of a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let s = demesne_syntax::parse(&spec()).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "SELECT pg_advisory_lock(hashtext('{ROWS}')); DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE barred_notes (id text PRIMARY KEY, estate_id text, rules_live text[]);
         CREATE TABLE other_notes (LIKE barred_notes INCLUDING ALL);
         CREATE TABLE excused_notes (LIKE barred_notes INCLUDING ALL);
         CREATE TABLE shelved_notes (LIKE barred_notes INCLUDING ALL);
         CREATE TABLE named_notes (LIKE barred_notes INCLUDING ALL);
         CREATE TABLE held_notes (id text PRIMARY KEY, estate_id text, keeper_id text, hidden_from text);
         INSERT INTO held_notes VALUES ('from_ann', 'e1', 'bea', 'ann'), ('from_dan', 'e1', 'bea', 'dan'), ('of_cat', 'e1', 'cat', 'dan');
         CREATE TABLE edges (who_id text, what_id text, rule text, slot text, kind text);
         CREATE TABLE rule_slots (rule text, role text, kind text, slot text);
         INSERT INTO barred_notes VALUES ('of_ann', 'e1', '{{x}}'), ('of_bea', 'e1', '{{x}}'), ('of_nobody', 'e1', '{{x}}'),
           ('of_ann_elsewhere', 'e1', '{{x}}'), ('far', 'e2', '{{x}}');
         INSERT INTO other_notes SELECT * FROM barred_notes;
         INSERT INTO excused_notes SELECT * FROM barred_notes;
         INSERT INTO shelved_notes SELECT * FROM barred_notes;
         INSERT INTO named_notes SELECT * FROM barred_notes;
         INSERT INTO rule_slots VALUES ('x', 'except', 'named', 'owner');
         INSERT INTO edges VALUES ('ann', 'of_ann', 'x', 'owner', 'person'), ('bea', 'of_bea', 'x', 'owner', 'person'), (NULL, 'of_nobody', 'x', 'owner', 'person'),
           ('ann', 'of_ann_elsewhere', 'y', 'owner', 'person'), ('ann', 'of_ann_elsewhere', 'x', 'editor', 'team'), ('ann', 'far', 'x', 'owner', 'person');"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER}"))
        .expect("the caller's grants");
    db
}

fn read(db: &mut Client, table: &str, claims: &str) -> Vec<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller's role");
    let found = tx.query(&format!("SELECT id FROM {ROWS}.{table} ORDER BY id"), &[]).unwrap_or_else(|e| panic!("{table} for {claims}: {e}"));
    let ids = found.iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    ids
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_edge_naming_any_id_the_claim_lists_is_the_callers_own() {
    let mut db = connect();
    for claims in [ONCE_ANN, ONCE_ANN_AS_TEXT] {
        for table in ["barred_notes", "other_notes"] {
            assert_eq!(
                read(&mut db, table, claims),
                ["of_ann_elsewhere", "of_nobody"],
                "{table}: whoever was ann is refused what ann is refused, for {claims}"
            );
        }
        assert_eq!(read(&mut db, "named_notes", claims), ["of_ann", "of_bea"], "and is let in where ann is, for {claims}");
    }
    for table in ["barred_notes", "other_notes"] {
        assert_eq!(read(&mut db, table, NO_ONE_BEFORE), ["of_ann", "of_ann_elsewhere", "of_nobody"], "{table}: no earlier id matches no edge");
        for claims in [NEVER_SAID, SAID_AS_NULL, ONCE_UNKNOWN, ONCE_ANN_AND_UNKNOWN, SOMEBODY_ELSE] {
            assert_eq!(
                read(&mut db, table, claims),
                [] as [&str; 0],
                "{table}: an exclusion refuses a request that does not say who else its caller was, for {claims}"
            );
        }
    }
    for (claims, want) in [
        (NO_ONE_BEFORE, vec!["from_ann", "from_dan"]),
        (ONCE_ANN, vec!["from_dan"]),
        (ONCE_ANN_AS_TEXT, vec!["from_dan"]),
        (NEVER_SAID, vec![]),
        (SAID_AS_NULL, vec![]),
        (ONCE_UNKNOWN, vec![]),
        (ONCE_ANN_AND_UNKNOWN, vec![]),
    ] {
        assert_eq!(read(&mut db, "held_notes", claims), want, "a column answers as an edge does, for {claims}");
    }
    assert_eq!(read(&mut db, "named_notes", ONCE_ANN_AND_UNKNOWN), ["of_ann", "of_bea"], "where the list widens, what is known counts");
    assert_eq!(read(&mut db, "named_notes", ONCE_UNKNOWN), ["of_bea"], "and what is unknown admits nobody");
    for table in ["excused_notes", "shelved_notes"] {
        assert_eq!(read(&mut db, table, NEVER_SAID), ["of_ann", "of_ann_elsewhere", "of_nobody"], "{table}: the rule says an absent list is nobody");
        assert_eq!(read(&mut db, table, ONCE_ANN), ["of_ann_elsewhere", "of_nobody"], "{table}");
    }
    for claims in [NO_ONE_BEFORE, NEVER_SAID, SAID_AS_NULL] {
        assert_eq!(read(&mut db, "named_notes", claims), ["of_bea"], "{claims}");
    }
    for table in ["barred_notes", "other_notes"] {
        let ann = ANN.replace('}', ",\"were\":[]}");
        assert_eq!(read(&mut db, table, &ann), ["of_ann_elsewhere", "of_bea", "of_nobody"], "{table}");
    }
    assert_eq!(read(&mut db, "named_notes", SOMEBODY_ELSE), [] as [&str; 0]);
    assert_eq!(read(&mut db, "named_notes", ANN), ["of_ann"]);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_claim_that_is_no_list_stops_the_read() {
    let mut db = connect();
    for were in ["\"ann\"", "{\"ann\":true}"] {
        let claims = format!("{{\"sub\":\"bea\",\"estate_id\":\"e1\",\"kind\":\"member\",\"were\":{were}}}");
        let mut tx = db.transaction().expect("a transaction");
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller's role");
        assert!(tx.query(&format!("SELECT id FROM {ROWS}.other_notes"), &[]).is_err(), "{claims}");
        tx.rollback().expect("rollback");
    }
}
