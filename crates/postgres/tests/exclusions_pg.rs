use postgres::{Client, NoTls, Transaction};

const ROWS: &str = "demesne_bars_rows";
const AUTH: &str = "demesne_bars_auth";
const CALLER: &str = "demesne_bars_caller";

const SPEC: &str = r#"topology { level platform virtual level estate parent platform level space parent estate }
vocabulary staff { permission docs:read permission docs:write implies docs:read preset keeper @ estate = docs:write }
rolestore staff {
  assignments holdings
  subject     person_id
  scope       estate_id space_id
  rolejoin    role_id roles id key
  revoked     revoked_at
  permissions permissions
}
subject staff { anchor estate; reach self; identifies sub; roles configurable staff; binds admin }
closure paths(anc, des) base spaces(id, parent_id)
exclusion barred {
  table bars
  scoped estate
  covers what what_id
  principal who who_id
  until ends_at
  narrowed topic_id
  access read stops_read, write stops_write
  person staff
  kind "staff" named
  kind "team" held teams_held by staff
  kind "crew" held crews_held
  kind "guild" member via guild_members(person_id, space_id) where status = "active" through closure paths
}
object doc {
  table docs
  scoped estate
  relation owner: staff via owner_id
  relation grantee: staff via grant doc_grants(doc_id, principal_kind, principal_id, access) role "team" held teams_held anyone "anyone" read admits write
  excluded by barred covers "doc" id, "owner" owner_id, "space" space_id through closure paths, "estate" estate_id spares owner_id narrowed topic_id scopes for read as barred_scopes
  permission view = owner + grantee:read @rls maps select
  permission add  = @scoped @rls maps insert
  permission edit = owner + grantee:write @rls maps update
  require view = not @excluded(barred, read)
  require add  = not @excluded(barred, write)
  require edit = not @excluded(barred, read) and not @excluded(barred, write)
  projection in_the_estate(id text) = @claim("act", "find") and not @excluded(barred, read)
  projection for_all(id text) = @claim("act", "find") and not @excluded(barred, read, anyone)
  projection covered(id text) unexcluded barred "it says that a row is covered, and names nobody" = @claim("act", "find") and @excluded(barred, read, anyone)
  projection taken(id text) unexcluded barred "whether an id is taken is the same for everybody" = @claim("act", "find")
}
object doc_line {
  table docs
  scoped estate
  relation seen: staff via object doc->view on id
  permission line = @scoped and seen @rls predicate
  projection lines(id text) = seen
}
object doc_moved {
  table docs
  scoped estate
  excluded by barred covers "sheet" id
  permission moved = @scoped @rls predicate
  require moved = @claim("act", "merge") and @unexcluded(barred, "a merge moves every row") or not @excluded(barred, read)
}
object doc_mover {
  table docs
  scoped estate
  relation movable: staff via object doc_moved->moved on id
  projection moves(id text) = movable
}
object person {
  table people
  scoped estate wildcard
  excluded by barred covers "owner" id spares id
  projection people_open(id text) = @claim("act", "find") and not @excluded(barred, read)
  projection people_open_to_all(id text) = @claim("act", "find") and not @excluded(barred, read, anyone)
}
object person_met_anywhere {
  table people
  scoped platform
  excluded by barred covers "owner" id spares id within claims
  projection people_met_anywhere(id text) = @claim("act", "find") and not @excluded(barred, read)
}
object person_met {
  table people
  scoped estate wildcard
  excluded by barred covers "owner" id spares id within claims
  projection people_met(id text) = @claim("act", "find") and not @excluded(barred, read)
  projection people_met_by_all(id text) = @claim("act", "find") and not @excluded(barred, read, anyone)
}
object remark {
  table remarks
  scoped estate
  relation on_doc: staff via object doc_line->line on doc_id
  relation on_page: staff via object doc->view on doc_id asked together in setting docs_named
  permission view = @scoped and on_doc and on_page @rls maps select
}
"#;

const ANN: &str = r#"{"sub":"ann","estate_id":"e1","teams_held":["t1"],"crews_held":["c1"]}"#;
const BOB: &str = r#"{"sub":"bob","estate_id":"e1","teams_held":[],"crews_held":[]}"#;
const NOBODY: &str = r#"{"estate_id":"e1"}"#;

struct Bar {
    what: (&'static str, &'static str),
    who: (&'static str, &'static str),
    rest: &'static str,
}

const fn bar(what: (&'static str, &'static str), who: (&'static str, &'static str)) -> Bar {
    Bar { what, who, rest: "'e1', NULL, NULL, true, true" }
}

impl Bar {
    const fn with(self, rest: &'static str) -> Bar {
        Bar { rest, ..self }
    }

    fn insert(&self) -> String {
        let ((what, what_id), (who, who_id), rest) = (self.what, self.who, self.rest);
        format!(
            "INSERT INTO {ROWS}.bars (what, what_id, who, who_id, estate_id, ends_at, topic_id, stops_read, stops_write) VALUES ('{what}', '{what_id}', '{who}', '{who_id}', {rest})"
        )
    }
}

const THE_DOC: (&str, &str) = ("doc", "d1");
const NAMED: (&str, &str) = ("staff", "ann");

fn install(db: &mut Client, spec: &str) {
    db.batch_execute("SELECT pg_advisory_lock(55918)").expect("one test at a time");
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{spec}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE spaces (id text PRIMARY KEY, parent_id text);
         CREATE TABLE paths (anc text, des text, PRIMARY KEY (anc, des));
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, space_id text, owner_id text, topic_id text, body text);
         CREATE TABLE people (id text PRIMARY KEY, estate_id text);
         CREATE TABLE remarks (id text PRIMARY KEY, estate_id text, doc_id text);
         CREATE TABLE doc_grants (doc_id text, principal_kind text, principal_id text, access text);
         CREATE TABLE roles (id text PRIMARY KEY, key text, permissions text[]);
         CREATE TABLE holdings (person_id text, role_id text, estate_id text, space_id text, revoked_at timestamptz);
         CREATE TABLE guild_members (person_id text, space_id text, status text);
         CREATE TABLE bars (what text, what_id text, who text, who_id text, estate_id text, ends_at timestamptz, topic_id text, stops_read boolean, stops_write boolean);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), sql.triggers_sql(), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE, DELETE ON {ROWS}.docs, {ROWS}.remarks TO {CALLER};
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {AUTH} TO {CALLER}; SET search_path = {ROWS};
         INSERT INTO spaces VALUES ('s1', NULL), ('s2', 's1'), ('s3', NULL);
         INSERT INTO paths VALUES ('s1','s1'), ('s1','s2'), ('s2','s2'), ('s3','s3') ON CONFLICT DO NOTHING;
         INSERT INTO docs VALUES ('d1', 'e1', 's2', 'bob', 'p1', 'first'), ('open', 'e1', NULL, 'bob', NULL, 'first');
         INSERT INTO people VALUES ('ann', NULL), ('bob', NULL), ('cat', 'e1'), ('dan', NULL), ('eli', 'e2');
         INSERT INTO remarks VALUES ('r1', 'e1', 'd1');
         INSERT INTO doc_grants VALUES ('d1', 'staff', 'ann', 'write'), ('d1', 'staff', 'cat', 'read'), ('d1', 'team', 't1', 'read'), ('open', 'anyone', NULL, 'read');
         INSERT INTO roles VALUES ('t1', 'one', '{{}}'), ('t2', 'two', '{{}}');
         INSERT INTO holdings VALUES ('ann', 't1', 'e1', NULL, NULL), ('cat', 't1', 'e1', 's2', NULL), ('dan', 't1', 'e1', NULL, now());
         INSERT INTO guild_members VALUES ('ann', 's2', 'active'), ('ann', 's3', 'left');"
    ))
    .expect("grants and rows");
}

fn as_caller(tx: &mut Transaction<'_>, claims: &str) {
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
}

fn under<T>(db: &mut Client, bars: &[Bar], claims: &str, ask: impl FnOnce(&mut Transaction<'_>) -> T) -> T {
    let mut tx = db.transaction().expect("a transaction");
    for b in bars {
        tx.batch_execute(&b.insert()).expect("the exclusion");
    }
    as_caller(&mut tx, claims);
    the_named_answer_as_each_does(&mut tx);
    let answer = ask(&mut tx);
    tx.rollback().expect("rollback");
    answer
}

fn the_named_answer_as_each_does(tx: &mut Transaction<'_>) {
    let named = format!("{AUTH}.doc_can_view_named_in_docs_named");
    let there = tx.query_one("SELECT to_regproc($1) IS NOT NULL", &[&named]).expect("the catalogue");
    if !there.get::<_, bool>(0) {
        return;
    }
    let ids = "ARRAY['d1', 'open', 'nobodys']";
    let set = format!("SELECT set_config('request.docs_named', to_jsonb({ids})::text, true)");
    tx.query_one(&set, &[]).expect("the rows named");
    let mut asked = |sql: &str| -> Vec<String> { tx.query(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).iter().map(|r| r.get(0)).collect() };
    let each = asked(&format!("SELECT i FROM unnest({ids}) i WHERE {AUTH}.doc_can_view(i) ORDER BY 1"));
    assert_eq!(asked(&format!("SELECT i FROM {named}() i ORDER BY 1")), each, "the named are judged together as each is alone");
}

fn wrote(done: Result<u64, postgres::Error>, what: &str) -> bool {
    match done {
        Ok(n) => n == 1,
        Err(e) => {
            assert_eq!(e.code().map(postgres::error::SqlState::code), Some("42501"), "{what}: {e}");
            false
        }
    }
}

fn reads(db: &mut Client, bars: &[Bar], claims: &str, doc: &str) -> bool {
    under(db, bars, claims, |tx| tx.query("SELECT id FROM docs WHERE id = $1", &[&doc]).expect("a read").len() == 1)
}

fn changes(db: &mut Client, bars: &[Bar], claims: &str) -> bool {
    under(db, bars, claims, |tx| wrote(tx.execute("UPDATE docs SET body = 'second' WHERE id = 'd1'", &[]), "an update"))
}

fn adds(db: &mut Client, bars: &[Bar], claims: &str, space: &str) -> bool {
    under(db, bars, claims, |tx| wrote(tx.execute("INSERT INTO docs VALUES ('new', 'e1', $1, NULL, NULL, 'x')", &[&space]), "an insert"))
}

fn rows(db: &mut Client, bars: &[Bar], claims: &str, function: &str) -> Vec<(String, Option<String>)> {
    under(db, bars, claims, |tx| {
        let sql = format!("SELECT DISTINCT principal_kind, principal_id FROM {AUTH}.{function}('d1') ORDER BY 1, 2");
        tx.query(&sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).iter().map(|r| (r.get(0), r.get(1))).collect()
    })
}

fn pairs(want: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    want.iter().map(|(kind, id)| ((*kind).to_string(), Some((*id).to_string()))).collect()
}

fn connect() -> Client {
    connect_with(SPEC)
}

fn connect_with(spec: &str) -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the exclusion checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db, spec);
    db
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_exclusion_keeps_whom_it_names_from_what_it_covers_and_nobody_else() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");

    assert!(reads(&mut db, &[], ANN, "d1") && changes(&mut db, &[], ANN) && adds(&mut db, &[], ANN, "s2"), "with no exclusion the grant stands");

    let covers = [
        ("the row itself", bar(THE_DOC, NAMED), false),
        ("another row", bar(("doc", "d2"), NAMED), true),
        ("what the owner owns", bar(("owner", "bob"), NAMED), false),
        ("what another owns", bar(("owner", "cat"), NAMED), true),
        ("the row's space", bar(("space", "s2"), NAMED), false),
        ("the space above", bar(("space", "s1"), NAMED), false),
        ("a space beside", bar(("space", "s3"), NAMED), true),
        ("the estate", bar(("estate", "e1"), NAMED), false),
        ("the id under another kind", bar(("space", "d1"), NAMED), true),
        ("an exclusion of another estate", bar(THE_DOC, NAMED).with("'e2', NULL, NULL, true, true"), true),
        ("the row's topic", bar(("estate", "e1"), NAMED).with("'e1', NULL, 'p1', true, true"), false),
        ("another topic", bar(("estate", "e1"), NAMED).with("'e1', NULL, 'p2', true, true"), true),
        ("one still to end", bar(THE_DOC, NAMED).with("'e1', now() + interval '1 hour', NULL, true, true"), false),
        ("one that has ended", bar(THE_DOC, NAMED).with("'e1', now() - interval '1 second', NULL, true, true"), true),
        ("another person", bar(THE_DOC, ("staff", "cat")), true),
        ("a team they hold", bar(THE_DOC, ("team", "t1")), false),
        ("a team they don't", bar(THE_DOC, ("team", "t2")), true),
        ("a crew they are in", bar(THE_DOC, ("crew", "c1")), false),
        ("a crew they are not", bar(THE_DOC, ("crew", "c2")), true),
        ("the guild they are in", bar(THE_DOC, ("guild", "s2")), false),
        ("the guild above it", bar(THE_DOC, ("guild", "s1")), false),
        ("a guild they left", bar(THE_DOC, ("guild", "s3")), true),
        ("a kind nobody declared", bar(THE_DOC, ("club", "ann")), true),
    ];
    for (what, b, want) in covers {
        let bars = [b];
        assert_eq!(reads(&mut db, &bars, ANN, "d1"), want, "read: {what}");
        assert_eq!(changes(&mut db, &bars, ANN), want, "update: {what}");
    }

    let write_only = [bar(THE_DOC, NAMED).with("'e1', NULL, NULL, false, true")];
    assert!(reads(&mut db, &write_only, ANN, "d1") && !changes(&mut db, &write_only, ANN), "one that takes only the write leaves the read");
    assert!(!adds(&mut db, &[bar(("space", "s1"), NAMED)], ANN, "s2"), "a new row is judged by its own columns");
    assert!(adds(&mut db, &[bar(("space", "s1"), NAMED)], ANN, "s3"), "a new row elsewhere is not");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_gate_opens_for_whom_a_standing_exclusion_names_and_for_nobody_else() {
    the_gate_opens_for_whom_it_names(&mut connect());
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_gate_that_answers_early_opens_for_the_same() {
    let mut db = connect_with(&kept_whole());
    let made: String =
        db.query_one("SELECT prosrc FROM pg_proc WHERE proname = 'barred_any' AND pronamespace = $1::text::regnamespace", &[&AUTH]).expect("the gate").get(0);
    assert_eq!(made.matches("RETURN false;").count(), 2, "somebody nobody named, and nothing excluded:\n{made}");
    the_gate_opens_for_whom_it_names(&mut db);
}

fn kept_whole() -> String {
    let claims = (0..10).map(|n| format!(" and not @claim(\"c{n}\", \"no\")")).collect::<Vec<_>>().concat();
    let small = "permission add  = @scoped @rls";
    assert!(SPEC.contains(small), "the rule made large");
    let spec = SPEC.replace(small, &format!("permission add  = @scoped{claims} @rls"));
    format!("outline whole claim act except \"find\"\n{spec}")
}

/// Asked by kind or all at once, the gate gives one answer, whatever the claims say and don't.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_gate_asked_by_kind_answers_as_the_one_that_looks_at_every_exclusion() {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    let mut plain = demesne_emit_sql::Sql::new(&s).emit_definers().expect("the definers compile");
    plain.retain(|f| f.name == "barred_any");
    plain[0].name = "barred_any_plain".to_owned();
    assert!(plain[0].body.contains(" ? x.who_id::text"), "the one that looks at every exclusion: {}", plain[0].body);
    let mut db = connect_with(&kept_whole());
    db.batch_execute(&format!("{}\nGRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {AUTH} TO {CALLER};", demesne_emit_sql::definers_sql(&plain))).expect("both gates");
    let held = [
        r#""teams_held":["t1"],"crews_held":["c1"]"#,
        r#""teams_held":[],"crews_held":[]"#,
        r#""teams_held":["t2","t1","t1",null],"crews_held":["c2"]"#,
        r#""teams_held":[1,"t2",["t1"],{"t1":1},true],"crews_held":[7,1.5]"#,
        r#""teams_held":null,"crews_held":[]"#,
        r#""crews_held":[]"#,
        r#""teams_held":[]"#,
        r#""teams_held":"t1","crews_held":[]"#,
        r#""teams_held":{"t1":1},"crews_held":7"#,
        r#""teams_held":["","it's","a\"b","\\"],"crews_held":[]"#,
    ];
    let who = [
        r#""sub":"ann","estate_id":"e1","#,
        r#""sub":"bob","estate_id":"e1","#,
        r#""sub":"ann","estate_id":"e2","#,
        r#""sub":"ann","#,
        r#""sub":null,"estate_id":"e1","#,
        r#""estate_id":"e1","#,
    ];
    let whom = [
        NAMED,
        ("staff", "bob"),
        ("team", "t1"),
        ("team", "t2"),
        ("team", "1"),
        ("team", ""),
        ("team", "it''s"),
        ("team", "a\"b"),
        ("team", "\\"),
        ("crew", "c1"),
        ("crew", "7"),
        ("guild", "s1"),
        ("guild", "s2"),
        ("guild", "s3"),
        ("club", "ann"),
    ];
    let rests = [
        "'e1', NULL, NULL, true, true",
        "'e1', now() + interval '1 hour', 'p2', false, true",
        "'e1', now() - interval '1 second', NULL, true, true",
        "'e2', NULL, NULL, true, true",
    ];
    let mut told = [0, 0];
    let mut both = |bars: &[Bar], claims: &str| {
        let mut tx = db.transaction().expect("a transaction");
        for b in bars {
            tx.batch_execute(&b.insert()).expect("the exclusion");
        }
        as_caller(&mut tx, claims);
        let row = tx.query_one(&format!("SELECT {AUTH}.barred_any(), {AUTH}.barred_any_plain()"), &[]).expect("both answers");
        let (by_kind, plain) = (row.get::<_, Option<bool>>(0), row.get::<_, Option<bool>>(1));
        let said: Vec<String> = bars.iter().map(Bar::insert).collect();
        assert_eq!(by_kind, plain, "{claims} under {said:?}");
        told[usize::from(by_kind == Some(true))] += 1;
        tx.rollback().expect("rollback");
    };
    for claims in who.iter().flat_map(|who| held.map(|held| format!("{{{who}{held}}}"))) {
        both(&[], &claims);
        for (who, rest) in whom.into_iter().flat_map(|who| rests.map(|rest| (who, rest))) {
            both(&[bar(THE_DOC, who).with(rest)], &claims);
        }
        both(&[bar(THE_DOC, ("club", "ann")), bar(THE_DOC, ("team", "t2")), bar(THE_DOC, ("guild", "s1")).with(rests[2])], &claims);
    }
    assert!(told.iter().all(|n| *n > 100), "the gate opened and stayed shut: {told:?}");
}

/// The gate: the caller's own names go to the index, so what a project excludes of others costs nothing.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_index_answers_the_gate_for_every_kind() {
    let mut db = connect_with(&kept_whole());
    let made: String =
        db.query_one("SELECT prosrc FROM pg_proc WHERE proname = 'barred_any' AND pronamespace = $1::text::regnamespace", &[&AUTH]).expect("the gate").get(0);
    let asked = made.trim_end().rsplit_once("  RETURN ").and_then(|(_, rest)| rest.strip_suffix(";\nEND")).unwrap_or_else(|| panic!("{made}"));
    db.batch_execute(&format!(
        "CREATE INDEX ON {ROWS}.bars (estate_id, who, who_id);
         INSERT INTO {ROWS}.bars (what, what_id, who, who_id, estate_id, stops_read, stops_write)
           SELECT 'doc', 'd1', k, 'other' || n, 'e1', true, true FROM unnest(ARRAY['staff', 'team', 'crew', 'guild']) k, generate_series(1, 2000) n;
         ANALYZE {ROWS}.bars; SET enable_seqscan = off;"
    ))
    .expect("many exclusions of others");
    db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&ANN]).expect("the claims");
    let plan: Vec<String> = db.query(&format!("EXPLAIN SELECT {asked}"), &[]).unwrap_or_else(|e| panic!("{e}: {asked}")).iter().map(|row| row.get(0)).collect();
    let by_principal = plan.iter().filter(|line| line.contains("Index Cond:") && line.contains("who_id")).count();
    assert_eq!(by_principal, 4, "one look for each kind:\n{}", plan.join("\n"));
}

fn the_gate_opens_for_whom_it_names(db: &mut Client) {
    let ask = |tx: &mut Transaction<'_>| -> bool { tx.query_one(&format!("SELECT {AUTH}.barred_any()"), &[]).expect("the gate").get(0) };
    assert!(!under(db, &[], ANN, ask) && !under(db, &[], NOBODY, ask), "where nothing is excluded");
    let mut asked = |b: Bar, claims: &str| -> bool { under(db, &[b], claims, ask) };
    let far = ("doc", "elsewhere");
    let whom = [
        ("the caller", bar(far, NAMED), true),
        ("another person", bar(far, ("staff", "cat")), false),
        ("a team they hold", bar(far, ("team", "t1")), true),
        ("a team they don't", bar(far, ("team", "t2")), false),
        ("a crew they are in", bar(far, ("crew", "c1")), true),
        ("a crew they are not", bar(far, ("crew", "c2")), false),
        ("the guild above theirs", bar(far, ("guild", "s1")), true),
        ("a guild they left", bar(far, ("guild", "s3")), false),
        ("a kind nobody declared", bar(far, ("club", "ann")), false),
        ("one still to end", bar(far, NAMED).with("'e1', now() + interval '1 hour', NULL, true, true"), true),
        ("one that has ended", bar(far, NAMED).with("'e1', now() - interval '1 second', NULL, true, true"), false),
        ("one of another estate", bar(far, NAMED).with("'e2', NULL, NULL, true, true"), false),
        ("one of another topic", bar(far, NAMED).with("'e1', NULL, 'p2', true, true"), true),
        ("one that takes only the write", bar(far, NAMED).with("'e1', NULL, NULL, false, true"), true),
    ];
    for (what, b, want) in whom {
        assert_eq!(asked(b, ANN), want, "{what}");
    }
    assert!(asked(bar(far, ("team", "t2")), r#"{"sub":"ann","estate_id":"e1","crews_held":[]}"#), "whose teams are not said may hold any");
    assert!(!asked(bar(far, NAMED), NOBODY), "a request for nobody");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_scopes_name_exactly_the_rows_the_check_keeps_the_caller_from() {
    let mut db = connect();
    let docs = "(VALUES ('e1', 'd1', 'bob', 's2', 'p1'), ('e1', 'open', 'bob', NULL, NULL), ('e1', 'hers', 'ann', 's2', 'p1'), ('e1', 'aside', 'cat', 's3', 'p2'), ('e1', 'top', 'cat', 's1', NULL)) d(estate_id, id, owner_id, space_id, topic_id)";
    let by_scope = format!(
        "EXISTS (SELECT 1 FROM {AUTH}.barred_scopes(d.topic_id) s WHERE (s.kind = 'doc' AND s.id = d.id) OR (s.kind = 'owner' AND s.id = d.owner_id) OR (s.kind = 'space' AND s.id = d.space_id) OR (s.kind = 'estate' AND s.id = d.estate_id)) AND d.owner_id IS DISTINCT FROM $1"
    );
    let ask = format!("SELECT d.id, {AUTH}.docs_barred('read', d.estate_id, d.id, d.owner_id, d.space_id, d.topic_id), {by_scope} FROM {docs} ORDER BY d.id");
    let untold = r#"{"sub":"ann","estate_id":"e1"}"#;
    let (mut kept, mut left) = (0, 0);
    for claims in [ANN, BOB, NOBODY, untold] {
        let person = if claims == NOBODY {
            ""
        } else if claims == BOB {
            "bob"
        } else {
            "ann"
        };
        let whats = [("doc", "d1"), ("owner", "bob"), ("owner", "ann"), ("space", "s1"), ("space", "s2"), ("space", "s3"), ("estate", "e1"), ("shelf", "d1")];
        let whos = [NAMED, ("staff", "bob"), ("team", "t1"), ("team", "t2"), ("crew", "c2"), ("guild", "s1"), ("guild", "s3"), ("club", "ann")];
        for (what, who) in whats.into_iter().flat_map(|what| whos.map(|who| (what, who))) {
            for rest in [
                "'e1', NULL, NULL, true, true",
                "'e1', NULL, 'p1', true, true",
                "'e1', NULL, NULL, false, true",
                "'e1', now() - interval '1 second', NULL, true, true",
                "'e2', NULL, NULL, true, true",
            ] {
                let rows = under(&mut db, &[bar(what, who).with(rest)], claims, |tx| tx.query(&ask, &[&person]).expect("both answers"));
                let answers = rows.iter().map(|row| (row.get::<_, String>(0), row.get::<_, bool>(1), row.get::<_, bool>(2))).collect::<Vec<_>>();
                let differing = answers.iter().filter(|(_, checked, scoped)| checked != scoped).collect::<Vec<_>>();
                assert!(differing.is_empty(), "{differing:?} for {claims} under {what:?} {who:?} {rest}");
                let shown = answers.iter().filter(|(_, checked, _)| *checked).count();
                kept += shown;
                left += answers.len() - shown;
            }
        }
    }
    assert!(kept > 100 && left > 100, "the grid finds rows kept and rows left: {kept}, {left}");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_scopes_leave_out_a_kind_the_object_does_not_cover() {
    let mut db = connect();
    let mut kinds = |what: (&'static str, &'static str)| -> Vec<(String, String)> {
        under(&mut db, &[bar(what, NAMED)], ANN, |tx| {
            let sql = format!("SELECT kind, id FROM {AUTH}.barred_scopes(NULL) ORDER BY 1, 2");
            tx.query(&sql, &[]).expect("the scopes").iter().map(|r| (r.get(0), r.get(1))).collect()
        })
    };
    let pair = |kind: &str, id: &str| (kind.to_string(), id.to_string());
    assert_eq!(kinds(("shelf", "d1")), [], "an exclusion from a shelf says nothing of documents");
    assert_eq!(kinds(THE_DOC), [pair("doc", "d1")]);
    assert_eq!(kinds(("space", "s1")), [pair("space", "s1"), pair("space", "s2")], "with what is beneath it");
    let public = format!("SELECT has_function_privilege('public', '{AUTH}.barred_scopes(text)', 'EXECUTE')");
    assert!(db.query_one(&public, &[]).expect("the privilege").get::<_, bool>(0), "a query runs it as the caller, with no grant of its own");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_list_of_what_a_person_holds_binds_when_it_is_missing_and_not_when_it_is_empty() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    for (kind, claim) in [("team", "teams_held"), ("crew", "crews_held")] {
        let cases = [
            ("missing", String::new(), "x1", false),
            ("null", format!(r#","{claim}":null"#), "x1", false),
            ("not a list", format!(r#","{claim}":"x9""#), "x1", false),
            ("empty", format!(r#","{claim}":[]"#), "x1", true),
            ("a list without it", format!(r#","{claim}":["x2"]"#), "x1", true),
            ("a list with it", format!(r#","{claim}":["x2","x1"]"#), "x1", false),
        ];
        for (what, held, id, want) in cases {
            let claims = format!(r#"{{"sub":"ann","estate_id":"e1"{held}}}"#);
            assert_eq!(reads(&mut db, &[bar(THE_DOC, (kind, id))], &claims, "d1"), want, "{claim} {what}");
            assert!(reads(&mut db, &[bar(("doc", "d2"), (kind, id))], &claims, "d1"), "{claim} {what}: one that covers another row binds nobody here");
        }
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_owner_and_a_request_for_nobody_are_never_excluded() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    for who in [("staff", "bob"), ("team", "t1"), ("crew", "c1")] {
        let bars = [bar(("estate", "e1"), who)];
        assert!(reads(&mut db, &bars, r#"{"sub":"bob","estate_id":"e1"}"#, "d1"), "the owner reads their own past one naming {who:?}");
        assert!(reads(&mut db, &bars, NOBODY, "open"), "a request for nobody reads past one naming {who:?}");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_listing_leaves_out_whom_an_exclusion_names_and_another_says_who_they_are() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    let all = [("staff", "ann"), ("staff", "bob"), ("staff", "cat"), ("team", "t1")];
    let without = |gone: &[(&str, &str)]| pairs(&all.iter().filter(|p| !gone.contains(p)).copied().collect::<Vec<_>>());
    let cases = [
        ("nobody", bar(("doc", "d2"), NAMED), vec![]),
        ("a person by name", bar(THE_DOC, NAMED), vec![("staff", "ann")]),
        ("the owner", bar(THE_DOC, ("staff", "bob")), vec![]),
        ("a team, and who holds it for the whole estate", bar(THE_DOC, ("team", "t1")), vec![("staff", "ann")]),
        ("a crew, which no table answers", bar(THE_DOC, ("crew", "c1")), vec![]),
        ("a guild's member", bar(THE_DOC, ("guild", "s1")), vec![("staff", "ann")]),
        ("one that leaves the read", bar(THE_DOC, NAMED).with("'e1', NULL, NULL, false, true"), vec![]),
        ("one that has ended", bar(THE_DOC, NAMED).with("'e1', now() - interval '1 second', NULL, true, true"), vec![]),
    ];
    for (what, b, gone) in cases {
        assert_eq!(rows(&mut db, &[b], BOB, "docs_accessors"), without(&gone), "{what}");
    }

    let bars = || [bar(THE_DOC, ("team", "t1")), bar(("space", "s1"), ("staff", "cat")), bar(("doc", "d2"), ("staff", "eve"))];
    assert_eq!(
        rows(&mut db, &bars(), BOB, "docs_barred_excluded"),
        pairs(&[("staff", "cat"), ("team", "t1")]),
        "who may read and edit is told whom the row's exclusions name"
    );
    let reader = r#"{"sub":"eve","estate_id":"e1","teams_held":["t9"],"crews_held":[]}"#;
    assert_eq!(rows(&mut db, &bars(), reader, "docs_barred_excluded"), [], "who may not is told nothing");
    assert_eq!(rows(&mut db, &[bar(THE_DOC, NAMED)], ANN, "docs_barred_excluded"), [], "whom it names is told nothing");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_exclusion_binds_a_projection_and_a_second_object_that_ask_it() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    let finding = |person: &str| format!(r#"{{"sub":"{person}","estate_id":"e1","act":"find","teams_held":["t1"],"crews_held":[]}}"#);
    let ids = |db: &mut Client, bars: &[Bar], claims: &str, from: &str| -> Vec<String> {
        under(db, bars, claims, |tx| {
            tx.query(&format!("SELECT id FROM {from} ORDER BY id"), &[]).unwrap_or_else(|e| panic!("{from}: {e:?}")).iter().map(|r| r.get(0)).collect()
        })
    };
    let function = |name: &str| format!("{AUTH}.{name}()");
    for who in [NAMED, ("team", "t1"), ("guild", "s1")] {
        let bars = || [bar(THE_DOC, who)];
        assert_eq!(ids(&mut db, &[], &finding("ann"), &function("in_the_estate")), ["d1", "open"], "with no exclusion");
        assert_eq!(ids(&mut db, &bars(), &finding("ann"), &function("in_the_estate")), ["open"], "one naming {who:?} takes the row from the projection");
        assert_eq!(ids(&mut db, &bars(), &finding("bob"), &function("in_the_estate")), ["d1", "open"], "the owner is spared one naming {who:?}");
        assert_eq!(ids(&mut db, &bars(), &finding("ann"), &function("taken")), ["d1", "open"], "one that says why it does not ask answers for every row");
        assert_eq!(ids(&mut db, &[], &finding("dan"), &function("for_all")), ["d1", "open"], "one answer for all, with no exclusion");
        for asking in ["ann", "bob", "dan"] {
            assert_eq!(ids(&mut db, &bars(), &finding(asking), &function("covered")), ["d1"], "what is covered");
            assert_eq!(ids(&mut db, &[], &finding(asking), &function("covered")), [] as [&str; 0], "nothing is, with no exclusion");
            assert_eq!(
                ids(&mut db, &bars(), &finding(asking), &function("for_all")),
                ["open"],
                "one naming {who:?} takes the row from the answer {asking} shares"
            );
        }
        assert_eq!(
            ids(&mut db, &[bar(THE_DOC, who).with("'e1', now() - interval '1 second', NULL, true, true")], &finding("dan"), &function("for_all")),
            ["d1", "open"],
            "one that has ended does not"
        );
        assert_eq!(
            ids(&mut db, &[bar(THE_DOC, who).with("'e1', NULL, NULL, false, true")], &finding("dan"), &function("for_all")),
            ["d1", "open"],
            "nor one that leaves the read"
        );
        assert_eq!(
            ids(&mut db, &bars(), r#"{"estate_id":"e1","act":"find"}"#, &function("for_all")),
            ["open"],
            "a request for nobody is given the same answer"
        );
        assert_eq!(ids(&mut db, &bars(), &finding("ann"), &function("lines")), ["open"], "a projection that borrows the row's own read carries it");
        assert_eq!(ids(&mut db, &[], &finding("ann"), "remarks"), ["r1"], "a row that borrows through a second object");
        assert_eq!(ids(&mut db, &bars(), &finding("ann"), "remarks"), [] as [&str; 0], "is taken away with the row it borrows");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_second_object_is_judged_by_its_own_covers_and_one_alternative_may_say_why_it_does_not_ask() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    let moves = |db: &mut Client, bars: &[Bar], act: &str| -> Vec<String> {
        let claims = format!(r#"{{"sub":"ann","estate_id":"e1","act":"{act}","teams_held":[],"crews_held":[]}}"#);
        under(db, bars, &claims, |tx| {
            tx.query(&format!("SELECT id FROM {AUTH}.moves() ORDER BY id"), &[]).expect("the projection").iter().map(|r| r.get(0)).collect()
        })
    };
    let sheet = || [bar(("sheet", "d1"), NAMED)];
    assert_eq!(moves(&mut db, &[], "look"), ["d1", "open"], "with no exclusion");
    assert_eq!(moves(&mut db, &sheet(), "look"), ["open"], "one under the second object's own cover");
    assert_eq!(moves(&mut db, &[bar(THE_DOC, NAMED)], "look"), ["d1", "open"], "one under the first object's cover is not the second's");
    assert_eq!(moves(&mut db, &sheet(), "merge"), ["d1", "open"], "the alternative that says why passes it");
    assert!(reads(&mut db, &sheet(), ANN, "d1"), "the first object does not take the second's cover");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_row_at_no_level_is_excluded_unless_the_requests_own_levels_are_asked() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    let finding = |estate: &str| format!(r#"{{"sub":"ann","act":"find","teams_held":["t1"],"crews_held":[]{estate}}}"#);
    let here = finding(r#","estate_id":"e1""#);
    let ids = |db: &mut Client, bars: &[Bar], claims: &str, from: &str| -> Vec<String> {
        under(db, bars, claims, |tx| {
            tx.query(&format!("SELECT id FROM {AUTH}.{from}() ORDER BY id"), &[]).unwrap_or_else(|e| panic!("{from}: {e:?}")).iter().map(|r| r.get(0)).collect()
        })
    };
    let none = [] as [&str; 0];
    let by_bob = |who| bar(("owner", "bob"), who);
    let elsewhere = || by_bob(NAMED).with("'e2', NULL, NULL, true, true");

    assert_eq!(ids(&mut db, &[], &here, "people_open"), ["ann", "cat"], "by the row, one at no estate is excluded, and the caller is spared");
    assert_eq!(ids(&mut db, &[elsewhere()], &here, "people_open_to_all"), ["cat"], "for everybody too");
    assert_eq!(ids(&mut db, &[], r#"{"estate_id":"e1","act":"find"}"#, "people_open"), ["ann", "bob", "cat", "dan"], "a request for nobody is not judged");

    let at_e2 = || bar(("owner", "eli"), NAMED).with("'e2', NULL, NULL, true, true");
    assert_eq!(ids(&mut db, &[at_e2()], &here, "people_met_anywhere"), ["ann", "bob", "cat", "dan", "eli"], "by the claims it is shown there");
    assert_eq!(
        ids(&mut db, &[at_e2()], &finding(r#","estate_id":"e2""#), "people_met_anywhere"),
        ["ann", "bob", "cat", "dan"],
        "and kept from a request at its own"
    );

    assert_eq!(ids(&mut db, &[], &here, "people_met"), ["ann", "bob", "cat", "dan"], "by the claims, with no exclusion");
    for who in [NAMED, ("team", "t1"), ("guild", "s1")] {
        assert_eq!(ids(&mut db, &[by_bob(who)], &here, "people_met"), ["ann", "cat", "dan"], "bob keeps ann out, as {who:?}");
        assert_eq!(ids(&mut db, &[by_bob(who)], &here, "people_met_by_all"), ["ann", "cat", "dan"], "and is left out for everybody");
    }
    assert_eq!(ids(&mut db, &[elsewhere()], &here, "people_met"), ["ann", "bob", "cat", "dan"], "one of another estate does not count");
    assert_eq!(ids(&mut db, &[by_bob(("staff", "cat"))], &here, "people_met"), ["ann", "bob", "cat", "dan"], "nor one naming somebody else");
    for (what, estate) in [("empty", r#","estate_id":"""#), ("null", r#","estate_id":null"#), ("missing", "")] {
        assert_eq!(ids(&mut db, &[], &finding(estate), "people_met"), ["ann"], "with the estate {what}, only the spared caller");
        assert_eq!(ids(&mut db, &[], &finding(estate), "people_met_by_all"), none, "with the estate {what}, nobody");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_listing_names_nobody_an_exclusion_would_judge_on_a_row_at_no_level() {
    let mut db = connect();
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    let listed = |db: &mut Client| {
        let mut tx = db.transaction().expect("a transaction");
        let sql = format!("SELECT DISTINCT principal_kind, principal_id FROM {AUTH}.docs_accessors('d1') ORDER BY 1, 2");
        tx.batch_execute("UPDATE docs SET estate_id = NULL WHERE id = 'd1'").expect("the row leaves its estate");
        let found: Vec<(String, Option<String>)> = tx.query(&sql, &[]).expect("the listing").iter().map(|r| (r.get(0), r.get(1))).collect();
        tx.rollback().expect("rollback");
        found
    };
    assert_eq!(listed(&mut db), pairs(&[("staff", "bob"), ("team", "t1")]), "the spared owner and a team, and no other person");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_listing_of_an_exclusion_only_claims_answer_loads_and_leaves_everybody_in() {
    let kinds = SPEC.find("  kind \"staff\" named\n").expect("the first kind")..SPEC.find("}\nobject doc {").expect("the first object");
    let held = format!("{}  kind \"team\" held teams_held\n  kind \"crew\" held crews_held\n{}", &SPEC[..kinds.start], &SPEC[kinds.end..]);
    let mut db = connect_with(&held);
    db.batch_execute(&format!("SET search_path = {ROWS}")).expect("the search path");
    let all = pairs(&[("staff", "ann"), ("staff", "bob"), ("staff", "cat"), ("team", "t1")]);
    for who in [("team", "t1"), ("crew", "c1")] {
        assert_eq!(rows(&mut db, &[bar(THE_DOC, who)], BOB, "docs_accessors"), all, "{who:?}");
        assert!(!reads(&mut db, &[bar(THE_DOC, who)], ANN, "d1"), "{who:?} is refused all the same");
    }
    assert!(reads(&mut db, &[], ANN, "d1"));
}
