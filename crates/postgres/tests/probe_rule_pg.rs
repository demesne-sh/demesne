use postgres::{Client, NoTls};

const ROWS: &str = "demesne_probe_rule_rows";
const AUTH: &str = "demesne_probe_rule_auth";
const CALLER: &str = "demesne_probe_rule_caller";

const SPEC: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
exclusion barred {
  table bars
  scoped estate
  covers what what_id
  principal who who_id
  access read stops_read
  person member
  kind "member" named
}
object proof {
  table keys
  pk session_id
  scoped estate
  relation holder: member via owner_id
  permission shown = @claim("act", "show") and holder and not @row(kept_at, null) @rls predicate
}
object session {
  table sessions
  scoped estate
  relation attached: proof via object proof->shown on id
  permission view = attached @rls maps select
  permission lent = attached @rls predicate
  projection sessions_shown(id text) = @claim("act", "show") and attached
  projection sessions_left(id text) = @claim("act", "show") and not attached
  projection sessions_either(id text) = @claim("act", "show") and (attached + (@claim("act", "show") and @row(state, "open")))
  projection sessions_neither(id text) = @claim("act", "show") and not (attached + (@claim("act", "show") and @row(state, "open")))
}
object room {
  table rooms
  scoped estate
  relation seat: session via object session->lent on session_id
  permission view = seat @rls maps select
  projection rooms_shown(id text) = @claim("act", "show") and seat
  permission lit = seat @rls predicate
  projection rooms_left(id text) = @claim("act", "show") and not seat
}
object desk {
  table desks
  scoped estate
  relation stands: room via object room->lit on room_id
  permission view = stands @rls maps select
  permission lit = stands @rls predicate
}
object lamp {
  table lamps
  scoped estate
  relation on_desk: desk via object desk->lit on desk_id
  permission view = on_desk @rls maps select
  projection lamps_shown(id text) = @claim("act", "show") and on_desk
}
object session_again {
  table sessions
  scoped estate
  relation itself: session via object session->lent on id
  permission known = itself @rls predicate
  projection sessions_again(id text) = @claim("act", "show") and itself
}
object folder {
  table folders
  scoped estate
  relation owner: member via owner_id
  excluded by barred covers "folder" id
  permission view = owner @rls maps select
  require view = not @excluded(barred, read)
}
object paper {
  table papers
  scoped estate
  relation filed: folder via object folder admits select on folder_id
  permission view = filed @rls maps select
  projection papers_shown(id text) = @claim("act", "show") and filed
  projection papers_left(id text) = @claim("act", "show") and not filed
}
object long_rule {
  table keys
  pk session_id
  scoped estate
  relation holder: member via owner_id
  permission shown = holder and (LONG) @rls predicate
}
object long_session {
  table sessions
  scoped estate
  relation attached: long_rule via object long_rule->shown on id
  permission known = attached @rls predicate
  projection sessions_long(id text) = @claim("act", "show") and attached
}
"#;

const ANN: &str = r#"{"sub":"ann","estate_id":"e1","act":"show"}"#;

fn spec(schema: &str) -> String {
    let long: Vec<String> = (0..400).map(|i| format!("@row(id, \"k{i}\")")).collect();
    format!("definers schema \"{AUTH}_{schema}\"\ntables schema \"{ROWS}_{schema}\"\n{}", SPEC.replace("LONG", &long.join(" + ")))
}

fn connect(schema: &str) -> Client {
    let url =
        std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the borrowed-rule checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let (rows, auth) = (format!("{ROWS}_{schema}"), format!("{AUTH}_{schema}"));
    let s = demesne_syntax::parse(&spec(schema)).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {rows}.keys (id text PRIMARY KEY, estate_id text, session_id text, owner_id text, kept_at timestamptz);
         CREATE TABLE {rows}.sessions (id text PRIMARY KEY, estate_id text, state text);
         CREATE TABLE {rows}.rooms (id text PRIMARY KEY, estate_id text, session_id text);
         CREATE TABLE {rows}.desks (id text PRIMARY KEY, estate_id text, room_id text);
         CREATE TABLE {rows}.lamps (id text PRIMARY KEY, estate_id text, desk_id text);
         CREATE TABLE {rows}.folders (id text PRIMARY KEY, estate_id text, owner_id text);
         CREATE TABLE {rows}.papers (id text PRIMARY KEY, estate_id text, folder_id text);
         CREATE TABLE {rows}.bars (what text, what_id text, who text, who_id text, estate_id text, stops_read boolean);"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; SET search_path = {rows}")).expect("the caller's schemas");
    db
}

fn ids(db: &mut Client, query: &str) -> Vec<String> {
    db.query(query, &[]).unwrap_or_else(|e| panic!("{query}: {e}")).iter().map(|r| r.get(0)).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_borrowed_rule_answers_the_same_inside_the_probe_as_its_own_function_does() {
    let mut db = connect("same");
    let auth = format!("{AUTH}_same");
    db.batch_execute(
        "INSERT INTO sessions VALUES ('one', 'e1', 'shut'), ('two_keys', 'e1', 'shut'), ('split', 'e1', 'shut'), ('none', 'e1', 'open'),
           ('unkept', 'e1', NULL), ('theirs', 'e1', 'open'), ('away', 'e2', 'open'), ('nowhere', NULL, 'open');
         INSERT INTO keys VALUES ('k1', 'e1', 'one', 'ann', now()), ('k2', 'e1', 'two_keys', 'ann', now()), ('k3', 'e1', 'two_keys', 'ann', now()),
           ('k4', 'e1', 'split', 'ann', NULL), ('k5', 'e1', 'split', 'bob', now()), ('k6', 'e1', 'unkept', 'ann', NULL),
           ('k7', 'e1', 'theirs', 'bob', now()), ('k8', 'e2', 'away', 'ann', now()), ('k9', 'e1', NULL, 'ann', now()), ('k10', 'e1', 'one', NULL, now());
         INSERT INTO rooms SELECT 'r_' || id, 'e1', id FROM sessions;
         INSERT INTO rooms VALUES ('r_null', 'e1', NULL), ('r_gone', 'e1', 'no such session'), ('r_far', 'e2', 'one');
         INSERT INTO desks SELECT 'd_' || id, 'e1', id FROM rooms;
         INSERT INTO lamps SELECT 'l_' || id, 'e1', id FROM desks;
         INSERT INTO lamps VALUES ('l_null', 'e1', NULL);
         INSERT INTO folders VALUES ('f_open', 'e1', 'ann'), ('f_barred', 'e1', 'ann'), ('f_bob', 'e1', 'bob'), ('f_nobody', 'e1', NULL), ('f_far', 'e2', 'ann');
         INSERT INTO bars VALUES ('folder', 'f_barred', 'member', 'ann', 'e1', true), ('folder', 'f_bob', 'member', 'ann', 'e1', true);
         INSERT INTO papers SELECT 'p_' || id, 'e1', id FROM folders;
         INSERT INTO papers VALUES ('p_null', 'e1', NULL), ('p_gone', 'e1', 'no such folder');",
    )
    .expect("the odd rows");

    let attached = format!("(EXISTS (SELECT 1 FROM keys hop WHERE hop.session_id = sessions.id) AND {auth}.proof_can_shown(id))");
    let seat = format!("(EXISTS (SELECT 1 FROM sessions hop WHERE hop.id = rooms.session_id) AND {auth}.session_can_lent(session_id))");
    let on_desk = format!("(EXISTS (SELECT 1 FROM desks hop WHERE hop.id = lamps.desk_id) AND {auth}.desk_can_lit(desk_id))");
    let itself = format!("(EXISTS (SELECT 1 FROM sessions hop WHERE hop.id = sessions.id) AND {auth}.session_can_lent(id))");
    let filed = format!("(EXISTS (SELECT 1 FROM folders hop WHERE hop.id = papers.folder_id) AND {auth}.folder_admission_for_select(folder_id))");
    let long = format!("(EXISTS (SELECT 1 FROM keys hop WHERE hop.session_id = sessions.id) AND {auth}.long_rule_can_shown(id))");
    let act = "(SELECT NULLIF(current_setting('request.jwt.claims', true), '')::jsonb ->> 'act') = 'show'";
    let estate = "estate_id = (SELECT NULLIF(current_setting('request.jwt.claims', true), '')::jsonb ->> 'estate_id')";
    let asked = [
        ("sessions_shown", "sessions", attached.clone()),
        ("sessions_left", "sessions", format!("({attached}) IS NOT TRUE")),
        ("sessions_either", "sessions", format!("({attached} OR state = 'open')")),
        ("sessions_neither", "sessions", format!("({attached} OR state = 'open') IS NOT TRUE")),
        ("rooms_shown", "rooms", seat.clone()),
        ("rooms_left", "rooms", format!("({seat}) IS NOT TRUE")),
        ("lamps_shown", "lamps", on_desk),
        ("sessions_again", "sessions", itself),
        ("papers_shown", "papers", filed.clone()),
        ("papers_left", "papers", format!("({filed}) IS NOT TRUE")),
        ("sessions_long", "sessions", long),
    ];
    let callers = [
        ANN,
        r#"{"sub":"bob","estate_id":"e1","act":"show"}"#,
        r#"{"sub":"ann","estate_id":"e2","act":"show"}"#,
        r#"{"sub":"nobody","estate_id":"e1","act":"show"}"#,
        r#"{"sub":"","estate_id":"e1","act":"show"}"#,
        r#"{"sub":null,"estate_id":"e1","act":"show"}"#,
        r#"{"estate_id":"e1","act":"show"}"#,
        r#"{"sub":"ann","act":"show"}"#,
        r#"{"sub":"ann","estate_id":"e1","act":"other"}"#,
        "{}",
    ];
    let same = |db: &mut Client, claims: &str| {
        db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&claims]).expect("the claims");
        for (projection, table, rule) in &asked {
            let now = ids(db, &format!("SELECT id FROM {auth}.{projection}() ORDER BY id"));
            let by_function = ids(db, &format!("SELECT id FROM {table} WHERE {act} AND {estate} AND {rule} ORDER BY id"));
            assert_eq!(now, by_function, "{projection} for {claims}");
        }
    };
    for claims in callers {
        same(&mut db, claims);
    }

    db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&ANN]).expect("the claims");
    let answer = |db: &mut Client, projection: &str| ids(db, &format!("SELECT id FROM {auth}.{projection}() ORDER BY id"));
    assert_eq!(answer(&mut db, "sessions_shown"), ["one", "two_keys"], "a session once, however many keys, and never by two keys that each hold half the rule");
    assert_eq!(answer(&mut db, "sessions_left"), ["none", "split", "theirs", "unkept"]);
    assert_eq!(answer(&mut db, "rooms_shown"), ["r_one", "r_two_keys"]);
    assert_eq!(answer(&mut db, "lamps_shown"), ["l_d_r_one", "l_d_r_two_keys"], "four borrows deep");
    assert_eq!(answer(&mut db, "sessions_again"), ["one", "two_keys"], "a borrow from the projection's own table");
    assert_eq!(answer(&mut db, "sessions_long"), ["one", "split", "two_keys", "unkept"], "a rule too long to stand beside the query");
    assert_eq!(answer(&mut db, "papers_shown"), ["p_f_open"], "an admission, and what its exclusion keeps back");
    assert_eq!(answer(&mut db, "papers_left"), ["p_f_barred", "p_f_bob", "p_f_far", "p_f_nobody", "p_gone", "p_null"]);
    assert_eq!(answer(&mut db, "rooms_left"), ["r_away", "r_gone", "r_none", "r_nowhere", "r_null", "r_split", "r_theirs", "r_unkept"]);

    db.batch_execute("RESET request.jwt.claims").expect("no claims");
    for (projection, ..) in &asked {
        let told = db.query(&format!("SELECT id FROM {auth}.{projection}()"), &[]);
        assert!(told.is_err() || told.is_ok_and(|rows| rows.is_empty()), "{projection} answers nothing to a request with no claims");
    }
    db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&ANN]).expect("the claims");

    db.batch_execute("BEGIN; DELETE FROM keys WHERE id = 'k1'; UPDATE keys SET kept_at = now() WHERE id = 'k6'").expect("a change");
    assert_eq!(answer(&mut db, "sessions_shown"), ["two_keys", "unkept"], "the change is seen in its own transaction");
    same(&mut db, ANN);
    db.batch_execute("ROLLBACK; DELETE FROM keys").expect("no keys");
    assert_eq!(answer(&mut db, "sessions_shown"), [] as [&str; 0]);
    same(&mut db, ANN);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_projection_finds_its_rows_from_the_borrowed_rule_and_never_reads_the_whole_table() {
    let mut db = connect("found");
    let auth = format!("{AUTH}_found");
    db.batch_execute(
        "INSERT INTO sessions SELECT 's' || i, 'e1', 'open' FROM generate_series(1, 20000) i;
         INSERT INTO rooms SELECT 'r' || i, 'e1', 's' || i FROM generate_series(1, 20000) i;
         INSERT INTO keys SELECT 'k' || i, 'e1', 's' || i, 'p' || i, now() FROM generate_series(1, 20000) i;
         INSERT INTO keys VALUES ('mine', 'e1', 's77', 'ann', now());
         CREATE INDEX keys_by_owner ON keys (owner_id) WHERE kept_at IS NOT NULL; CREATE INDEX rooms_by_session ON rooms (session_id);
         ANALYZE keys; ANALYZE sessions; ANALYZE rooms;",
    )
    .expect("many rows");
    db.execute("SELECT set_config('request.jwt.claims', $1, false)", &[&ANN]).expect("the claims");
    let read = |db: &mut Client| -> i64 {
        db.batch_execute("SELECT pg_stat_force_next_flush()").expect("the statistics are written");
        db.query_one("SELECT sum(pg_stat_get_numscans(t::regclass))::bigint FROM unnest('{keys,sessions,rooms}'::text[]) t", &[]).expect("the scans").get(0)
    };
    let before = read(&mut db);
    for _ in 0..3 {
        assert_eq!(ids(&mut db, &format!("SELECT id FROM {auth}.sessions_shown()")), ["s77"]);
        assert_eq!(ids(&mut db, &format!("SELECT id FROM {auth}.rooms_shown()")), ["r77"]);
    }
    assert_eq!(read(&mut db), before, "no table is read whole");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_borrowed_rule_naming_a_column_only_the_asking_table_has_is_refused_as_its_function_is_made() {
    let mut db = connect("column");
    let wrong = spec("column").replace("not @row(kept_at, null) @rls", "not @row(state, null) @rls");
    let s = demesne_syntax::parse(&wrong).expect("the spec parses");
    let defs = demesne_emit_sql::Sql::new(&s).emit_definers().expect("the definers compile");
    let asked = defs.iter().find(|f| f.name == "sessions_shown").expect("the projection is made");
    let err = db.batch_execute(&asked.create_sql()).expect_err("sessions has a state, keys has none");
    assert_eq!(err.code(), Some(&postgres::error::SqlState::UNDEFINED_COLUMN), "{err}");
}
