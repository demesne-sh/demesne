use postgres::{Client, NoTls, Transaction};

const ROWS: &str = "demesne_bars_rows";
const AUTH: &str = "demesne_bars_auth";
const CALLER: &str = "demesne_bars_caller";

const SPEC: &str = r#"topology { level estate level space parent estate }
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
  excluded by barred covers "doc" id, "owner" owner_id, "space" space_id through closure paths, "estate" estate_id spares owner_id narrowed topic_id
  permission view = owner + grantee:read @rls maps select
  permission add  = @scoped @rls maps insert
  permission edit = owner + grantee:write @rls maps update
  require view = not @excluded(barred, read)
  require add  = not @excluded(barred, write)
  require edit = not @excluded(barred, read) and not @excluded(barred, write)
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

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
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
         CREATE TABLE doc_grants (doc_id text, principal_kind text, principal_id text, access text);
         CREATE TABLE roles (id text PRIMARY KEY, key text, permissions text[]);
         CREATE TABLE holdings (person_id text, role_id text, estate_id text, space_id text, revoked_at timestamptz);
         CREATE TABLE guild_members (person_id text, space_id text, status text);
         CREATE TABLE bars (what text, what_id text, who text, who_id text, estate_id text, ends_at timestamptz, topic_id text, stops_read boolean, stops_write boolean);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), sql.triggers_sql(), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE, DELETE ON {ROWS}.docs TO {CALLER};
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {AUTH} TO {CALLER}; SET search_path = {ROWS};
         INSERT INTO spaces VALUES ('s1', NULL), ('s2', 's1'), ('s3', NULL);
         INSERT INTO paths VALUES ('s1','s1'), ('s1','s2'), ('s2','s2'), ('s3','s3') ON CONFLICT DO NOTHING;
         INSERT INTO docs VALUES ('d1', 'e1', 's2', 'bob', 'p1', 'first'), ('open', 'e1', NULL, 'bob', NULL, 'first');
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
    let answer = ask(&mut tx);
    tx.rollback().expect("rollback");
    answer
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
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the exclusion checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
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
        ("a team, and who holds it for the whole estate", bar(THE_DOC, ("team", "t1")), vec![("staff", "ann"), ("team", "t1")]),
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
