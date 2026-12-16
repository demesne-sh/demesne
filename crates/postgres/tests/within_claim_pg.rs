use demesne_emit_sql::{GenFn, Language};
use postgres::{Client, NoTls, Transaction};

const ROWS: &str = "demesne_within_rows";
const AUTH: &str = "demesne_within_auth";
const CALLER: &str = "demesne_within_caller";

const SPEC: &str = "topology { level estate level space parent estate }
vocabulary staff { permission docs:read permission docs:write implies docs:read }
rolestore staff {
  assignments role_grants
  subject     grantee_id
  scope       estate_id space_id
  rolejoin    role_id roles id key
  permissions permissions
  within claim only_verbs
}
subject staff { anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }
object doc {
  table docs
  scoped estate > space wildcard
  permission view = @holds(docs:read) @rls maps select
  permission edit = @holds(docs:write) @rls maps update
}
";

const LISTS: [(Option<&str>, bool, bool); 8] = [
    (None, true, true),
    (Some("[\"docs:write\"]"), true, true),
    (Some("[\"docs:read\"]"), true, false),
    (Some("[\"other\"]"), false, false),
    (Some("[]"), false, false),
    (Some("null"), false, false),
    (Some("\"docs:write\""), false, false),
    (Some("{\"docs:write\":true}"), false, false),
];

fn install(db: &mut Client, remembers: bool) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (mut defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    if remembers {
        let lookup = defs.iter_mut().find(|d| d.name == "staff_has_perm").expect("the lookup");
        let body = lookup.bound.as_ref().and_then(|bound| bound.remembered.clone()).expect("the lookup remembers its caller");
        *lookup = GenFn { body, raw_body: true, language: Language::Plpgsql, ..lookup.clone() };
    }
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE roles (id text PRIMARY KEY, key text, permissions text[]);
         CREATE TABLE role_grants (grantee_id text, estate_id text, space_id text, role_id text);
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, space_id text);
         INSERT INTO roles VALUES ('writer', 'writer', ARRAY['docs:write']), ('reader', 'reader', ARRAY['docs:read']);
         INSERT INTO role_grants VALUES ('ann', 'e1', NULL, 'writer'), ('bob', 'e1', NULL, 'reader'), ('cat', 'e1', 's2', 'writer');
         INSERT INTO docs VALUES ('e1_s1', 'e1', 's1'), ('e1_s2', 'e1', 's2'), ('e2_s9', 'e2', 's9');"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};"))
        .expect("grants");
}

fn rows(tx: &mut Transaction<'_>, (who, space): (&str, &str), list: Option<&str>, sql: &str) -> Vec<String> {
    let only = list.map(|list| format!(",\"only_verbs\":{list}")).unwrap_or_default();
    let claims = format!("{{\"sub\":\"{who}\",\"estate_id\":\"e1\",\"space_id\":\"{space}\"{only}}}");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    tx.query(sql, &[]).expect("the statement").iter().map(|row| row.get(0)).collect()
}

fn admitted<'a>(allowed: bool, held: &'a [&'a str]) -> &'a [&'a str] {
    if allowed { held } else { &[] }
}

fn wrong_answers(tx: &mut Transaction<'_>) -> Vec<String> {
    let people: [(&str, &str, &[&str], &[&str]); 5] = [
        ("ann", "s1", &["e1_s1"], &["e1_s1"]),
        ("bob", "s1", &["e1_s1"], &[]),
        ("cat", "s2", &["e1_s2"], &["e1_s2"]),
        ("cat", "s1", &[], &[]),
        ("dan", "s1", &[], &[]),
    ];
    let mut wrong = Vec::new();
    for (list, reads, writes) in LISTS {
        for (who, space, readable, writable) in people {
            for (sql, allowed, held) in [
                ("SELECT id FROM docs ORDER BY id", reads, readable),
                ("WITH changed AS (UPDATE docs SET id = id RETURNING id) SELECT id FROM changed ORDER BY id", writes, writable),
            ] {
                let want = admitted(allowed, held);
                let got = rows(tx, (who, space), list, sql);
                wrong.extend((got != want).then(|| format!("{who} at {space} within {list:?}, {sql}: got {got:?}, want {want:?}")));
            }
        }
    }
    wrong
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_assignment_counts_only_for_what_the_claim_lists_wherever_it_was_given() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the narrowing checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    for remembers in [false, true] {
        install(&mut db, remembers);
        let mut tx = db.transaction().expect("a transaction");
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
        let wrong = wrong_answers(&mut tx);
        tx.rollback().expect("rollback");
        assert!(wrong.is_empty(), "remembers {remembers}, {} wrong answers:\n{}", wrong.len(), wrong.join("\n"));
    }
    db.batch_execute(&format!("RESET search_path; DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
}
