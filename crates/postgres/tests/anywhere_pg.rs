use postgres::{Client, NoTls};

const CALLER: &str = "demesne_anywhere_caller";

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to ask roles anywhere in a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn install(db: &mut Client, schema: &str, absent: &str) {
    let (rows, auth) = (format!("{schema}_rows"), format!("{schema}_auth"));
    let src = format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level platform virtual level estate parent platform level space parent estate }}\nvocabulary staff {{ permission docs:read permission docs:write }}\nrolestore staff {{\n  assignments role_grants\n  subject     grantee_id\n  scope       estate_id space_id\n  held claim held_here\n  within claim only_verbs\n  rolejoin    role_id roles id key\n  permissions permissions\n}}\nsubject staff {{ anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }}\nobject space {{\n  table spaces\n  level space\n  scoped estate > space\n  permission view = @holds(docs:read) @rls maps select\n  permission placed = @holds(docs:read) @rls predicate anywhere absent {absent}\n  permission either = @holds(docs:read) + @holds(docs:write) @rls predicate anywhere absent {absent}\n}}\nobject parcel {{\n  table letters\n  scoped estate\n  permission sent = @holds(docs:read every space_ids at space) + @holds(docs:write every space_ids at space) @rls predicate anywhere absent {absent}\n}}\nobject letter {{\n  table letters\n  scoped platform\n  relation placed: staff via object space->placed on space_id\n  permission view = placed @rls maps select\n  relation mine: staff via addressee_id\n  relation either: staff via object space->either on space_id\n  projection letters_told(id text) = @claim(\"estate_id\", null) and mine and either\n  relation sent: staff via object parcel->sent on id\n  projection letters_sent(id text) = @claim(\"estate_id\", null) and mine and sent\n}}\n"
    );
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "SELECT pg_advisory_lock(hashtext('{CALLER}'));
         DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {rows}.spaces (id text PRIMARY KEY, estate_id text);
         CREATE TABLE {rows}.letters (id text PRIMARY KEY, space_id text, addressee_id text, estate_id text, space_ids text[]);
         CREATE TABLE {rows}.roles (id text PRIMARY KEY, key text, permissions text[]);
         CREATE TABLE {rows}.role_grants (id serial PRIMARY KEY, grantee_id text, role_id text, estate_id text, space_id text);"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON {rows}.letters TO {CALLER};
         INSERT INTO {rows}.spaces VALUES ('s1', 'e1'), ('s2', 'e1'), ('s3', 'e2');
         INSERT INTO {rows}.letters (id, space_id) VALUES ('to_s1', 's1'), ('to_s2', 's2'), ('to_s3', 's3'), ('to_nowhere', NULL), ('to_no_space', 'gone');
         INSERT INTO {rows}.roles VALUES ('reads', 'reads', ARRAY['docs:read']), ('writes', 'writes', ARRAY['docs:write']);
         INSERT INTO {rows}.role_grants (grantee_id, role_id, estate_id, space_id) VALUES
           ('ann', 'reads', 'e1', 's1'), ('bob', 'reads', 'e1', NULL), ('cat', 'writes', 'e1', 's1'), ('dan', 'reads', NULL, NULL), ('eve', 'reads', 'e2', 's1');"
    ))
    .expect("grants and rows");
}

fn read(db: &mut Client, schema: &str, claims: &str) -> String {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let seen: String =
        tx.query_one(&format!("SELECT coalesce(string_agg(id, ' ' ORDER BY id), '') FROM {schema}_rows.letters"), &[]).expect("the letters").get(0);
    tx.rollback().expect("rollback");
    seen
}

fn told(db: &mut Client, schema: &str, projection: &str, claims: &str) -> String {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let seen: String =
        tx.query_one(&format!("SELECT coalesce(string_agg(id, ' ' ORDER BY id), '') FROM {schema}_auth.{projection}()"), &[]).expect("the letters told").get(0);
    tx.rollback().expect("rollback");
    seen
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_caller_who_stands_nowhere_reads_by_a_role_at_the_rows_own_place_alone() {
    let mut db = connect();
    for (schema, absent) in [("demesne_anywhere_r", "refuses"), ("demesne_anywhere_c", "counts")] {
        install(&mut db, schema, absent);
        let whole = |seen: &'static str| if absent == "counts" { seen } else { "" };
        for (claims, want, why) in [
            (r#"{"sub":"ann","only_verbs":["docs:read"]}"#, "to_s1", "a role at one space reaches that space alone"),
            (r#"{"sub":"bob","only_verbs":["docs:read"]}"#, "to_s1 to_s2", "a role at the estate reaches its spaces and no other estate's"),
            (r#"{"sub":"cat","only_verbs":["docs:read"]}"#, "", "the role lacks the permission"),
            (r#"{"sub":"dan","only_verbs":["docs:read"]}"#, "to_s1 to_s2 to_s3", "a role above every estate counts at every row"),
            (r#"{"sub":"eve","only_verbs":["docs:read"]}"#, "", "the role's estate is not the space's"),
            (r#"{"sub":"ann","only_verbs":["docs:write"]}"#, "", "the list lacks the permission"),
            (r#"{"sub":"ann","only_verbs":[]}"#, "", "the list is empty"),
            (r#"{"sub":"ann","only_verbs":"docs:read"}"#, "", "the list is no list"),
            (r#"{"sub":"ann"}"#, whole("to_s1"), "no list"),
            (r#"{"sub":"ann","only_verbs":null}"#, "", "a list that is null is no list, and never the widest one"),
            (r#"{"sub":"fay","only_verbs":["docs:read"],"held_here":["docs:read"]}"#, "", "the carried list says nothing here"),
            (
                r#"{"sub":"fay","only_verbs":["docs:read"],"held_here":["docs:read"],"estate_id":"e1","space_id":"s1"}"#,
                "",
                "nor where the caller stands at the row's place",
            ),
            (r#"{"sub":"ann","only_verbs":["docs:read"],"estate_id":"e2"}"#, "to_s1", "where the caller stands changes nothing"),
            (r#"{"only_verbs":["docs:read"]}"#, "", "nobody is named"),
            ("", "", "no claims at all"),
        ] {
            assert_eq!(read(&mut db, schema, claims), want, "absent {absent}, {claims}: {why}");
        }
        for (person, claims, want, why) in [
            ("ann", r#"{"sub":"ann","only_verbs":["docs:read"]}"#, "to_s1", "the first role of the sum"),
            ("cat", r#"{"sub":"cat","only_verbs":["docs:write"]}"#, "to_s1", "the second"),
            ("cat", r#"{"sub":"cat","only_verbs":["docs:read"]}"#, "", "a list that lacks the one held"),
            ("cat", r#"{"sub":"cat","only_verbs":[]}"#, "", "an empty list"),
            ("cat", r#"{"sub":"cat"}"#, whole("to_s1"), "no list"),
            ("bob", r#"{"sub":"ann","only_verbs":["docs:read"]}"#, "", "the letters are another's"),
            ("dan", r#"{"sub":"dan","only_verbs":["docs:read"]}"#, "to_s1 to_s2 to_s3", "a role above every estate counts at each"),
            ("ann", r#"{"sub":"ann","only_verbs":["docs:read"],"estate_id":"e1"}"#, "", "the projection asks for a caller who stands nowhere"),
        ] {
            db.execute(&format!("UPDATE {schema}_rows.letters SET addressee_id = $1"), &[&person]).expect("the addressee");
            assert_eq!(told(&mut db, schema, "letters_told", claims), want, "absent {absent}, {claims}: {why}");
        }
        db.batch_execute(&format!(
            "TRUNCATE {schema}_rows.letters;
             INSERT INTO {schema}_rows.letters (id, estate_id, space_ids) VALUES
               ('a', 'e1', ARRAY['s1']), ('b', 'e1', ARRAY['s1', 's2']), ('c', 'e2', ARRAY['s1']), ('d', 'e2', ARRAY['s3']), ('e', NULL, ARRAY['s1']),
               ('f', 'e1', ARRAY[]::text[]), ('g', 'e1', NULL), ('h', 'e1', ARRAY['s1', NULL]), ('i', 'e1', ARRAY['s1', 'gone']);"
        ))
        .expect("letters to several spaces");
        for (person, claims, want, why) in [
            ("ann", r#"{"sub":"ann","only_verbs":["docs:read"]}"#, "a", "a role at one space is none at the others the letter lists"),
            ("bob", r#"{"sub":"bob","only_verbs":["docs:read"]}"#, "a b", "a role at the estate is one at each of its spaces"),
            ("cat", r#"{"sub":"cat","only_verbs":["docs:write"]}"#, "a", "the second role of the sum"),
            ("dan", r#"{"sub":"dan","only_verbs":["docs:read"]}"#, "a b d", "a role above every estate, where each space lies in the letter's estate"),
            ("eve", r#"{"sub":"eve","only_verbs":["docs:read"]}"#, "", "a letter and a role naming one wrong estate meet at no space"),
            ("ann", r#"{"sub":"ann","only_verbs":["docs:write"]}"#, "", "the list lacks the permission"),
            ("ann", r#"{"sub":"ann"}"#, whole("a"), "no list"),
            ("fay", r#"{"sub":"fay","only_verbs":["docs:read"],"held_here":["docs:read"]}"#, "", "the carried list says nothing here"),
        ] {
            db.execute(&format!("UPDATE {schema}_rows.letters SET addressee_id = $1"), &[&person]).expect("the addressee");
            assert_eq!(told(&mut db, schema, "letters_sent", claims), want, "absent {absent}, {claims}: {why}");
        }
        db.batch_execute(&format!("DROP SCHEMA {schema}_rows CASCADE; DROP SCHEMA {schema}_auth CASCADE;")).expect("drop the schemas");
    }
}
