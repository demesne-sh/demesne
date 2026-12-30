use postgres::{Client, NoTls};

const AT: &str = "demesne_nameless";

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the listing checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn listed(db: &mut Client, doc: &str) -> Vec<String> {
    let sql = format!("SELECT DISTINCT principal_id FROM {AT}.docs_accessors($1) WHERE principal_id IS NOT NULL ORDER BY 1");
    db.query(&sql, &[&doc]).unwrap_or_else(|e| panic!("{doc}: {e}")).iter().map(|row| row.get(0)).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_barred_row_that_names_nobody_takes_nobody_off_a_listing() {
    let mut db = connect();
    let src = format!(
        "definers schema \"{AT}\"\ntables schema \"{AT}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation reader: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation barred: member via barred_id\n  relation barred_too: member via barred_too_id\n  permission view = reader:read and not (barred + barred_too) @rls maps select\n}}\n"
    );
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let defs = demesne_emit_sql::Sql::new(&s).emit_definers().expect("the definers compile");
    db.batch_execute(&format!(
        "SELECT pg_advisory_lock(hashtext('{AT}')); DROP SCHEMA IF EXISTS {AT} CASCADE; CREATE SCHEMA {AT};
         CREATE TABLE {AT}.docs (id text PRIMARY KEY, estate_id text, barred_id text, barred_too_id text);
         CREATE TABLE {AT}.doc_acl (doc_id text, principal_kind text, principal_id text, access text);
         INSERT INTO {AT}.docs VALUES ('open', 'e1', '', ''), ('barred', 'e1', 'bob', 'bob'), ('nameless', 'e1', NULL, NULL), ('both', 'e1', 'bob', NULL);
         INSERT INTO {AT}.doc_acl SELECT d.id, 'member', m, 'read' FROM {AT}.docs d, unnest(ARRAY['ann', 'bob']) m;"
    ))
    .expect("a fresh schema and tables");
    db.batch_execute(&demesne_emit_sql::definers_sql(&defs)).expect("the functions apply");
    for (doc, want) in [("open", "ann bob"), ("barred", "ann"), ("nameless", "ann bob"), ("both", "ann")] {
        assert_eq!(listed(&mut db, doc).join(" "), want, "{doc}");
    }
    db.batch_execute(&format!("DROP SCHEMA {AT} CASCADE")).expect("drop the schema");
}
