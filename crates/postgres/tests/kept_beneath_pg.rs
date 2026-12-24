use postgres::{Client, NoTls, Transaction};

const ROWS: &str = "demesne_beneath_rows";
const AUTH: &str = "demesne_beneath_auth";
const CALLER: &str = "demesne_beneath_caller";

const SPEC: &str = r#"topology { level platform virtual level estate parent platform level space parent estate }
subject member { anchor estate; reach self; identifies sub; roles none }
closure paths(anc, des) base spaces(id, parent_id)
exclusion barred {
  table bars
  scoped estate
  covers what what_id
  principal who who_id
  kept at kept_at through closure paths from claim space_id or claim reach "estate"
  access read stops_read, write stops_write
  person member
  kind "member" named
}
exclusion shut {
  table shuts
  scoped estate
  covers what what_id
  principal who who_id
  access read stops_read
  person member
  kind "member" named
}
object doc {
  table docs
  scoped estate
  excluded by barred covers "doc" id scopes for read as barred_docs
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
  permission drop = @scoped @rls maps delete
  require view = not @excluded(barred, read, except beneath)
  require edit = not @excluded(barred, read, except beneath) and not @excluded(barred, write, except beneath)
  require drop = not @excluded(barred, read, except beneath) and not @excluded(barred, write, except beneath)
  projection counting_every_one(id text) = @claim("act", "find") and not @excluded(barred, read)
}
object desk {
  table desks
  scoped platform
  excluded by barred covers "doc" id within claims
  projection open_desks(id text) = @claim("act", "find") and not @excluded(barred, read, except beneath)
}
object paper {
  table papers
  scoped estate
  relation owner: member via owner_id
  relation grantee: member via grant paper_grants(paper_id, principal_kind, principal_id, access)
  excluded by barred covers "paper" id
  excluded by shut covers "paper" id
  permission view = owner + grantee:read @rls maps select
  require view = not @excluded(barred, read, except beneath) and not @excluded(shut, read)
}
object remark {
  table remarks
  scoped estate
  relation on_doc: member via object doc->view on doc_id asked together in setting docs_named
  permission view = @scoped and on_doc @rls maps select
}
"#;

/// Each space with the one above it.
const TREE: [(&str, Option<&str>); 5] = [("top", None), ("mid", Some("top")), ("low", Some("mid")), ("side", Some("top")), ("other", None)];

/// Where an exclusion is kept: the estate, each space, and one the tree doesn't hold.
const KEPT_AT: [Option<&str>; 7] = [None, Some("top"), Some("mid"), Some("low"), Some("side"), Some("other"), Some("lost")];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stands {
    At(&'static str),
    AboveAll,
    Unknown,
}

/// What the claims add to the person and the estate, and where the caller stands by them.
const CALLERS: [(&str, Stands); 12] = [
    (r#","space_id":"top""#, Stands::At("top")),
    (r#","space_id":"mid""#, Stands::At("mid")),
    (r#","space_id":"low""#, Stands::At("low")),
    (r#","space_id":"side""#, Stands::At("side")),
    (r#","space_id":"lost""#, Stands::At("lost")),
    (r#","space_id":"mid","reach":"estate""#, Stands::At("mid")),
    (r#","reach":"estate""#, Stands::AboveAll),
    (r#","space_id":"","reach":"estate""#, Stands::AboveAll),
    (r#","space_id":null,"reach":"estate""#, Stands::AboveAll),
    (r#","reach":"space""#, Stands::Unknown),
    (r#","space_id":"""#, Stands::Unknown),
    ("", Stands::Unknown),
];

fn strictly_beneath(kept: &str, at: &str) -> bool {
    let above = |space: &str| TREE.iter().find(|(id, _)| *id == space).and_then(|(_, parent)| *parent);
    std::iter::successors(above(kept), |space| above(space)).any(|space| space == at)
}

fn counts(kept: Option<&str>, stands: Stands) -> bool {
    match (kept, stands) {
        (None, _) | (_, Stands::Unknown) => true,
        (Some(_), Stands::AboveAll) => false,
        (Some(kept), Stands::At(at)) => !strictly_beneath(kept, at),
    }
}

fn install() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    db.batch_execute("SELECT pg_advisory_lock(55931)").expect("one test at a time");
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
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, body text);
         CREATE TABLE desks (id text PRIMARY KEY);
         CREATE TABLE papers (id text PRIMARY KEY, estate_id text, owner_id text);
         CREATE TABLE paper_grants (paper_id text, principal_kind text, principal_id text, access text);
         CREATE TABLE remarks (id text PRIMARY KEY, estate_id text, doc_id text);
         CREATE TABLE bars (what text, what_id text, who text, who_id text, estate_id text, kept_at text, stops_read boolean, stops_write boolean);
         CREATE TABLE shuts (what text, what_id text, who text, who_id text, estate_id text, stops_read boolean);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), sql.triggers_sql(), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, UPDATE, DELETE ON {ROWS}.docs, {ROWS}.remarks TO {CALLER};
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {AUTH} TO {CALLER}; SET search_path = {ROWS};
         INSERT INTO docs VALUES ('d1', 'e1', 'first'), ('d2', 'e2', 'first'); INSERT INTO remarks VALUES ('r1', 'e1', 'd1'); INSERT INTO desks VALUES ('d1');
         INSERT INTO papers VALUES ('p1', 'e1', 'bob'); INSERT INTO paper_grants VALUES ('p1', 'member', 'ann', 'read');"
    ))
    .expect("grants and rows");
    for (id, parent) in TREE {
        db.execute("INSERT INTO spaces VALUES ($1, $2) ON CONFLICT DO NOTHING", &[&id, &parent]).expect("a space");
    }
    db.batch_execute(
        "INSERT INTO paths WITH RECURSIVE up AS (SELECT id AS anc, id AS des FROM spaces UNION ALL SELECT s.parent_id, up.des FROM up JOIN spaces s ON s.id = up.anc WHERE s.parent_id IS NOT NULL) SELECT anc, des FROM up ON CONFLICT DO NOTHING",
    )
    .expect("the closure, each space with itself");
    db
}

fn under<T>(db: &mut Client, kept: Option<&str>, estate: &str, stops: (bool, bool), more: &str, ask: impl FnOnce(&mut Transaction<'_>) -> T) -> T {
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("INSERT INTO bars VALUES ('doc', 'd1', 'member', 'ann', $1, $2, $3, $4)", &[&estate, &kept, &stops.0, &stops.1]).expect("the exclusion");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller's role");
    let claims = format!(r#"{{"sub":"ann","estate_id":"e1","act":"find"{more}}}"#);
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let answer = ask(&mut tx);
    tx.rollback().expect("rollback");
    answer
}

fn changed(tx: &mut Transaction<'_>, sql: &str) -> bool {
    match tx.execute(sql, &[]) {
        Ok(n) => n == 1,
        Err(e) => {
            assert_eq!(e.code().map(postgres::error::SqlState::code), Some("42501"), "{sql}: {e}");
            false
        }
    }
}

fn found(tx: &mut Transaction<'_>, sql: &str) -> bool {
    tx.query(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).len() == 1
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_exclusion_counts_but_those_kept_beneath_the_caller() {
    let mut db = install();
    let (mut kept_out, mut let_in) = (0, 0);
    for (kept, more, stands) in KEPT_AT.into_iter().flat_map(|kept| CALLERS.map(|(more, stands)| (kept, more, stands))) {
        let counted = counts(kept, stands);
        let case = format!("kept at {kept:?}, the caller {stands:?} by {more}");
        if counted {
            kept_out += 1;
        } else {
            let_in += 1;
        }
        let read = |tx: &mut Transaction<'_>| found(tx, "SELECT id FROM docs WHERE id = 'd1'");
        assert_eq!(under(&mut db, kept, "e1", (true, false), more, read), !counted, "a read, {case}");
        let in_the_list = |tx: &mut Transaction<'_>| found(tx, &format!("SELECT FROM {AUTH}.barred_docs() AS t(kind, id) WHERE kind = 'doc' AND id = 'd1'"));
        assert_eq!(under(&mut db, kept, "e1", (true, false), more, in_the_list), counted, "the list of scopes says what a read does, {case}");
        let by_claims = |tx: &mut Transaction<'_>| found(tx, &format!("SELECT FROM {AUTH}.open_desks() AS t(id) WHERE id = 'd1'"));
        assert_eq!(under(&mut db, kept, "e1", (true, false), more, by_claims), !counted, "a row at no level, asked by the claims, {case}");
        for named in ["[]", r#"["d1"]"#] {
            let borrowed = |tx: &mut Transaction<'_>| {
                tx.query("SELECT set_config('request.docs_named', $1, true)", &[&named]).expect("the rows named");
                found(tx, "SELECT id FROM remarks WHERE id = 'r1'")
            };
            assert_eq!(under(&mut db, kept, "e1", (true, false), more, borrowed), !counted, "borrowed with {named} named, {case}");
        }
        for write in ["UPDATE docs SET body = 'second' WHERE id = 'd1'", "DELETE FROM docs WHERE id = 'd1'"] {
            for stops in [(true, false), (false, true)] {
                assert_eq!(under(&mut db, kept, "e1", stops, more, |tx| changed(tx, write)), !counted, "{write}, stopping {stops:?}, {case}");
            }
        }
        let every = |tx: &mut Transaction<'_>| found(tx, &format!("SELECT * FROM {AUTH}.counting_every_one() AS t(id) WHERE id = 'd1'"));
        assert!(!under(&mut db, kept, "e1", (true, false), more, every), "without the words every one counts, {case}");
    }
    assert!(kept_out > 20 && let_in > 10, "both answers are asked for: {kept_out} and {let_in}");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_exclusion_of_another_estate_keeps_nobody_from_this_one() {
    let mut db = install();
    for kept in KEPT_AT {
        for (more, stands) in CALLERS {
            let read = |tx: &mut Transaction<'_>| found(tx, "SELECT id FROM docs WHERE id = 'd1'");
            assert!(under(&mut db, kept, "e2", (true, true), more, read), "kept at {kept:?}, the caller {stands:?}");
        }
    }
}

/// The claims of each listed way in, by what a request must carry: none, or each key with its value.
type Ways = Vec<Vec<(String, String)>>;

fn listed(tx: &mut Transaction<'_>, who: &str) -> Ways {
    let sql = format!("SELECT via_claim_keys, via_claim_values FROM {AUTH}.papers_accessors_conditional('p1') WHERE principal_id = $1");
    let ways = tx.query(&sql, &[&who]).unwrap_or_else(|e| panic!("{sql}: {e}"));
    ways.iter()
        .map(|r| {
            let (keys, values) = (r.get::<_, Option<Vec<String>>>(0).unwrap_or_default(), r.get::<_, Option<Vec<String>>>(1).unwrap_or_default());
            assert_eq!(keys.len(), values.len(), "each claim has its value");
            keys.into_iter().zip(values).collect()
        })
        .collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_listing_names_whom_the_rule_lets_in_and_where_they_must_stand() {
    let mut db = install();
    let standings = ["top", "mid", "low", "side", "other", "lost"].map(|at| [("space_id", at), ("reach", "")]);
    let standings: Vec<_> = standings.into_iter().chain([[("space_id", ""), ("reach", "estate")], [("space_id", ""), ("reach", "")]]).collect();
    let (mut everywhere, mut somewhere, mut never) = (0, 0, 0);
    let firsts = KEPT_AT.into_iter().flat_map(|first| [(first, false), (first, true)]);
    for ((first, shut), second) in firsts.flat_map(|first| KEPT_AT.into_iter().map(Some).chain([None]).map(move |second| (first, second))) {
        let mut tx = db.transaction().expect("a transaction");
        if shut {
            tx.execute("INSERT INTO shuts VALUES ('paper', 'p1', 'member', 'ann', 'e1', true)", &[]).expect("the other exclusion");
        }
        for kept in std::iter::once(first).chain(second) {
            tx.execute("INSERT INTO bars VALUES ('paper', 'p1', 'member', 'ann', 'e1', $1, true, false)", &[&kept]).expect("the exclusion");
        }
        for who in ["ann", "bob"] {
            let ways = listed(&mut tx, who);
            assert!(!shut || who == "bob" || ways.is_empty(), "what is shut is shut wherever {who} stands: {ways:?}");
            for standing in &standings {
                let claims: Vec<String> = standing.iter().map(|(key, value)| format!(r#""{key}":"{value}""#)).collect();
                let claims = format!(r#"{{"sub":"{who}","estate_id":"e1",{}}}"#, claims.join(","));
                let asked = format!("SELECT {AUTH}.papers_admits('p1', '{claims}'::jsonb)");
                let admitted: bool = tx.query_one(&asked, &[]).unwrap_or_else(|e| panic!("{asked}: {e}")).get(0);
                let carried = |way: &Vec<(String, String)>| way.iter().all(|(key, value)| standing.contains(&(key.as_str(), value.as_str())));
                assert_eq!(ways.iter().any(carried), admitted, "{who}, kept at {first:?} and {second:?}, shut: {shut}, by {claims}: {ways:?}");
            }
            match ways.as_slice() {
                [] => never += 1,
                ways if ways.iter().any(Vec::is_empty) => everywhere += 1,
                _ => somewhere += 1,
            }
        }
        tx.rollback().expect("rollback");
    }
    assert!(everywhere > 10 && somewhere > 10 && never > 5, "every answer is given: {everywhere}, {somewhere}, {never}");
}
