use demesne_postgres::{Called, call_functions};
use postgres::{Client, NoTls};

const RULES: &str = "
DROP SCHEMA IF EXISTS d_called CASCADE; CREATE SCHEMA d_called;
CREATE TABLE d_called.docs (id text PRIMARY KEY, owner text, pages integer);
CREATE TABLE d_called.seen (id text);
CREATE FUNCTION d_called.plain(p_id text) RETURNS boolean LANGUAGE plpgsql STABLE STRICT AS $f$BEGIN RETURN EXISTS (SELECT 1 FROM d_called.docs d WHERE d.id = p_id /*plain*/); END$f$;
CREATE FUNCTION d_called.branched(p_id text) RETURNS boolean LANGUAGE plpgsql STABLE AS $f$
BEGIN
  IF p_id IS NULL THEN
    RETURN false;
  ELSIF p_id = 'x' THEN
    PERFORM 1 FROM d_called.docs d WHERE d.id = p_id /*elsif*/;
    RAISE EXCEPTION 'never here' USING ERRCODE = 'check_violation';
  ELSE
    PERFORM 1 FROM d_called.docs d WHERE d.id = p_id /*else*/;
  END IF;
  RETURN true /*last*/;
END$f$;
CREATE FUNCTION d_called.looped(p_ids text[]) RETURNS SETOF text LANGUAGE plpgsql AS $f$
DECLARE r record;
BEGIN
  FOR r IN SELECT d.id FROM d_called.docs d WHERE d.id = ANY(p_ids) LOOP
    INSERT INTO d_called.seen (id) SELECT d.id FROM d_called.docs d WHERE d.id = r.id /*row*/;
    IF r.id = 'x' THEN RETURN; END IF;
  END LOOP;
  FOR i IN 1..cardinality(p_ids) BY 2 LOOP
    RETURN QUERY SELECT d.id FROM d_called.docs d WHERE d.id = ANY(p_ids[i:i + 1]) /*range*/;
  END LOOP;
END$f$;
CREATE FUNCTION d_called.blocks(p_id text) RETURNS boolean LANGUAGE plpgsql STABLE AS $f$
DECLARE r record;
BEGIN
  FOR r IN SELECT d.id, d.pages FROM d_called.docs d WHERE d.id = p_id LOOP
<<one>> BEGIN
IF (r.id = 'x') IS NOT TRUE THEN EXIT one; END IF;
<<two>> BEGIN
IF EXISTS (SELECT 1 FROM d_called.docs d WHERE d.id = r.id /*block*/) THEN EXIT two; END IF;
EXIT one;
END two;
RETURN EXISTS (SELECT 1 FROM d_called.docs d WHERE d.id = r.id /*past*/);
END one;
    CASE r.pages
      WHEN 1 THEN PERFORM 1 FROM d_called.docs d WHERE d.id = r.id /*when*/;
      ELSE PERFORM 1 FROM d_called.docs d WHERE d.id = r.id /*otherwise*/;
    END CASE;
  END LOOP;
  RETURN false;
END$f$;
CREATE FUNCTION d_called.kept(p_new record, p_old record) RETURNS boolean LANGUAGE plpgsql STABLE AS $f$BEGIN RETURN p_new.owner IS NOT DISTINCT FROM p_old.owner /*kept*/; END$f$;
CREATE FUNCTION d_called.listed() RETURNS SETOF text LANGUAGE sql STABLE AS $f$SELECT d.id FROM d_called.docs d WHERE d.owner = current_setting('d_called.claims')::json ->> 'sub'$f$;
CREATE FUNCTION d_called.fired() RETURNS trigger LANGUAGE plpgsql AS $f$BEGIN RETURN NEW; END$f$;
CREATE POLICY held ON d_called.docs FOR UPDATE WITH CHECK (d_called.kept(docs.*, (SELECT d FROM d_called.docs d WHERE d.id = docs.id)));
";

fn connect() -> Client {
    let dsn = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names the database these tests use");
    Client::connect(&dsn, NoTls).expect("connects")
}

fn all(db: &mut Client) -> Called {
    let every = "SELECT array_agg(oid::regprocedure::text ORDER BY proname) FROM pg_proc WHERE pronamespace = 'd_called'::regnamespace";
    let functions: Vec<String> = db.query_one(every, &[]).expect("the functions").get(0);
    call_functions(db, &functions, "d_called.claims").expect("called")
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_name_that_is_not_there_is_found_wherever_it_stands() {
    let mut db = connect();
    db.batch_execute("SELECT pg_advisory_lock(hashtext('d_called'))").expect("the schema to itself");
    db.batch_execute(RULES).expect("the rules");
    let called = all(&mut db);
    assert_eq!((called.whole, &called.wrong, &called.unread), (6, &vec![], &vec![]), "right as they stand");
    assert_eq!(called.triggers, ["d_called.fired()"]);
    for (place, function, planted) in [
        ("/*plain*/", "plain(", "AND d.nowhere"),
        ("/*elsif*/", "branched(", "AND d.nowhere"),
        ("/*else*/", "branched(", "AND d_called.nothing(d.id)"),
        ("/*last*/", "branched(", "AND nowhere"),
        ("/*row*/", "looped(", "AND EXISTS (SELECT 1 FROM d_called.nothing)"),
        ("/*range*/", "looped(", "AND d.nowhere"),
        ("/*block*/", "blocks(", "AND d.nowhere"),
        ("/*past*/", "blocks(", "AND d.nowhere"),
        ("/*when*/", "blocks(", "AND d_called.nothing(d.id)"),
        ("/*otherwise*/", "blocks(", "AND d.nowhere"),
        ("/*kept*/", "kept(", "AND p_new.nowhere"),
    ] {
        let rules = RULES.replace(place, planted);
        assert_ne!(rules, RULES, "{place} is planted");
        db.batch_execute(&rules).expect("Postgres takes it unread");
        let called = all(&mut db);
        let named: Vec<&str> = called.wrong.iter().map(|f| f.function.as_str()).collect();
        assert!(named.len() == 1 && named[0].contains(function), "{place}: {called:?}");
        assert!(called.wrong[0].detail.contains("no"), "{place}: {called:?}");
        assert_eq!((called.whole, called.unread.len()), (5, 0), "{place}: the rest stand");
    }
    db.batch_execute(&format!("{RULES}; ALTER TABLE d_called.docs RENAME COLUMN owner TO holder")).expect("a column renamed under them");
    let called = all(&mut db);
    let named: Vec<&str> = called.wrong.iter().map(|f| f.function.as_str()).collect();
    assert!(named.len() == 2 && named[0].contains("kept(") && named[1].contains("listed("), "a function in SQL is read too: {called:?}");
    let left: i64 = db.query_one("SELECT count(*) FROM d_called.seen", &[]).expect("seen").get(0);
    let copies: i64 = db.query_one("SELECT count(*) FROM pg_proc WHERE proname = 'demesne_called'", &[]).expect("copies").get(0);
    assert_eq!((left, copies), (0, 0), "nothing of it stays");
    db.batch_execute(&RULES.replace("BEGIN RETURN EXISTS", "BEGIN WHILE false LOOP NULL; END LOOP; RETURN EXISTS")).expect("a statement it doesn't read");
    let called = all(&mut db);
    assert!(called.unread.len() == 1 && called.unread[0].detail.contains("WHILE"), "said, never passed over: {called:?}");
    let absent = call_functions(&mut db, &["d_called.absent(text)".into()], "d_called.claims").expect("called");
    assert_eq!((absent.whole, absent.unread.len()), (0, 1), "{absent:?}");
    db.batch_execute("DROP SCHEMA d_called CASCADE").expect("dropped");
}
