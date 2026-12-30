use demesne_emit_sql::{GenFn, Sql};
use demesne_syntax::{CompPath, Repr};

const HOPS: &str =
    "(every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(doc_id, rule))))";
const VIEW: &str = "some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent)) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and lent))";
const COUNT: &str = "(SELECT count(*) FROM auth.trail_hops_along_trail(";

fn spec(nested: usize, path: &str) -> String {
    format!(
        "definers schema \"auth\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested {nested}\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) {path} along {HOPS}\n  permission view = {VIEW} @rls maps select\n  projection lent_docs(id text) through lent window by id text = @kind(\"member\")\n}}\n"
    )
}

fn definers(src: &str) -> Vec<GenFn> {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    Sql::new(&s).emit_definers().unwrap_or_else(|e| panic!("{e}\n{src}"))
}

fn text(defs: &[GenFn], name: &str) -> String {
    let made: String = defs.iter().filter(|f| f.name == name).map(GenFn::create_sql).collect();
    assert!(!made.is_empty(), "no {name} among {:?}", defs.iter().map(|f| &f.name).collect::<Vec<_>>());
    made
}

fn path_of(path: &str) -> CompPath {
    let s = demesne_syntax::parse(&spec(0, path)).unwrap_or_else(|e| panic!("{path}: {e}"));
    let lent = s.objects[0].relations.iter().find(|r| r.name == "lent").expect("the chain");
    let Repr::Composition(vc) = &lent.repr else { panic!("a composition") };
    vc.path.clone().expect("a path")
}

#[test]
fn a_path_says_how_many_rows_it_has() {
    let said = |path: &str| path_of(path).rows.map(|rows| (rows.col, rows.less));
    assert_eq!(said("path trail rows depth less 1"), Some(("depth".to_owned(), 1)));
    assert_eq!(said("path trail rows hops"), Some(("hops".to_owned(), 0)));
    assert_eq!(said("path select trail, update trail rows depth less 1"), Some(("depth".to_owned(), 1)));
    assert_eq!(said("path trail"), None);
}

#[test]
fn a_path_column_named_rows_is_still_one() {
    for (path, cols) in [
        ("path rows", vec![("", "rows")]),
        ("path select rows", vec![("select", "rows")]),
        ("path select rows, update trail", vec![("select", "rows"), ("update", "trail")]),
    ] {
        let read = path_of(path);
        assert_eq!(read.cols.iter().map(|(op, col)| (op.as_str(), col.as_str())).collect::<Vec<_>>(), cols, "{path}");
        assert_eq!(read.rows, None, "{path}");
    }
    let counted = path_of("path rows rows rows less 2");
    assert_eq!((counted.col_for("select"), counted.rows.as_ref().map(|rows| (rows.col.as_str(), rows.less))), (Some("rows"), Some(("rows", 2))));
}

#[test]
fn a_count_that_is_no_number_is_refused() {
    for path in ["path trail rows depth less", "path trail rows depth less one", "path trail rows depth less 99999999999", "path trail less 1"] {
        assert!(demesne_syntax::parse(&spec(0, path)).is_err(), "{path}");
    }
}

#[test]
fn a_path_with_another_number_of_rows_lets_nobody_in_and_bars_in_an_exception() {
    let defs = definers(&spec(1, "path trail rows depth less 1"));
    for (name, key, said) in
        [("doc_composition_lent", "demesne_route.demesne_path", "demesne_route.demesne_said"), ("doc_composition_lent_0", "e.trail::text", "e.depth::bigint")]
    {
        let lower = text(&defs, name);
        assert!(lower.contains(&format!("({COUNT}{key})) + 1 = {said}) IS TRUE AND (")), "{name}:\n{lower}");
        assert!(!lower.contains(&format!("{said}) IS NOT TRUE OR (")), "{name}:\n{lower}");
        let upper = text(&defs, &format!("{name}_upper"));
        assert!(upper.contains(&format!("({COUNT}{key})) + 1 = {said}) IS NOT TRUE OR (")), "{name}_upper:\n{upper}");
        assert!(!upper.contains(&format!("{said}) IS TRUE AND (")), "{name}_upper:\n{upper}");
    }
    let whole = text(&definers(&spec(0, "path trail rows hops")), "doc_composition_lent");
    assert!(whole.contains(&format!("({COUNT}demesne_route.demesne_path)) = demesne_route.demesne_said) IS TRUE AND (")), "{whole}");
}

#[test]
fn an_answer_about_a_path_is_kept_by_the_number_it_was_asked_with() {
    let chain = text(&definers(&spec(0, "path trail rows depth less 1")), "doc_composition_lent");
    assert!(chain.contains(", e.trail::text AS demesne_path, e.depth::bigint AS demesne_said FROM doc_routes e"), "{chain}");
    let key = "convert_to((coalesce(demesne_route.demesne_said::text, 'n') || coalesce('=' || demesne_route.demesne_path, '')), 'UTF8')";
    assert!(chain.contains(key) && !chain.contains("convert_to(demesne_route.demesne_path, 'UTF8')"), "{chain}");
}

#[test]
fn a_projection_through_the_chain_counts_too() {
    let shown = text(&definers(&spec(0, "path trail rows depth less 1")), "lent_docs");
    for part in [
        ", e.trail::text AS demesne_path, e.depth::bigint AS demesne_said",
        &format!("({COUNT}p.demesne_path)) + 1 = p.demesne_said) IS TRUE AND ("),
        "(r.demesne_path, r.demesne_said) IN (SELECT p.demesne_path, p.demesne_said FROM ",
    ] {
        assert!(shown.contains(part), "missing `{part}`:\n{shown}");
    }
}

#[test]
fn a_path_that_says_no_number_is_not_counted() {
    for f in definers(&spec(1, "path trail")) {
        let sql = f.create_sql();
        assert!(!sql.contains(COUNT) && !sql.contains("demesne_said"), "{sql}");
    }
}
