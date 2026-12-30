use crate::definers::Definers;
use crate::genfn::Param;
use crate::genfn::{Bound, Calls, DefinerArm, Execute, GenFn, Language, Security};
use crate::hoist::Hoist;
use crate::proofs::chosen_names;
use crate::rls::{ELEMENT_COLUMN, Virtual, along_fn, gone_fn, leaf};
use crate::tail::{Tail, rest_fn};
use crate::{Binds, Sql};
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_model::analysis::{Bounded, Cut, CutAt, Rels, asked_without, compositions_asked_for_the_gone, cut_tree_following, reached_through, rels_of};
use demesne_model::conditional::{ELEMENT, SLOT, row_term_sql};

pub(crate) const HOP: &str = "demesne_hop";
pub(crate) const STATEMENT: &str = "(SELECT gen_random_uuid()::text)";
pub(crate) const OWN_STATEMENT: &str = "p_statement";
const MEMO_HEAD_CHANGED: &str = "__demesne_memo_head_changed__";
const MEMO_HEAD_KEPT: &str = "__demesne_memo_head_kept__";
const NAME_BYTES: usize = 63;
const MEMO_SLOTS: usize = 8;
const MEMO_ENTRIES: usize = 1024;
const MEMO_ONCE_BYTES: usize = 512;
const ROUTE: &str = "demesne_route";
use demesne_runtime::quote_literal;
use demesne_syntax::{CompPath, Object, Perm, PermNode, Quantifier, Relation, Repr, RequiredOf, SomeScope, Subject, Term, ViaComposition};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

type R<T> = Result<T, String>;

pub(crate) const READ_OP: &str = "select";

const ARMS: [(&str, &str); 3] = [("read", "select"), ("write", "update"), ("delete", "delete")];

pub(crate) fn mapped<'a>(obj: &'a Object, op: &str) -> Option<&'a Perm> {
    obj.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op)
}

fn read_chains(obj: &Object) -> Vec<&str> {
    let Some(read) = mapped(obj, "select") else { return Vec::new() };
    let named: BTreeSet<&str> = read.tree.leaves_deep().into_iter().map(Term::ident).collect();
    obj.relations
        .iter()
        .filter(|r| matches!(&r.repr, Repr::Composition(vc) if vc.path.is_some()) && named.contains(r.name.as_str()))
        .map(|r| r.name.as_str())
        .collect()
}

pub(crate) fn followed_at_ancestors<'o>(obj: &'o Object, r: &Relation) -> Vec<&'o str> {
    let read = read_chains(obj);
    match &r.repr {
        Repr::Composition(vc) if vc.path.is_some() && !read.contains(&r.name.as_str()) => read,
        _ => Vec::new(),
    }
}

/// The object as `r` judges its rows: what it is asked `without` answers no, and where the composition is `judged by` a predicate, that one maps the operation it is followed for.
pub(crate) fn judged_as<'o>(obj: &'o Object, r: &Relation) -> Cow<'o, Object> {
    let Repr::Composition(vc) = &r.repr else { return Cow::Borrowed(obj) };
    let left_out: Vec<&str> = vc.without.iter().map(String::as_str).collect();
    let obj = if left_out.is_empty() { Cow::Borrowed(obj) } else { Cow::Owned(asked_without(obj, &left_out)) };
    let (Some(op), Some(verb)) = (&vc.followed_for, &vc.judged_by) else { return obj };
    let mut judged = obj.into_owned();
    judged.perms.retain(|pm| pm.verb == *verb || !pm.has_layer("rls") || pm.maps() != op);
    for pm in judged.perms.iter_mut().filter(|pm| pm.verb == *verb) {
        (pm.maps, pm.predicate_only) = (Some(op.clone()), false);
    }
    Cow::Owned(judged)
}

fn asked_at_the_far_end<'o>(r: &'o Relation, op: &str) -> Option<&'o str> {
    match &r.repr {
        Repr::Composition(vc) => vc.asked_for(op),
        _ => None,
    }
}

fn without_the_requires_it_replaces(obj: &Object, r: &Relation) -> Object {
    if matches!(&r.repr, Repr::Composition(vc) if vc.judged_by.is_some()) {
        return obj.clone();
    }
    let replaced = |verb: &str| obj.perms.iter().any(|pm| pm.verb == verb && pm.has_layer("rls") && asked_at_the_far_end(r, pm.maps()).is_some());
    let mut kept = obj.clone();
    kept.requires.retain(|rq| rq.written || !replaced(&rq.verb));
    kept
}

pub(crate) fn ancestor_rule(obj: &Object, r: &Relation, upper: bool, follows: bool) -> Object {
    let cut = Cut { upper, positive: CutAt::Never, negative: if follows { CutAt::Keep } else { CutAt::Unknown }, given: None };
    reached_through(&without_the_requires_it_replaces(obj, r), &r.name, cut, &followed_at_ancestors(obj, r))
}

fn widening_somes_beside(n: &PermNode) -> Vec<(&SomeScope, Vec<&PermNode>)> {
    match n {
        PermNode::Leaf(t) => t.some_scope().map(|scope| (scope, Vec::new())).into_iter().collect(),
        PermNode::Not(_) => Vec::new(),
        PermNode::Or(kids) => kids.iter().flat_map(widening_somes_beside).collect(),
        PermNode::And(kids) => kids
            .iter()
            .enumerate()
            .flat_map(|(at, k)| {
                widening_somes_beside(k).into_iter().map(move |(scope, mut beside)| {
                    beside.extend(kids.iter().enumerate().filter(|(other, _)| *other != at).map(|(_, kid)| kid));
                    (scope, beside)
                })
            })
            .collect(),
    }
}

fn grouped_by_what_they_sit_beside(n: &PermNode) -> Vec<(Vec<&PermNode>, Vec<&SomeScope>)> {
    let mut groups: Vec<(Vec<&PermNode>, Vec<&SomeScope>)> = Vec::new();
    for (scope, beside) in widening_somes_beside(n) {
        let same = |other: &Vec<&PermNode>| other.len() == beside.len() && other.iter().zip(&beside).all(|(a, b)| std::ptr::eq(*a, *b));
        match groups.iter_mut().find(|(other, _)| same(other)) {
            Some((_, scopes)) => scopes.push(scope),
            None => groups.push((beside, vec![scope])),
        }
    }
    groups
}

fn widening_somes(n: &PermNode) -> Vec<&SomeScope> {
    match n {
        PermNode::Leaf(t) => t.some_scope().into_iter().collect(),
        PermNode::Not(_) => Vec::new(),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().flat_map(widening_somes).collect(),
    }
}

pub(crate) fn statement_call_prefix(schema: &str, name: &str, args: &str) -> String {
    format!("{schema}.{name}({args}")
}

pub(crate) fn statement_call(schema: &str, name: &str, args: &str) -> String {
    format!("{}, {STATEMENT})", statement_call_prefix(schema, name, args))
}

fn settings_read(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices("current_setting('").filter_map(move |(at, open)| {
        let rest = &text[at + open.len()..];
        rest.find('\'').map(|end| &rest[..end])
    })
}

pub(crate) fn memo_setting(schema: &str, name: &str) -> Option<String> {
    (crate::remembered::plain(schema) && crate::remembered::plain(name)).then(|| format!("demesne.{schema}.{name}.memo"))
}

fn settings_reached<'t>(calls: &Calls, texts: &'t [String], from: usize) -> BTreeSet<&'t str> {
    let reached = calls.reached(texts, [from]);
    (0..texts.len()).filter(|&i| reached[i]).flat_map(|i| settings_read(&texts[i])).filter(|name| !name.starts_with("demesne.")).collect()
}

fn memo_head(names: &BTreeSet<&str>, head: &str) -> (String, String) {
    let (mut changed, mut kept) = (String::new(), String::new());
    for (i, name) in names.iter().enumerate() {
        let (copy, read) = (quote_literal(&format!("{head}_{i}")), format!("coalesce(current_setting({}, true), '')", quote_literal(name)));
        write!(changed, " OR current_setting({copy}, true) IS DISTINCT FROM {read}").expect("fmt::Write for String never fails");
        writeln!(kept, "        demesne_set := set_config({copy}, {read}, true);").expect("fmt::Write for String never fails");
    }
    (changed, kept)
}

pub(crate) fn memo_heads(mut fns: Vec<GenFn>, schema: &str) -> Vec<GenFn> {
    let texts: Vec<String> = fns.iter().map(GenFn::create_sql).collect();
    let calls = Calls::of(&fns);
    let heads: Vec<Option<(String, String)>> = (0..fns.len())
        .map(|i| {
            fns[i].body.contains(MEMO_HEAD_CHANGED).then(|| {
                let memo = memo_setting(schema, &fns[i].name).expect("a function whose body keeps a memo has a plain memo setting");
                memo_head(&settings_reached(&calls, &texts, i), &format!("{memo}_head"))
            })
        })
        .collect();
    for (f, head) in fns.iter_mut().zip(heads) {
        if let Some((changed, kept)) = head {
            f.body = f.body.replace(MEMO_HEAD_CHANGED, &changed).replace(MEMO_HEAD_KEPT, &kept);
        }
    }
    fns
}

struct MemoArm {
    access: &'static str,
    routes: String,
    admits: String,
    path: Option<String>,
    /// What an answer about a path is kept by.
    path_key: String,
}

fn found_on(path: Option<&String>) -> String {
    match path {
        Some(path) => format!("IF demesne_ok THEN\n        IF ({path}) THEN\n          RETURN true;\n        END IF;\n      END IF;"),
        None => "IF demesne_ok THEN\n        RETURN true;\n      END IF;".to_string(),
    }
}

fn memo_body(setting: Option<&str>, required: &[String], arms: &[MemoArm]) -> String {
    let required = required.join(" OR ");
    let paths = arms.iter().any(|arm| arm.path.is_some());
    let mut b = match setting {
        Some(setting) => memo_preamble(&quote_literal(setting), &required, paths),
        None => format!(
            "#variable_conflict use_column\nDECLARE\n  demesne_ok boolean;\n  {ROUTE} record;\nBEGIN\n  IF {required} THEN\n    RETURN NULL;\n  END IF;\n"
        ),
    };
    for arm in arms {
        match setting {
            Some(setting) => b.push_str(&memo_arm(&quote_literal(setting), arm, paths)),
            None => write!(
                b,
                "  IF p_access = {access} THEN\n    FOR {ROUTE} IN {routes} LOOP\n      demesne_ok := {admits};\n      {found}\n    END LOOP;\n    RETURN false;\n  END IF;\n",
                access = quote_literal(arm.access),
                routes = arm.routes,
                admits = arm.admits,
                found = found_on(arm.path.as_ref()),
            )
            .expect("fmt::Write for String never fails"),
        }
    }
    b.push_str("  RETURN false;\nEND");
    b
}

fn slot_parts(slots: &str, path_slots: &str, paths: bool) -> (String, String, String) {
    if paths {
        (
            "  demesne_paths_on boolean := false;\n  demesne_paths_name text;\n  demesne_paths text := '';\n".to_string(),
            format!("        demesne_set := set_config({path_slots} || demesne_next, '', true);\n"),
            format!(
                "      demesne_on := substr(demesne_dir, demesne_at - 1, 1) <> 'a';
      demesne_paths_on := substr(demesne_dir, demesne_at - 1, 1) <> 'p';
      demesne_slot_name := {slots} || substr(demesne_dir, demesne_at - 2, 1);
      demesne_slot := coalesce(current_setting(demesne_slot_name, true), '');
      IF demesne_paths_on THEN
        demesne_paths_name := {path_slots} || substr(demesne_dir, demesne_at - 2, 1);
        demesne_paths := coalesce(current_setting(demesne_paths_name, true), '');
      END IF;
"
            ),
        )
    } else {
        (
            String::new(),
            String::new(),
            format!(
                "      demesne_on := true;
      demesne_slot_name := {slots} || substr(demesne_dir, demesne_at - 2, 1);
      demesne_slot := coalesce(current_setting(demesne_slot_name, true), '');
"
            ),
        )
    }
}

fn memo_preamble(setting: &str, required: &str, paths: bool) -> String {
    let base = setting.trim_matches('\'');
    let (slots, path_slots, head_setting) = (quote_literal(&format!("{base}_")), quote_literal(&format!("{base}_p")), quote_literal(&format!("{base}_head")));
    let once = quote_literal(&format!("{base}_once"));
    let (declared, cleared, opened) = slot_parts(&slots, &path_slots, paths);
    format!(
        "#variable_conflict use_column
DECLARE
  demesne_head text;
  demesne_dir text;
  demesne_at integer := 0;
  demesne_next text;
  demesne_on boolean := false;
  demesne_slot_name text;
  demesne_slot text := '';
  demesne_set text;
{declared}  demesne_entry text;
  demesne_found integer;
  demesne_ok boolean;
  {ROUTE} record;
BEGIN
  IF {required} THEN
    RETURN NULL;
  END IF;
  IF p_statement IS NOT NULL THEN
    demesne_dir := coalesce(current_setting({setting}, true), '');
    demesne_at := strpos(demesne_dir, chr(2) || p_statement || chr(3));
    IF (CASE
      WHEN demesne_at > 0 THEN substr(demesne_dir, demesne_at - 1, 1) <> '-'
      WHEN strpos(coalesce(current_setting({once}, true), ''), chr(2) || p_statement || chr(3)) > 0 THEN true
      ELSE length(set_config({once}, left(chr(2) || p_statement || chr(3) || coalesce(current_setting({once}, true), ''), {MEMO_ONCE_BYTES}), true)) < 0
    END) THEN
      demesne_head := statement_timestamp()::text;
      IF current_setting({head_setting}, true) IS DISTINCT FROM demesne_head{MEMO_HEAD_CHANGED} OR left(demesne_dir, 1) <> chr(4) THEN
        demesne_dir := chr(4) || '0';
        demesne_at := 0;
        demesne_set := set_config({head_setting}, demesne_head, true);
{MEMO_HEAD_KEPT}      END IF;
      IF demesne_at = 0 THEN
        demesne_next := substr(demesne_dir, 2, 1);
        demesne_at := strpos(demesne_dir, chr(5) || demesne_next);
        IF demesne_at > 0 THEN
          demesne_dir := left(demesne_dir, demesne_at - 1) || substr(demesne_dir, demesne_at + strpos(substr(demesne_dir, demesne_at), chr(3)));
        END IF;
        demesne_dir := overlay(demesne_dir PLACING ((demesne_next::integer + 1) % {MEMO_SLOTS})::text FROM 2 FOR 1) || chr(5) || demesne_next || '+' || chr(2) || p_statement || chr(3);
        demesne_set := set_config({setting}, demesne_dir, true);
        demesne_set := set_config({slots} || demesne_next, '', true);
{cleared}        demesne_at := strpos(demesne_dir, chr(2) || p_statement || chr(3));
      END IF;
{opened}    END IF;
  END IF;
"
    )
}

struct Kept<'k> {
    slot: &'k str,
    name: &'k str,
    on: &'k str,
    off: &'k str,
}

const ANCESTORS: Kept<'static> = Kept { slot: "demesne_slot", name: "demesne_slot_name", on: "demesne_on", off: "'-'" };
const ANCESTORS_BESIDE_PATHS: Kept<'static> =
    Kept { slot: "demesne_slot", name: "demesne_slot_name", on: "demesne_on", off: "CASE WHEN demesne_paths_on THEN 'a' ELSE '-' END" };
const PATHS: Kept<'static> =
    Kept { slot: "demesne_paths", name: "demesne_paths_name", on: "demesne_paths_on", off: "CASE WHEN demesne_on THEN 'p' ELSE '-' END" };

fn remembered(setting: &str, access: &str, (marker, key): (&str, &str), judged: &str, pad: &str, kept: &Kept<'_>) -> String {
    let Kept { slot, name, on, off } = kept;
    format!(
        "{pad}demesne_found := 0;
{pad}IF {on} THEN
{pad}  demesne_entry := chr(4) || {access} || {marker} || coalesce(encode(convert_to({key}, 'UTF8'), 'hex'), 'n') || chr(6);
{pad}  demesne_found := strpos({slot}, demesne_entry);
{pad}END IF;
{pad}IF demesne_found > 0 THEN
{pad}  demesne_ok := substr({slot}, demesne_found + length(demesne_entry), 1) = 't';
{pad}  IF left({slot}, 1) <> 'h' THEN
{pad}    {slot} := 'h' || {slot};
{pad}    {slot} := set_config({name}, {slot}, true);
{pad}  END IF;
{pad}ELSE
{pad}  demesne_ok := {judged};
{pad}  IF {on} THEN
{pad}    IF length({slot}) - length(replace({slot}, chr(4), '')) < {MEMO_ENTRIES} THEN
{pad}      {slot} := {slot} || demesne_entry || CASE WHEN demesne_ok THEN 't' ELSE 'f' END;
{pad}      {slot} := set_config({name}, {slot}, true);
{pad}    ELSIF left({slot}, 1) = 'h' THEN
{pad}      demesne_found := length({slot}) / 2;
{pad}      {slot} := substr({slot}, demesne_found + strpos(substr({slot}, demesne_found), chr(4)) - 1) || demesne_entry || CASE WHEN demesne_ok THEN 't' ELSE 'f' END;
{pad}      {slot} := set_config({name}, {slot}, true);
{pad}    ELSE
{pad}      {on} := false;
{pad}      demesne_dir := overlay(demesne_dir PLACING {off} FROM demesne_at - 1 FOR 1);
{pad}      demesne_dir := set_config({setting}, demesne_dir, true);
{pad}      {slot} := set_config({name}, '', true);
{pad}    END IF;
{pad}  END IF;
{pad}END IF;
"
    )
}

fn memo_arm(setting: &str, arm: &MemoArm, paths: bool) -> String {
    let access = quote_literal(arm.access);
    let ancestors = if paths { &ANCESTORS_BESIDE_PATHS } else { &ANCESTORS };
    let ancestor = remembered(setting, &access, ("chr(5)", &format!("{ROUTE}.demesne_ancestor::text")), &arm.admits, "      ", ancestors);
    let found = match &arm.path {
        Some(path) => format!(
            "      IF demesne_ok THEN\n{}        IF demesne_ok THEN\n          RETURN true;\n        END IF;\n      END IF;\n",
            remembered(setting, &access, ("chr(7)", &arm.path_key), &format!("({path})"), "        ", &PATHS)
        ),
        None => "      IF demesne_ok THEN\n        RETURN true;\n      END IF;\n".to_string(),
    };
    format!(
        "  IF p_access = {access} THEN\n    FOR {ROUTE} IN {routes} LOOP\n{ancestor}{found}    END LOOP;\n    RETURN false;\n  END IF;\n",
        routes = arm.routes
    )
}

pub(crate) fn first_of(row: &str, column: &str, key: &str) -> String {
    format!("COALESCE({row}.{column}, {row}.{key})")
}

pub(crate) fn kind_filter(vc: &ViaComposition) -> String {
    vc.kind_col.as_ref().map(|k| format!(" AND e.{k} = {}", quote_literal(vc.kind_val.as_deref().unwrap_or("")))).unwrap_or_default()
}

pub(crate) fn asked_by(row: &str, vc: &ViaComposition, pk: &str) -> String {
    match &vc.on {
        Some((column, key)) => first_of(row, column, key),
        None => format!("{row}.{pk}"),
    }
}

pub(crate) fn path_col<'p>((obj, r): (&Object, &Relation), path: &'p CompPath, op: &str) -> R<&'p str> {
    path.col_for(op).ok_or_else(|| format!("object {}: relation {} names no path column for {op}", quote(&obj.name), quote(&r.name)))
}

pub(crate) fn evaluator_fn(obj: &Object, op: &str) -> String {
    format!("{}_{op}_holds_at", obj.name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowRule<'a> {
    Require(&'a str),
    Passes { verb: &'a str, op: &'a str },
}

impl<'a> RowRule<'a> {
    fn of_a_hop(asked: &'a RequiredOf) -> Self {
        match asked {
            RequiredOf::Operation(op) => Self::Require(op),
            RequiredOf::Permission(verb) => Self::Passes { verb, op: "" },
        }
    }
}

fn required_fn(obj: &Object, asked: RowRule<'_>, upper: bool) -> String {
    let what = match asked {
        RowRule::Require(op) => format!("required_for_{op}"),
        RowRule::Passes { verb, op: "" } => format!("passes_{verb}"),
        RowRule::Passes { verb, op } => format!("passes_{verb}_for_{op}"),
    };
    format!("{}_{what}{}", obj.name, if upper { "_upper" } else { "" })
}

/// How many rows of a set are asked at once.
const PART: usize = 5000;

pub(crate) fn among_fn(asked: &str) -> String {
    format!("{asked}_among")
}

fn chains_taken_through(obj: &Object) -> impl Iterator<Item = (&Object, &ViaComposition)> {
    let taken = obj.projections.iter().filter_map(|p| p.through());
    taken.filter_map(move |through| {
        obj.relations.iter().find_map(|r| match &r.repr {
            Repr::Composition(vc) if r.name == through.relation => Some((obj, vc)),
            _ => None,
        })
    })
}

fn kept_plan(f: &mut GenFn) {
    if f.language != Language::Sql || !f.arms.is_empty() {
        return;
    }
    if !f.raw_body {
        f.body = match f.bound.as_ref().and_then(|bound| bound.remembered.clone()) {
            Some(remembered) => remembered,
            None if f.returns.starts_with("SETOF") => format!("#variable_conflict use_column\nBEGIN\n  RETURN QUERY SELECT {};\nEND", f.body),
            None => format!("#variable_conflict use_column\nBEGIN\n  RETURN {};\nEND", f.body),
        };
    } else if f.returns.starts_with("TABLE") && f.body.trim_start().starts_with("SELECT ") {
        f.body = format!("#variable_conflict use_column\nBEGIN\n  RETURN QUERY {}\nEND", f.body.trim_start());
    } else {
        return;
    }
    f.raw_body = true;
    f.language = Language::Plpgsql;
}

/// Writes each yes-or-no function that another one calls in PL/pgSQL, whose plan the session keeps: Postgres plans an SQL
/// function that isn't folded into its caller again at each such call.
fn answers_plans_kept(fns: &mut [GenFn]) {
    for f in fns.iter_mut().filter(|f| f.language == Language::Sql && f.returns.is_empty() && !f.raw_body && f.arms.is_empty()) {
        f.language = Language::Plpgsql;
    }
}

pub(crate) fn plans_kept(fns: Vec<GenFn>, chains: &[String]) -> Vec<GenFn> {
    let mut fns = if chains.is_empty() { fns } else { chain_plans_kept(fns, chains) };
    answers_plans_kept(&mut fns);
    fns
}

fn chain_plans_kept(mut fns: Vec<GenFn>, chains: &[String]) -> Vec<GenFn> {
    let texts: Vec<String> = fns.iter().map(GenFn::create_sql).collect();
    let inside = Calls::of(&fns).reached(&texts, (0..fns.len()).filter(|&i| chains.contains(&fns[i].name)));
    for (f, _) in fns.iter_mut().zip(&inside).filter(|(f, inside)| **inside && !chains.contains(&f.name)) {
        kept_plan(f);
    }
    called_inside(fns, &inside)
}

const INSIDE: &str = "_inside";

fn arguments(after: &str) -> Option<(Vec<&str>, usize)> {
    let (mut depth, mut quoted, mut start, mut out) = (0usize, false, 0, Vec::new());
    for (at, c) in after.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth == 0 => {
                out.push(after[start..at].trim());
                return Some((out, at));
            }
            ')' if !quoted => depth -= 1,
            ',' if !quoted && depth == 0 => {
                out.push(after[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    None
}

fn asked_inside(text: &str, call: &str, inside: &str, bound: &Bound) -> Option<String> {
    let (mut out, mut rest, mut changed) = (String::new(), text, false);
    while let Some(at) = rest.find(call) {
        let after = &rest[at + call.len()..];
        let own = arguments(after).is_some_and(|(args, _)| args.get(bound.argument).is_some_and(|arg| bound.claims.iter().any(|claim| claim == arg)));
        out.push_str(&rest[..at]);
        out.push_str(if own { inside } else { call });
        changed |= own;
        rest = after;
    }
    out.push_str(rest);
    changed.then_some(out)
}

fn asks_the_copy(f: &mut GenFn, call: &str, copy: &str, bound: &Bound) -> bool {
    let mut asked = false;
    for text in std::iter::once(&mut f.body).chain(f.arms.iter_mut().map(|arm| &mut arm.body)) {
        if let Some(rewritten) = asked_inside(text, call, copy, bound) {
            *text = rewritten;
            asked = true;
        }
    }
    asked
}

/// Whether the function runs with the rights of a caller who may run it directly, and so can't call a revoked copy.
fn as_the_caller(f: &GenFn) -> bool {
    f.security == Security::Invoker && f.execute == Execute::Public
}

fn called_inside(mut fns: Vec<GenFn>, inside: &[bool]) -> Vec<GenFn> {
    let mut copies = Vec::new();
    for i in 0..inside.len() {
        let Some(bound) = fns[i].bound.clone().filter(|_| inside[i] && fns[i].execute == Execute::Public) else { continue };
        let name = format!("{}{INSIDE}", fns[i].name);
        if name.len() > 63 || fns.iter().any(|f| f.name == name) {
            continue;
        }
        let (call, copy) = (format!("{}.{}(", fns[i].schema(), fns[i].name), format!("{}.{name}(", fns[i].schema()));
        let mut asked = false;
        for (_, caller) in fns.iter_mut().enumerate().filter(|(j, f)| *j != i && *j < inside.len() && !as_the_caller(f)) {
            asked |= asks_the_copy(caller, &call, &copy, &bound);
        }
        if asked {
            copies.push(GenFn {
                name,
                body: bound.inside,
                bound: None,
                execute: Execute::Revoked,
                security: Security::Invoker,
                language: Language::Plpgsql,
                raw_body: true,
                ..fns[i].clone()
            });
        }
    }
    fns.extend(copies);
    fns
}

impl<'a> Sql<'a> {
    pub(crate) fn chain_fns(&self) -> Vec<String> {
        let mut names = Vec::new();
        for (obj, r) in self.s.relations() {
            let Repr::Composition(vc) = &r.repr else { continue };
            let Some(below) = vc.path.as_ref().map(|_| obj.nested.unwrap_or(0)) else { continue };
            for (level, upper) in (0..=below).flat_map(|level| [(level, false), (level, true)]) {
                names.push(self.judged((level < below).then_some(level), upper).composition_fn(obj, r));
            }
        }
        names
    }

    /// Emits what the paths' `@required_at` terms and the far ends ask, once as a lower bound and once as an upper one.
    pub(crate) fn def_emit_required(&self, defs: &mut Definers, virt: &Virtual) -> R<()> {
        let mut named: BTreeMap<String, (&str, RowRule<'_>, bool)> = BTreeMap::new();
        let asked = self.s.relations().flat_map(|(obj, r)| rules_asked_of_a_row(r).into_iter().map(move |rule| (obj, rule)));
        for (obj, rule, upper) in asked.flat_map(|(obj, rule)| [(obj, rule, false), (obj, rule, true)]) {
            let name = required_fn(obj, rule, upper);
            let bound = (obj.name.as_str(), rule, upper);
            if named.get(&name) == Some(&bound) {
                continue;
            }
            self.refuse_the_name(defs, obj, &name)?;
            let call = Sql { upper, ..self.per_call() };
            defs.fns.push(call.required_definer(obj, rule, name.clone(), virt)?);
            named.insert(name, bound);
        }
        Ok(())
    }

    pub(crate) fn def_emit_gone(&self, defs: &mut Definers) -> R<()> {
        for obj in &self.s.objects {
            let asked = compositions_asked_for_the_gone(obj);
            let compositions = asked.iter().filter_map(|asked| {
                obj.relations.iter().find_map(|r| match &r.repr {
                    Repr::Composition(vc) if r.name == *asked => Some((r, vc)),
                    _ => None,
                })
            });
            for (r, vc) in compositions {
                let name = gone_fn(obj, r);
                self.refuse_the_name(defs, obj, &name)?;
                let row = format!("p_{}_id", obj.name);
                let mut conds = vec![format!("e.{} = {row}", vc.child_col)];
                conds.extend(vc.kind_col.as_ref().map(|k| format!("e.{k} = {}", quote_literal(vc.kind_val.as_deref().unwrap_or("")))));
                conds.extend(vc.slot.as_ref().map(|(col, _)| format!("e.{col}::text = p_slot")));
                conds.push(format!("NOT EXISTS (SELECT 1 FROM {table} WHERE {table}.{} = e.{})", obj.pk(), vc.parent_col, table = obj.table));
                let params = [Param::id(row)].into_iter().chain(vc.slot.as_ref().map(|_| Param::typed("p_slot", "text"))).collect();
                defs.fns.push(GenFn {
                    name,
                    params,
                    body: format!("EXISTS (SELECT 1 FROM {} e WHERE {})", vc.table, conds.join(" AND ")),
                    ..Default::default()
                });
            }
        }
        Ok(())
    }

    pub(crate) fn refuse_the_name(&self, defs: &mut Definers, obj: &Object, name: &str) -> R<()> {
        if name.len() > NAME_BYTES {
            return Err(format!(
                "object {}: a hop asks {name}, whose name is {} bytes, and Postgres cuts a name at {NAME_BYTES}",
                quote(&obj.name),
                name.len()
            ));
        }
        if self.s.objects.iter().flat_map(chosen_names).any(|chosen| chosen == name) || !defs.claim(name) {
            return Err(format!("object {}: a rule needs a function {name}, and another function of the spec has that name: rename it", quote(&obj.name)));
        }
        Ok(())
    }

    /// The function that says which rows of a set the far row's own permission lets in, where the chain asks one.
    pub(crate) fn far_rows_asked(&self, obj: &Object, vc: &ViaComposition, op: &str) -> Option<String> {
        vc.asked_for(op).map(|verb| format!("{}.{}", self.s.definer_schema(), among_fn(&required_fn(obj, RowRule::Passes { verb, op }, false))))
    }

    /// Emits, for each chain a projection takes its rows through, the far rows' own permission asked of a set.
    pub(crate) fn def_emit_asked_of_a_set(&self, defs: &mut Definers, virt: &Virtual) -> R<()> {
        for (obj, vc) in self.s.objects.iter().flat_map(chains_taken_through) {
            self.def_emit_far_rows_asked(defs, (obj, vc), virt)?;
        }
        Ok(())
    }

    fn def_emit_far_rows_asked(&self, defs: &mut Definers, (obj, vc): (&Object, &ViaComposition), virt: &Virtual) -> R<()> {
        let Some(verb) = vc.asked_for(READ_OP) else { return Ok(()) };
        let asked = RowRule::Passes { verb, op: READ_OP };
        let name = among_fn(&required_fn(obj, asked, false));
        if defs.fns.iter().any(|f| f.name == name) {
            return Ok(());
        }
        self.refuse_the_name(defs, obj, &name)?;
        defs.fns.push(self.per_call().asked_of_a_set(obj, asked, name, virt)?);
        Ok(())
    }

    /// Emits each chain that `rule` asks of a set of `obj`'s rows, and returns what is written before the rule so that
    /// each is asked once.
    pub(crate) fn def_emit_chains_asked_of_a_set(&self, defs: &mut Definers, (obj, named): (&Object, &str), rule: &str, virt: &Virtual) -> R<Vec<String>> {
        let (table, mut before) = (&obj.table, Vec::new());
        for r in &obj.relations {
            let Repr::Composition(vc) = &r.repr else { continue };
            let name = among_fn(&self.composition_fn(obj, r));
            if !rule.contains(&format!("FROM {name} s)")) {
                continue;
            }
            before.push(format!(
                "{name} AS MATERIALIZED (SELECT * FROM {}.{name}(ARRAY(SELECT DISTINCT {} FROM {table} WHERE {table}.{} = ANY(ARRAY({named})))))",
                self.s.definer_schema(),
                asked_by(table, vc, obj.pk()),
                obj.pk()
            ));
            if defs.fns.iter().any(|f| f.name == name) {
                continue;
            }
            self.refuse_the_name(defs, obj, &name)?;
            defs.fns.push(self.chain_asked_of_a_set((obj, r, vc), name, virt)?);
            self.def_emit_far_rows_asked(defs, (obj, vc), virt)?;
        }
        Ok(before)
    }

    fn asked_of_a_set(&self, obj: &Object, asked: RowRule<'_>, name: String, virt: &Virtual) -> R<GenFn> {
        let rule = self.row_rule_asked(obj, asked, &name, virt)?;
        Ok(self.set_fn(obj, &rule, name))
    }

    /// The function `name` that says which rows of a set `rule` lets in.
    pub(crate) fn set_fn(&self, obj: &Object, rule: &str, name: String) -> GenFn {
        let (table, pk, ids, ty) = (&obj.table, obj.pk(), format!("p_{}_ids", obj.name), self.s.id_type());
        let shown = format!(
            "unnest(ARRAY(SELECT {table}.{pk}::{ty} FROM {table} WHERE {table}.{pk} = ANY({ids}[demesne_from:demesne_from + {}]) AND ({rule})))",
            PART - 1
        );
        let body = format!(
            "#variable_conflict use_column
BEGIN
  -- An id left out is refused, gone or unknown alike.
  FOR demesne_from IN 1..cardinality({ids}) BY {PART} LOOP
    RETURN QUERY SELECT {};
  END LOOP;
END",
            self.call_body(&shown, None)
        );
        GenFn {
            name,
            params: vec![Param::ids(ids)],
            returns: format!("SETOF {ty}"),
            body,
            raw_body: true,
            language: Language::Plpgsql,
            strict: true,
            execute: Execute::Revoked,
            ..Default::default()
        }
    }

    fn required_definer(&self, obj: &Object, asked: RowRule<'_>, name: String, virt: &Virtual) -> R<GenFn> {
        let rule = self.row_rule_asked(obj, asked, &name, virt)?;
        let undecided = if self.bounds_above() { " IS NOT FALSE" } else { "" };
        let row = format!("p_{}_id", obj.name);
        let body = format!("EXISTS (SELECT 1 FROM {table} WHERE {table}.{} = {row} AND ({rule}){undecided})", obj.pk(), table = obj.table);
        Ok(GenFn { name, params: vec![Param::id(row)], body: self.call_body(&body, None), strict: true, ..Default::default() })
    }

    fn row_rule_asked(&self, obj: &Object, asked: RowRule<'_>, name: &str, virt: &Virtual) -> R<String> {
        let rule = match asked {
            RowRule::Passes { verb, op } => self.object_verb_predicate_for(obj, verb, op, virt)?,
            RowRule::Require(op) => match mapped(obj, op) {
                Some(pm) => {
                    let require = self.perm_require_sql(obj, pm, self.s.owner_subject(leaf(obj)))?;
                    match self.row_scope(obj, op, virt)? {
                        scope if scope.is_empty() || require.is_empty() => require,
                        scope => format!("{scope} AND ({require})"),
                    }
                }
                None => String::new(),
            },
        };
        if rule.is_empty() {
            return Err(format!("object {}: a hop asks {name}, which would ask nothing", quote(&obj.name)));
        }
        Ok(rule)
    }

    pub(crate) fn def_emit_composition(&self, defs: &mut Definers, virt: &Virtual) -> R<()> {
        for (obj, r) in self.s.relations() {
            let Repr::Composition(vc) = &r.repr else { continue };
            let below = if vc.path.is_some() { obj.nested.unwrap_or(0) } else { 0 };
            let judged = judged_as(obj, r);
            for (level, upper) in (0..=below).rev().flat_map(|level| [(level, false), (level, true)]) {
                let made = self.composition_definer(defs, virt, (&judged, r, vc), (level, below), upper)?;
                defs.fns.extend(made);
            }
        }
        Ok(())
    }

    fn composition_definer(
        &self,
        defs: &mut Definers,
        virt: &Virtual,
        (obj, r, vc): (&'a Object, &'a Relation, &ViaComposition),
        (level, below): (usize, usize),
        upper: bool,
    ) -> R<Vec<GenFn>> {
        let name = self.judged((level < below).then_some(level), upper).composition_fn(obj, r);
        if !defs.claim(&name) {
            return Ok(Vec::new());
        }
        let asking = if level < below { *self } else { self.asking_within_its_statement() };
        let hoist = Hoist::default();
        let (arms, memo_arms, rests) = asking.composition_arms((obj, r, vc), virt, (level, upper), &hoist, (level == below).then_some(&*defs))?;
        if arms.is_empty() {
            return Err(format!("object {} composition relation {}: object has no cascadable @rls verb predicate", quote(&obj.name), quote(&r.name)));
        }
        let slot_arg = vc.slot.as_ref().map(|_| Param::typed("p_slot", "text"));
        let params: Vec<Param> = [Param::id(format!("p_{}_id", obj.name)), Param::typed("p_access", "text")].into_iter().chain(slot_arg).collect();
        if level < below {
            return Ok(vec![GenFn { name, params, arm_param: "p_access".into(), arms, strict: true, ..Default::default() }]);
        }
        let required: Vec<String> = params.iter().map(|p| format!("{} IS NULL", p.name)).collect();
        let schema = self.s.definer_schema();
        let setting = memo_setting(schema, &name);
        let body = memo_body(setting.as_deref(), &required, &memo_arms);
        let passed: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
        for rest in &rests {
            defs.claim(&rest.name);
        }
        let earlier = GenFn {
            name: name.clone(),
            body: format!("#variable_conflict use_column\nBEGIN\n  RETURN {schema}.{name}({}, NULL);\nEND", passed.join(", ")),
            params: params.clone(),
            raw_body: true,
            language: Language::Plpgsql,
            strict: true,
            ..Default::default()
        };
        Ok([
            GenFn {
                name,
                params: params.into_iter().chain([Param::typed("p_statement", "text")]).collect(),
                body,
                raw_body: true,
                language: Language::Plpgsql,
                ..Default::default()
            },
            earlier,
        ]
        .into_iter()
        .chain(rests)
        .collect())
    }

    fn composition_arms(
        &self,
        (obj, r, vc): (&'a Object, &'a Relation, &ViaComposition),
        virt: &Virtual,
        (level, upper): (usize, bool),
        hoist: &Hoist,
        defs: Option<&Definers>,
    ) -> R<(Vec<DefinerArm>, Vec<MemoArm>, Vec<GenFn>)> {
        let follows = vc.path.is_some() && level > 0;
        let judge = self.judged(level.checked_sub(1), upper);
        let base = ancestor_rule(obj, r, upper, follows);
        let mut kind_filter = kind_filter(vc);
        if let Some((col, _)) = &vc.slot {
            write!(kind_filter, " AND e.{col}::text = p_slot").expect("fmt::Write for String never fails");
        }
        let possibly = if upper { " IS NOT FALSE" } else { "" };
        let (mut arms, mut memo_arms, mut rests) = (Vec::new(), Vec::new(), Vec::<GenFn>::new());
        for (access, op) in ARMS.into_iter().filter(|(_, op)| vc.may_follow_for(op)) {
            let never = mapped(obj, op).is_some_and(|pm| !pm.tree.is_nil()) && mapped(&base, op).is_some_and(|pm| pm.tree.is_nil());
            let pred = if never { "false".to_string() } else { judge.op_predicate(&base, op, virt)? };
            if pred.is_empty() {
                continue;
            }
            let far = vc.asked_for(op).map_or_else(String::new, |verb| {
                let asked = required_fn(obj, RowRule::Passes { verb, op }, upper);
                format!(" AND ({}.{asked}({}.{})){possibly}", self.s.definer_schema(), obj.table, obj.pk())
            });
            let admits_of = |pred: &str, ancestor: &str| {
                format!("EXISTS (SELECT 1 FROM {} WHERE {}.{} = {ancestor} AND ({pred}){possibly}{far})", obj.table, obj.table, obj.pk())
            };
            let admits = admits_of(&pred, &format!("e.{}", vc.parent_col));
            let path_col = vc.path.as_ref().map(|path| path_col((obj, r), path, op)).transpose()?;
            let rows_col = vc.path.as_ref().and_then(|path| path.rows.as_ref()).map(|rows| rows.col.as_str());
            let path_of = |judge: Sql<'_>, key: &str, rows: &str| -> R<Option<String>> {
                match &vc.path {
                    Some(path) => judge.path_holds((obj, r), path, (key, rows), (level, op), virt).map(Some),
                    None => Ok(None),
                }
            };
            let said = |col: &str| format!("e.{col}::bigint");
            let reached =
                match path_of(self.judged(None, upper), &format!("e.{}::text", path_col.unwrap_or_default()), &rows_col.map(said).unwrap_or_default())? {
                    Some(path) => format!("CASE WHEN {admits} THEN ({path}) ELSE false END"),
                    None => admits,
                };
            arms.push(DefinerArm {
                value: access.into(),
                body: format!("EXISTS (SELECT 1 FROM {} e WHERE e.{} = p_{}_id{kind_filter} AND {reached})", vc.table, vc.child_col, obj.name),
            });
            let selected_rows = rows_col.map(|col| format!(", {} AS demesne_said", said(col))).unwrap_or_default();
            let selected_path = path_col.map(|col| format!(", e.{col}::text AS demesne_path{selected_rows}")).unwrap_or_default();
            let memo_path = || match &vc.path {
                Some(_) => {
                    let judge = self.judged(None, upper).hoisting(hoist);
                    hoist
                        .once_a_statement(|| path_of(judge, &format!("{ROUTE}.demesne_path"), &format!("{ROUTE}.demesne_said")).map(Option::unwrap_or_default))
                        .map(Some)
                }
                None => Ok(None),
            };
            memo_arms.push(MemoArm {
                access,
                routes: format!(
                    "SELECT e.{} AS demesne_ancestor{selected_path} FROM {} e WHERE e.{} = p_{}_id{kind_filter}",
                    vc.parent_col, vc.table, vc.child_col, obj.name
                ),
                admits: if never {
                    admits_of(&pred, &format!("{ROUTE}.demesne_ancestor"))
                } else {
                    let ancestor = format!("{ROUTE}.demesne_ancestor");
                    let tails = defs.map(|defs| (defs, &mut rests));
                    self.ancestor_admits(judge, (obj, &base, op, virt), (hoist, tails), |pred| admits_of(pred, &ancestor))?
                },
                path: memo_path()?,
                path_key: match rows_col {
                    Some(_) => format!("(coalesce({ROUTE}.demesne_said::text, 'n') || coalesce('=' || {ROUTE}.demesne_path, ''))"),
                    None => format!("{ROUTE}.demesne_path"),
                },
            });
        }
        Ok((arms, memo_arms, rests))
    }

    pub(crate) fn far_row_admits(&self, (obj, r, vc): (&Object, &Relation, &ViaComposition), level: usize, op: &str, virt: &Virtual) -> R<String> {
        let base = ancestor_rule(obj, r, false, vc.path.is_some() && level > 0);
        if mapped(obj, op).is_some_and(|pm| !pm.tree.is_nil()) && mapped(&base, op).is_some_and(|pm| pm.tree.is_nil()) {
            return Ok("false".into());
        }
        let pred = self.op_predicate(&base, op, virt)?;
        if pred.is_empty() {
            return Err(format!("object {} composition relation {}: object has no cascadable @rls verb predicate", quote(&obj.name), quote(&r.name)));
        }
        Ok(format!("({pred})"))
    }

    fn ancestor_admits(
        &self,
        judge: Sql<'_>,
        (obj, base, op, virt): (&Object, &Object, &str, &Virtual),
        (hoist, tails): (&Hoist, Option<(&Definers, &mut Vec<GenFn>)>),
        admits_of: impl Fn(&str) -> String,
    ) -> R<String> {
        let judge = judge.hoisting(hoist);
        let (Some((defs, made)), Some(pm)) = (tails, mapped(base, op)) else {
            return hoist.once_a_statement(|| Ok(admits_of(&judge.op_predicate(base, op, virt)?)));
        };
        let named = format!("{}_{}{}_rest", obj.name, pm.verb, if judge.bounds_above() { "_upper" } else { "" });
        let taken = |name: &str| defs.is_named(name) || made.iter().any(|f| f.name == name);
        let tail = Tail::new(self, &obj.table, &named, defs.fns.iter().chain(made.iter()), taken);
        let admits = hoist.once_a_statement(|| Ok::<_, String>(admits_of(&judge.splitting(&tail).op_predicate(base, op, virt)?)))?;
        let fresh = tail.made().filter(|(name, _)| !taken(name));
        if let Some((name, body)) = fresh {
            made.push(rest_fn(name, body));
        }
        Ok(admits)
    }

    /// Whether the rows of a path hold. Where the closure row says how many there are and another number is found, or it
    /// says none, the path is undecided: it lets nobody in, and its upper bound bars.
    pub(crate) fn path_holds(
        &self,
        on: (&'a Object, &'a Relation),
        path: &CompPath,
        (key, said): (&str, &str),
        at: (usize, &str),
        virt: &Virtual,
    ) -> R<String> {
        let holds = self.path_node(on, &path.along, key, at, virt)?;
        let Some(rows) = &path.rows else { return Ok(holds) };
        let Some((table, key_col)) = path.along.leaves().into_iter().find_map(|t| t.declared_scope()?.table()) else {
            return Err(format!("object {}: a `path` counts its rows by {}, and reads none", quote(&on.0.name), quote(&rows.col)));
        };
        let counted = format!("(SELECT count(*) FROM {}.{}({key}))", self.s.definer_schema(), along_fn(table, key_col));
        let all = if rows.less == 0 { format!("({counted} = {said})") } else { format!("({counted} + {} = {said})", rows.less) };
        Ok(if self.bounds_above() { format!("{all} IS NOT TRUE OR ({holds})") } else { format!("{all} IS TRUE AND ({holds})") })
    }

    fn path_node(&self, on: (&'a Object, &'a Relation), n: &PermNode, key: &str, at: (usize, &str), virt: &Virtual) -> R<String> {
        let each = |kids: &[PermNode], joint: &str| -> R<String> {
            let parts = kids.iter().map(|k| self.path_node(on, k, key, at, virt).map(|sql| format!("({sql})"))).collect::<R<Vec<_>>>()?;
            Ok(parts.join(joint))
        };
        match n {
            PermNode::Leaf(t) => {
                let Some(scope) = t.declared_scope() else {
                    return Err(format!("object {}: a `path` holds `every` and `none` terms, not {}", quote(&on.0.name), t.display()));
                };
                let Some((table, key_col)) = scope.table() else {
                    return Err(format!("object {}: a `path` reads its rows from a table, not {}", quote(&on.0.name), t.display()));
                };
                let judge = if scope.quantifier == Quantifier::None { self.flipped() } else { *self };
                let body = judge.hop_node(on, &scope.body, at, virt)?;
                Ok(self.declared_rows_sql(&format!("{}.{}({key}) AS {SLOT}", self.s.definer_schema(), along_fn(table, key_col)), scope, &body))
            }
            PermNode::Not(k) => Ok(format!("({}) IS NOT TRUE", self.flipped().path_node(on, k, key, at, virt)?)),
            PermNode::And(kids) => each(kids, " AND "),
            PermNode::Or(kids) => each(kids, " OR "),
        }
    }

    fn hop_node(&self, on: (&'a Object, &'a Relation), n: &PermNode, at: (usize, &str), virt: &Virtual) -> R<String> {
        let each = |kids: &[PermNode], joint: &str| -> R<String> {
            let parts = kids.iter().map(|k| self.hop_node(on, k, at, virt).map(|sql| format!("({sql})"))).collect::<R<Vec<_>>>()?;
            Ok(parts.join(joint))
        };
        match n {
            PermNode::Leaf(t) => self.hop_leaf(on, t, at, virt),
            PermNode::Not(k) => Ok(format!("({}) IS NOT TRUE", self.flipped().hop_node(on, k, at, virt)?)),
            PermNode::And(kids) => each(kids, " AND "),
            PermNode::Or(kids) => each(kids, " OR "),
        }
    }

    fn hop_leaf(&self, (obj, r): (&'a Object, &'a Relation), t: &Term, (level, op): (usize, &str), virt: &Virtual) -> R<String> {
        if t.slot_test().is_some() {
            return Ok(row_term_sql(t));
        }
        if let Some((col, claim)) = t.slot_held() {
            return Ok(self.held_sql(&format!("{SLOT}.{col}"), claim));
        }
        if let Some((record, asked)) = t.required_at() {
            return Ok(format!(
                "{}.{}({SLOT}.{record}{})",
                self.s.definer_schema(),
                required_fn(obj, RowRule::of_a_hop(asked), self.bounds_above()),
                self.s.id_cast()
            ));
        }
        let Some((record, element, hop_op)) = t.holds_at() else {
            return Err(format!(
                "object {}: a `path` tests its declared rows with `@slot`, `@holds_at` and `@required_at`, not {}",
                quote(&obj.name),
                t.display()
            ));
        };
        let hop_op = hop_op.unwrap_or(op);
        let Some(pm) = mapped(obj, hop_op).filter(|pm| !widening_somes(&pm.tree).is_empty()) else {
            return Err(format!("object {}: {} has no `some` in a permission that maps {hop_op} to judge an element by", quote(&obj.name), t.display()));
        };
        let mut bound = vec![format!("{SLOT}.{record}{} AS record", self.s.id_cast()), format!("{SLOT}.{element} AS element")];
        let mut absent = vec![format!("{HOP}.record IS NULL"), format!("{HOP}.element IS NULL")];
        if let Some(col) = t.holds_at_slot() {
            bound.push(format!("{SLOT}.{col} AS slot"));
            absent.push(format!("{HOP}.slot IS NULL"));
        }
        let given = t.holds_at_given().unwrap_or(r.name.as_str());
        let judge = Sql { given: Some((given, level == 0)), binds: Binds::HopRow, ..self.judged(level.checked_sub(1), self.bounds_above()) };
        let holds = judge.evaluator_body(obj, pm, virt, &followed_at_ancestors(obj, r))?;
        Ok(format!("(SELECT CASE WHEN {} THEN NULL ELSE {holds} END FROM (SELECT {}) AS {HOP})", absent.join(" OR "), bound.join(", ")))
    }

    fn hop_element_in(&self, obj: &Object, pm: &Perm, scope: &SomeScope, body: Bounded, (rels, cust_claim): (&Rels, &str)) -> R<Option<String>> {
        let mut bound = vec![format!("{ELEMENT} = {}", self.hop_arg("element"))];
        bound.extend(self.some_bounds(scope));
        match body {
            Bounded::Never => return Ok(None),
            Bounded::Always => {}
            Bounded::Kept(body) => {
                let rendered = self.node_frags(obj, pm, &body, rels, cust_claim)?;
                self.refuse_the_element_column(&rendered, (obj, pm, &body, rels, cust_claim), &format!("some {} in {}", scope.var, scope.col))?;
                bound.push(self.some_body(&rendered));
            }
        }
        Ok(Some(format!("EXISTS (SELECT 1 FROM unnest({}.{}) AS demesne_element({ELEMENT_COLUMN}) WHERE {})", obj.table, scope.col, bound.join(" AND "))))
    }

    pub(crate) fn def_emit_evaluators(&self, defs: &mut Definers, virt: &Virtual) -> R<()> {
        let judged = self.s.objects.iter().filter(|obj| obj.nested.is_some());
        for (obj, (_, op)) in judged.flat_map(|o| ARMS.map(|arm| (o, arm))) {
            let Some(pm) = mapped(obj, op).filter(|pm| !widening_somes(&pm.tree).is_empty()) else { continue };
            let name = evaluator_fn(obj, op);
            if defs.claim(&name) {
                let body = self.judged(None, false).evaluator_body(obj, pm, virt, &[])?;
                defs.fns.push(GenFn { name, params: vec![Param::id("p_record"), Param::typed("p_element", "text")], body, strict: true, ..Default::default() });
            }
        }
        Ok(())
    }

    /// The caller's containment at a row a hop names, with the subjects that reach the object from above it.
    fn row_scope(&self, obj: &Object, op: &str, virt: &Virtual) -> R<String> {
        let obj_leaf = leaf(obj);
        let branches = self.rls_subject_branches(obj, virt, obj_leaf, virt.contains(obj_leaf), self.s.object_references_staff(obj), op);
        Ok(branches.beside_the_scope(self.rls_containment_block(obj, obj_leaf, &branches.inject, op)?))
    }

    fn evaluator_body(&self, obj: &Object, pm: &Perm, virt: &Virtual, followed: &[&str]) -> R<String> {
        let rels = rels_of(obj);
        let cust_claim = self.s.owner_subject(leaf(obj)).map_or("", Subject::identifies);
        let cut = |n: &PermNode| match self.given {
            Some((given, true)) => {
                cut_tree_following(obj, n, Cut { upper: self.upper, positive: CutAt::Unknown, negative: CutAt::Unknown, given: Some(given) }, followed)
            }
            _ => Bounded::Kept(n.clone()),
        };
        let mut held = Vec::new();
        for (beside, scopes) in grouped_by_what_they_sit_beside(&pm.tree) {
            let any: Vec<String> = scopes
                .into_iter()
                .map(|scope| self.hop_element_in(obj, pm, scope, cut(&scope.body), (&rels, cust_claim)))
                .collect::<R<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect();
            if any.is_empty() {
                continue;
            }
            let beside = if beside.is_empty() { Bounded::Always } else { cut(&PermNode::And(beside.into_iter().cloned().collect())) };
            match beside {
                Bounded::Never => {}
                Bounded::Always => held.extend(any),
                Bounded::Kept(together) => match self.node_frags(obj, pm, &together, &rels, cust_claim)? {
                    frags if frags.is_empty() => held.extend(any),
                    frags => held.push(format!("(({}) AND {})", any.join(" OR "), self.some_body(&frags))),
                },
            }
        }
        if held.is_empty() {
            return Ok("false".into());
        }
        let mut conds = vec![format!("{}.{} = {}", obj.table, obj.pk(), self.hop_arg("record"))];
        let block = self.row_scope(obj, pm.maps(), virt)?;
        if !block.is_empty() {
            conds.push(block);
        }
        conds.push(format!("({})", held.join(" OR ")));
        Ok(format!("EXISTS (SELECT 1 FROM {} WHERE {})", obj.table, conds.join(" AND ")))
    }
}

fn rules_asked_of_a_row(r: &Relation) -> Vec<RowRule<'_>> {
    let Repr::Composition(vc) = &r.repr else { return Vec::new() };
    let hops = vc.path.iter().flat_map(|path| path.along.leaves_deep()).filter_map(Term::required_at);
    let far = vc.asks.iter().map(|ask| RowRule::Passes { verb: &ask.permission, op: &ask.op });
    hops.map(|(_, asked)| RowRule::of_a_hop(asked)).chain(far).collect()
}

#[cfg(test)]
mod tests {
    use super::{Bound, arguments, asked_inside};

    fn bound() -> Bound {
        Bound { argument: 0, claims: vec!["(SELECT claim('sub'))".to_string()], ..Bound::default() }
    }

    #[test]
    fn arguments_split_at_the_top_level_only() {
        let (args, end) = arguments("f(a, b), 'x,)' , (SELECT 1)) AND more").expect("a closed call");
        assert_eq!(args, ["f(a, b)", "'x,)'", "(SELECT 1)"]);
        assert_eq!(&"f(a, b), 'x,)' , (SELECT 1)) AND more"[end..], ") AND more");
        assert_eq!(arguments("a, (b"), None, "a call that never closes has no arguments");
    }

    #[test]
    fn only_a_call_that_passes_the_callers_own_claim_asks_the_copy() {
        let text = "auth.f((SELECT claim('sub')), row.id) OR auth.f(p_principal, row.id) OR auth.f((SELECT claim('other')), row.id)";
        let asked = asked_inside(text, "auth.f(", "auth.f_inside(", &bound()).expect("one call passes the claim");
        assert_eq!(asked, "auth.f_inside((SELECT claim('sub')), row.id) OR auth.f(p_principal, row.id) OR auth.f((SELECT claim('other')), row.id)");
        assert_eq!(
            asked_inside("auth.f(p_principal, (SELECT claim('sub')))", "auth.f(", "auth.f_inside(", &bound()),
            None,
            "the claim in another position binds nothing"
        );
    }
}
