use crate::{Files, need, spec_args};
use demesne_emit_sql::{Policy, Sql};
use demesne_gocompat::json::{self, Value};
use demesne_syntax::{AbsentList, Admit, Finding, Object, PermNode, Pos, Repr, SpecFiles};

const MAX_EXPRESSION_DEPTH: usize = 128;

pub(crate) fn object(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Struct(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn position(files: &SpecFiles, pos: Pos) -> Value {
    let finding = files.place(&Finding::at(pos.line, ""));
    object([
        ("file", finding.file().map_or(Value::Null, Value::str)),
        ("line", finding.line().and_then(|n| i64::try_from(n).ok()).map_or(Value::Null, Value::Int)),
    ])
}

fn expression(node: &PermNode, depth: usize) -> Result<Value, String> {
    if depth > MAX_EXPRESSION_DEPTH {
        return Err("inspection expression exceeds 128 levels".into());
    }
    let children = match node {
        PermNode::Leaf(t) => t.bracketed().into_iter().collect(),
        _ => node.kids(),
    };
    let text = node.display();
    let label = match node {
        PermNode::Leaf(t) => t.bracketed().and_then(|b| text.strip_suffix(&format!("({})", b.display()))).unwrap_or(&text).trim(),
        _ => node.op(),
    };
    Ok(object([
        ("op", Value::str(node.op())),
        ("text", Value::str(&text)),
        ("label", Value::str(label)),
        ("children", Value::Array(children.into_iter().map(|n| expression(n, depth + 1)).collect::<Result<_, _>>()?)),
    ]))
}

fn representation(repr: &Repr) -> String {
    match repr {
        Repr::Column(r) => format!("column {}", r.column),
        Repr::Edge(r) => format!("edge {}", r.table),
        Repr::Role => "role".into(),
        Repr::Composition(r) => format!("composition {} ({} → {})", r.table, r.child_col, r.parent_col),
        Repr::Closure(r) => match &r.from_column {
            Some(other) => format!("closure {} on {} from column {other}", r.closure, r.col),
            None => format!("closure {} on {}", r.closure, r.col),
        },
        Repr::Group(r) => format!("group {} through {}", r.closure, r.edge),
        Repr::Object(r) => match &r.admits {
            Some(op) => format!("object {} admits {op} on {}", r.object, r.col),
            None => format!("object {}.{} on {}", r.object, r.verb, r.col),
        },
        Repr::MemberIn(r) => format!("memberin {}", r.level),
        Repr::Grant(r) => format!("grant {}", r.table),
        Repr::Conditions(r) => format!("conditions {}", r.table),
    }
}

fn relation_details(repr: &Repr) -> Value {
    let fields: Vec<(&str, String)> = match repr {
        Repr::Column(r) => vec![
            ("Column", r.column.clone()),
            ("Discriminator column", r.discrim_col.clone().unwrap_or_default()),
            ("Discriminator value", r.discrim_val.clone().unwrap_or_default()),
        ],
        Repr::Edge(r) => vec![
            ("Table", r.table.clone()),
            ("Columns", r.cols.join(", ")),
            ("Element key", r.key.clone().unwrap_or_default()),
            ("Row column", r.on.iter().chain(&r.or_key).cloned().collect::<Vec<_>>().join(" or ")),
            ("Filter", r.filter.as_ref().map(|(k, v)| format!("{k} = {v}")).unwrap_or_default()),
            ("Slot", r.slot.as_ref().map(|(a, b)| format!("{a} from {b}")).unwrap_or_default()),
        ],
        Repr::Role => vec![("Source", "Subject role store and vocabulary".into())],
        Repr::Composition(r) => vec![
            ("Table", r.table.clone()),
            ("Child column", r.child_col.clone()),
            ("Parent column", r.parent_col.clone()),
            ("Kind column", r.kind_col.clone().unwrap_or_default()),
            ("Kind value", r.kind_val.clone().unwrap_or_default()),
            ("Slot", r.slot.as_ref().map(|(a, b)| format!("{a} from {b}")).unwrap_or_default()),
            ("Row column", r.on.as_ref().map(|(column, key)| format!("{column} or {key}")).unwrap_or_default()),
            ("Path columns", r.path.as_ref().map(|p| p.cols.iter().map(|(op, col)| format!("{op}: {col}")).collect::<Vec<_>>().join(", ")).unwrap_or_default()),
            ("Path rows", r.path.as_ref().and_then(|p| p.rows.as_ref()).map(|rows| format!("{} less {}", rows.col, rows.less)).unwrap_or_default()),
            ("Path condition", r.path.as_ref().map(|p| p.along.display()).unwrap_or_default()),
            ("Followed for", r.followed_for.clone().unwrap_or_default()),
            ("Judged by", r.judged_by.clone().unwrap_or_default()),
            ("Without", r.without.join(", ")),
            ("Asks at the far end", r.asks.iter().map(|ask| format!("{} for {}", ask.permission, ask.op)).collect::<Vec<_>>().join(", ")),
        ],
        Repr::Closure(r) => vec![
            ("Closure", r.closure.clone()),
            ("Ancestor column", r.ancestor_col.clone()),
            ("Descendant column", r.descendant_col.clone()),
            ("Row column", r.col.clone()),
            ("Claim", r.claim.clone().unwrap_or_default()),
            ("From column", r.from_column.clone().unwrap_or_default()),
            ("Strict", if r.strict { "true".to_string() } else { String::new() }),
            ("Base table", r.base.clone().unwrap_or_default()),
            ("Base key", r.base_id.clone().unwrap_or_default()),
            ("Base parent", r.base_parent.clone().unwrap_or_default()),
            ("Missing", r.missing.clone().unwrap_or_default()),
        ],
        Repr::Group(r) => vec![
            ("Closure", r.closure.clone()),
            ("Group column", r.group_col.clone()),
            ("Member column", r.member_col.clone()),
            ("Edge table", r.edge.clone()),
            ("Edge member", r.edge_member.clone()),
            ("Edge group", r.edge_group.clone()),
            ("Row column", r.col.clone()),
            ("Claims", r.claims.join(", ")),
            ("Materialized", r.materialized.to_string()),
        ],
        Repr::Object(r) => vec![
            ("Object", r.object.clone()),
            ("Permission", r.verb.clone()),
            ("Admits", r.admits.clone().unwrap_or_default()),
            ("Row column", r.col.clone()),
            ("Operation", r.op.clone().unwrap_or_default()),
            ("Pinned", r.pinned.to_string()),
            ("Asked once at", r.asked_at.clone().unwrap_or_default()),
            ("Asked together in", r.asked_in.clone().unwrap_or_default()),
        ],
        Repr::MemberIn(r) => vec![
            ("Level", r.level.clone()),
            ("Principal", argument(&r.principal)),
            ("Scope", argument(&r.scope)),
            ("Reached by", r.reached_by.to_string()),
            ("Reach member", r.reach_member.to_string()),
        ],
        Repr::Grant(r) => grant_details(r),
        Repr::Conditions(r) => conditions_details(r),
    };
    Value::Array(fields.into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| object([("name", Value::str(k)), ("value", Value::str(v))])).collect())
}

fn argument(argument: &demesne_syntax::ArgSrc) -> String {
    match argument {
        demesne_syntax::ArgSrc::Claim(c) => format!("claim {c}"),
        demesne_syntax::ArgSrc::Col(c) => format!("column {c}"),
    }
}

fn inspected_admission(files: &SpecFiles, a: &Admit) -> Result<Value, String> {
    let level = a.at.as_deref().map(|level| ("level", Value::str(level)));
    Ok(object(
        [("operations", Value::strings(&a.ops))].into_iter().chain(level).chain([("expression", expression(&a.tree, 0)?), ("source", position(files, a.pos))]),
    ))
}

fn inspected_policies(o: &Object, policies: &[Policy]) -> Value {
    Value::Array(
        policies
            .iter()
            .filter(|p| p.object == o.name)
            .map(|p| {
                object([
                    ("name", Value::str(&p.name)),
                    ("operation", Value::str(&p.cmd)),
                    ("restrictive", Value::Bool(p.restrictive)),
                    ("using", Value::str(&p.using)),
                    ("check", Value::str(&p.check)),
                ])
            })
            .collect(),
    )
}

fn inspected_object(files: &SpecFiles, o: &Object, policies: &[Policy]) -> Result<Value, String> {
    let permissions = o
        .perms
        .iter()
        .map(|p| {
            let anywhere = p.anywhere.map(|a| {
                let absent = match a.absent {
                    None => Value::Null,
                    Some(AbsentList::Refuses) => Value::str("refuses"),
                    Some(AbsentList::Counts) => Value::str("counts"),
                };
                ("anywhere", object([("absent", absent)]))
            });
            Ok(object(
                [
                    ("name", Value::str(&p.verb)),
                    ("maps", Value::str(p.maps())),
                    ("layers", Value::strings(&p.layers)),
                    ("predicateOnly", Value::Bool(p.predicate_only)),
                    ("guard", p.guard.as_ref().map_or(Value::Null, |g| Value::str(format!("{} {} {}", g.col, g.op.as_str(), demesne_gocompat::quote(&g.val))))),
                    ("expression", expression(&p.tree, 0)?),
                    ("source", position(files, p.pos)),
                ]
                .into_iter()
                .chain(anywhere),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let requires = o
        .requires
        .iter()
        .map(|r| {
            Ok(object([
                ("verb", Value::str(&r.verb)),
                ("written", Value::Bool(r.written)),
                ("expression", expression(&r.tree, 0)?),
                ("source", position(files, r.pos)),
            ]))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let admissions = o.admits.iter().map(|a| inspected_admission(files, a)).collect::<Result<Vec<_>, String>>()?;
    Ok(object([
        ("name", Value::str(&o.name)),
        ("table", Value::str(&o.table)),
        ("scoped", Value::strings(&o.scoped)),
        ("template", o.use_template.as_ref().map_or(Value::Null, Value::str)),
        ("source", position(files, o.pos)),
        (
            "relations",
            Value::Array(
                o.relations
                    .iter()
                    .map(|r| {
                        object([
                            ("name", Value::str(&r.name)),
                            ("subjects", Value::strings(&r.types)),
                            ("via", Value::str(representation(&r.repr))),
                            ("details", relation_details(&r.repr)),
                            (
                                "target",
                                match &r.repr {
                                    Repr::Object(v) => Value::str(&v.object),
                                    _ => Value::Null,
                                },
                            ),
                            ("source", position(files, r.pos)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("permissions", Value::Array(permissions)),
        ("requires", Value::Array(requires)),
        ("admissions", Value::Array(admissions)),
        ("policies", inspected_policies(o, policies)),
    ]))
}

fn model(files: &SpecFiles) -> Result<Value, String> {
    let s = files.spec();
    let sql = Sql::new(s);
    let policies = sql.emit_rls().map_err(|e| e.to_string())?;
    let objects = s.objects.iter().map(|o| inspected_object(files, o, &policies.policies)).collect::<Result<Vec<_>, _>>()?;
    Ok(object([
        ("schemaVersion", Value::Int(1)),
        ("compilerVersion", Value::str(crate::build_version())),
        ("files", Value::strings(files.names())),
        (
            "levels",
            Value::Array(
                s.levels()
                    .iter()
                    .map(|l| {
                        object([
                            ("name", Value::str(&l.name)),
                            ("parents", Value::strings(&l.parents)),
                            ("virtual", Value::Bool(l.is_virtual)),
                            ("source", position(files, l.pos)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "subjects",
            Value::Array(
                s.subjects
                    .iter()
                    .map(|s| {
                        object([
                            ("name", Value::str(&s.name)),
                            ("anchor", Value::str(s.anchor())),
                            ("identifies", Value::str(s.identifies())),
                            ("source", position(files, s.pos)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("roleStores", Value::Array(s.role_stores.iter().map(|r| object([("name", Value::str(&r.name)), ("source", position(files, r.pos))])).collect())),
        ("objects", Value::Array(objects)),
        ("warnings", Value::Array(demesne_emit_sql::validate_files_warnings(files).iter().map(|w| Value::str(w.to_string())).collect())),
    ]))
}

/// Inspects a validated spec as versioned JSON, retaining expression trees and source locations.
///
/// # Errors
///
/// A file cannot be read, parsed, validated or inspected.
pub fn inspect(files: &dyn Files, paths: &[String]) -> Result<String, String> {
    need(paths, 1, "<spec.demesne>...")?;
    let texts = paths.iter().map(|p| files.read(p)).collect::<Result<Vec<_>, _>>()?;
    let parsed = demesne_syntax::parse_files(paths.iter().map(String::as_str).zip(texts.iter().map(Vec::as_slice))).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate_files(&parsed).map_err(|e| e.to_string())?;
    model(&parsed).map(|v| json::marshal(&v))
}

pub(crate) fn command(out: &mut crate::Out, files: &dyn Files, args: &[String]) -> crate::R {
    let (paths, rest) = spec_args(args);
    if !rest.is_empty() && rest != ["--format", "json"] {
        return Err("inspect accepts only --format json after the spec files".into());
    }
    out.print(&inspect(files, &paths)?);
    out.print("\n");
    Ok(())
}

fn grant_details(r: &demesne_syntax::ViaGrant) -> Vec<(&'static str, String)> {
    let mut details = grant_columns(r);
    if let Some(role) = &r.role {
        details.extend([("Role kind", role.kind.clone()), ("Role claim", role.claim.clone())]);
    }
    if let Some(anyone) = &r.anyone {
        let at = if anyone.at.is_empty() { "every class".to_string() } else { anyone.at.join(", ") };
        details.extend([("Anyone kind", anyone.kind.clone()), ("Anyone at", at)]);
    }
    for held in &r.held {
        details.extend([
            ("Held kind", held.kind.clone()),
            ("Held by claim", held.claim.clone()),
            ("Held within", format!("{} from claim {}", held.within_col, held.within_claim)),
        ]);
    }
    details
}

fn grant_columns(r: &demesne_syntax::ViaGrant) -> Vec<(&'static str, String)> {
    vec![
        ("Table", r.table.clone()),
        ("Record column", r.record_col.clone()),
        ("Kind column", r.kind_col.clone()),
        ("Principal column", r.principal_col.clone()),
        ("Access column", r.access_col.clone()),
        ("Discriminator column", r.discrim_col.clone().unwrap_or_default()),
        ("Discriminator value", r.discrim_val.clone().unwrap_or_default()),
        ("Group kind", r.group_kind_val.clone().unwrap_or_default()),
        ("Group closure", r.group_closure.clone().unwrap_or_default()),
        ("Group column", r.group_group_col.clone().unwrap_or_default()),
        ("Group member", r.group_member_col.clone().unwrap_or_default()),
        ("Group edge", r.group_edge.clone().unwrap_or_default()),
        ("Group edge member", r.group_edge_member.clone().unwrap_or_default()),
        ("Group edge group", r.group_edge_group.clone().unwrap_or_default()),
        ("Admits", r.admits.iter().map(|a| format!("{} → {}", a.access, a.also.join(", "))).collect::<Vec<_>>().join("; ")),
        ("Tracked", r.tracked.to_string()),
        ("Async", r.is_async.to_string()),
    ]
}

fn conditions_details(r: &demesne_syntax::ViaConditions) -> Vec<(&'static str, String)> {
    vec![
        ("Table", r.table.clone()),
        ("Object column", r.object_col.clone()),
        ("Term column", r.term_col.clone()),
        ("Operator column", r.op_col.clone()),
        ("Number column", r.num_col.clone()),
        ("Text column", r.txt_col.clone()),
        ("Time column", r.at_col.clone()),
        ("List column", r.list_col.clone().unwrap_or_default()),
        ("Point columns", r.point_cols.as_ref().map(|(a, b)| format!("{a}, {b}")).unwrap_or_default()),
        ("Element key", r.key.clone().unwrap_or_default()),
        ("Row column", r.on.clone()),
        ("Claim", r.claim.clone()),
        (
            "Minimum rows",
            match r.counted {
                demesne_syntax::Counted::AnyNumber => "0",
                demesne_syntax::Counted::AtLeastOne => "1",
            }
            .into(),
        ),
        ("Asked of kept conditions", r.kept.to_string()),
    ]
}
