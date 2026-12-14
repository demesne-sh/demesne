use demesne_cli::{OsFiles, Out, R, load_specs, need, spec_args, strip_flag};
use demesne_gocompat::json::{self, Value};
use demesne_model::SpecExt;
use demesne_postgres::{ReadExplanation, ReadTarget};
use demesne_syntax::Spec;

pub(crate) fn run(spec: &Spec, database: &str, object: &str, verb: &str, id: &str, claims: &str) -> Result<ReadExplanation, String> {
    let o = spec.objects.iter().find(|o| o.name == object).ok_or_else(|| format!("unknown object {object}"))?;
    let p = o.perms.iter().find(|p| p.verb == verb).ok_or_else(|| format!("unknown permission {object}.{verb}"))?;
    if !p.has_layer("rls") || p.predicate_only || p.maps() != "select" {
        return Err("explain currently supports permissions mapped to SELECT; write checks need the proposed row and operation context".into());
    }
    if !o.pk_cols.is_empty() {
        return Err("explain currently requires a single-column primary key".into());
    }
    let mut client = demesne_postgres::connect(database).map_err(|e| e.to_string())?;
    let plan = demesne_emit_sql::Sql::new(spec).explain_permission(object, verb).map_err(|e| e.to_string())?;
    demesne_postgres::explain_read_with_plan(&mut client, &ReadTarget::new(spec.table_schema(), &o.table, o.pk()), &spec.session(), claims, id, Some(&plan))
        .map_err(|e| e.to_string())
}

pub(crate) fn value(result: &ReadExplanation) -> Value {
    let object = |fields: Vec<(&str, Value)>| Value::Struct(fields.into_iter().map(|(k, v)| (k.into(), v)).collect());
    object(vec![
        ("schemaVersion", Value::Int(1)),
        ("decision", Value::str(if result.visible { "visible" } else { "absent-or-hidden" })),
        ("basis", Value::str("live SELECT policies; correspondence to the supplied spec is not verified")),
        ("snapshot", Value::str(&result.snapshot)),
        ("truncated", Value::Bool(result.truncated)),
        (
            "branches",
            Value::Array(
                result
                    .branches
                    .iter()
                    .map(|b| {
                        object(vec![
                            ("path", Value::Array(b.path.iter().map(|i| Value::str(i.to_string())).collect())),
                            ("rule", Value::str(&b.rule)),
                            ("expression", b.expression.as_deref().map_or(Value::Null, Value::str)),
                            ("result", b.result.map_or(Value::Null, Value::Bool)),
                            ("unavailable", b.unavailable.as_deref().map_or(Value::Null, Value::str)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "relationships",
            Value::Array(
                result
                    .relationships
                    .iter()
                    .map(|r| {
                        object(vec![
                            ("name", Value::str(&r.name)),
                            ("records", Value::strings(&r.records)),
                            ("truncated", Value::Bool(r.truncated)),
                            ("unavailable", r.unavailable.as_deref().map_or(Value::Null, Value::str)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "policies",
            Value::Array(
                result
                    .policies
                    .iter()
                    .map(|p| {
                        object(vec![
                            ("name", Value::str(&p.name)),
                            ("permissive", Value::Bool(p.permissive)),
                            ("expression", Value::str(&p.expression)),
                            ("result", p.result.map_or(Value::Null, Value::Bool)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

pub(crate) fn command(out: &mut Out, args: &[String]) -> R {
    let (format, args) = strip_flag(args, "format", "");
    let (claims, args) = strip_flag(&args, "claims", "");
    let (id, args) = strip_flag(&args, "id", "");
    let (paths, rest) = spec_args(&args);
    need(&rest, 2, "<object> <verb> --id <id> --claims <file>")?;
    if rest.len() != 2 || !matches!(format.as_str(), "" | "json") || id.is_empty() || claims.is_empty() {
        return Err("explain expects <object> <verb> --id <id> --claims <file> [--format json]".into());
    }
    let loaded = load_specs(&OsFiles, &paths)?;
    let claims = std::fs::read_to_string(claims).map_err(|e| format!("read claims: {e}"))?;
    let database = super::dsn_arg(&[], 0)?;
    let result = run(loaded.spec(), &database, &rest[0], &rest[1], &id, &claims)?;
    if format == "json" {
        out.print(&json::marshal(&value(&result)));
        out.print("\n");
    } else {
        out.print(if result.visible {
            "visible: the live SELECT policies admit this row\n"
        } else {
            "absent-or-hidden: no row is visible; policy evidence is unavailable\n"
        });
        out.print("basis: live policies; correspondence to the supplied spec is not verified\n");
        for p in &result.policies {
            let result = p.result.map_or("NULL", |v| if v { "true" } else { "false" });
            out.print(&format!("  {}: {} ({})\n    {}\n", p.name, result, if p.permissive { "permissive" } else { "restrictive" }, p.expression));
        }
        for branch in &result.branches {
            let outcome = branch.unavailable.as_deref().unwrap_or_else(|| branch.result.map_or("NULL", |v| if v { "true" } else { "false" }));
            out.print(&format!("  standalone branch {}: {outcome}\n", branch.rule));
        }
        for relation in &result.relationships {
            out.print(&format!(
                "  relationship {}: {} visible records{}\n",
                relation.name,
                relation.records.len(),
                if relation.truncated { " (truncated)" } else { "" }
            ));
            if let Some(error) = &relation.unavailable {
                out.print(&format!("    unavailable: {error}\n"));
            }
            for record in &relation.records {
                out.print(&format!("    {record}\n"));
            }
        }
    }
    Ok(())
}
