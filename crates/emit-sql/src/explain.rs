use crate::{Asks, Borrow, Error, Sql};
use demesne_model::SpecExt;
use demesne_runtime::quote_literal;
use demesne_syntax::{Object, Perm, PermNode, Repr, ViaComposition, ViaEdge};

const MAX_PROBES: usize = 64;
const MAX_DEPTH: usize = 64;
const MAX_RELATIONSHIPS: usize = 32;

/// A standalone branch check compiled by the RLS emitter, with its normal containment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BranchProbe {
    pub path: Vec<usize>,
    pub rule: String,
    pub predicate: Result<String, String>,
}

/// Caller-visible columns or linked records for a declared relationship, without bypassing RLS.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelationshipProbe {
    pub name: String,
    /// A parameterized query selecting JSON text, or an explanation of why records are unavailable.
    pub query: Result<String, String>,
}

/// Bounded diagnostic queries for one permission; these never decide authorization themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExplanationPlan {
    pub branches: Vec<BranchProbe>,
    pub relationships: Vec<RelationshipProbe>,
    pub truncated: bool,
}

impl Sql<'_> {
    /// Compiles standalone branch checks and visible relationship queries for a permission.
    ///
    /// Branch checks include containment and guards, but exclude additional admissions and requirements.
    /// They are independent observations, not values that can be combined into the policy decision.
    /// Quantified bodies remain inside their scope. Relationship records are context, not proofs that
    /// a particular record granted access; database policies may hide some or all of them.
    ///
    /// # Errors
    ///
    /// The object or permission does not exist, or the object has a composite primary key.
    pub fn explain_permission(&self, object: &str, verb: &str) -> Result<ExplanationPlan, Error> {
        let obj = self.s.objects.iter().find(|o| o.name == object).ok_or_else(|| Error::unplaced("unknown explanation object"))?;
        let pm = obj.perms.iter().find(|p| p.verb == verb).ok_or_else(|| Error::unplaced("unknown explanation permission"))?;
        if !obj.pk_cols.is_empty() {
            return Err(Error::unplaced("explanations require a single-column primary key"));
        }
        let policy = Sql { borrow: Borrow::ByRows, asks: Asks::OncePerStatement, ..*self };
        let mut plan = ExplanationPlan { branches: Vec::new(), relationships: Vec::new(), truncated: false };
        policy.branch_probes(obj, pm, &pm.tree, &[], &mut plan);
        for relation in obj.relations.iter().take(MAX_RELATIONSHIPS) {
            plan.relationships.push(RelationshipProbe { name: relation.name.clone(), query: relationship_query(self.s.table_schema(), obj, &relation.repr) });
        }
        plan.truncated |= obj.relations.len() > MAX_RELATIONSHIPS;
        Ok(plan)
    }

    fn branch_probes(&self, obj: &Object, pm: &Perm, node: &PermNode, path: &[usize], plan: &mut ExplanationPlan) {
        if plan.branches.len() >= MAX_PROBES || path.len() > MAX_DEPTH {
            plan.truncated = true;
            return;
        }
        let branch = Perm { tree: node.clone(), ..pm.clone() };
        let predicate = self.virtual_levels().and_then(|virt| self.rls_predicate(obj, &branch, self.s.owner_subject(crate::rls::leaf(obj)), &virt));
        plan.branches.push(BranchProbe { path: path.to_vec(), rule: node.display(), predicate });
        for (i, child) in node.kids().into_iter().enumerate() {
            let mut child_path = path.to_vec();
            child_path.push(i);
            self.branch_probes(obj, pm, child, &child_path, plan);
        }
    }
}

fn ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn qualified(schema: &str, table: &str) -> String {
    format!("{}.{}", ident(schema), ident(table))
}

fn relationship_query(schema: &str, obj: &Object, repr: &Repr) -> Result<String, String> {
    let source = qualified(schema, &obj.table);
    let pk = ident(obj.pk());
    let (table, row_col, related_col, columns) = match repr {
        Repr::Column(r) => (obj.table.as_str(), obj.pk(), obj.pk(), vec![r.column.as_str()]),
        Repr::Object(r) => (obj.table.as_str(), obj.pk(), obj.pk(), vec![r.col.as_str()]),
        Repr::Edge(r) => {
            let [principal, object] = r.cols.as_slice() else { return Err("this relationship exposes a function, not declared edge columns".into()) };
            let mut cols = vec![principal.as_str(), object.as_str()];
            cols.extend(r.key.as_deref());
            cols.extend(r.filter.as_ref().map(|(col, _)| col.as_str()));
            cols.extend(r.slot.as_ref().map(|(col, _)| col.as_str()));
            (r.table.as_str(), r.on.as_deref().unwrap_or(obj.pk()), object.as_str(), cols)
        }
        Repr::Composition(r) => (r.table.as_str(), obj.pk(), r.child_col.as_str(), vec![r.child_col.as_str(), r.parent_col.as_str()]),
        Repr::Grant(r) => (
            r.table.as_str(),
            obj.pk(),
            r.record_col.as_str(),
            vec![r.record_col.as_str(), r.kind_col.as_str(), r.principal_col.as_str(), r.access_col.as_str()],
        ),
        Repr::Closure(r) => (r.closure.as_str(), r.col.as_str(), r.descendant_col.as_str(), vec![r.ancestor_col.as_str(), r.descendant_col.as_str()]),
        Repr::Group(r) => (r.closure.as_str(), r.col.as_str(), r.group_col.as_str(), vec![r.group_col.as_str(), r.member_col.as_str()]),
        Repr::Conditions(r) => (
            r.table.as_str(),
            r.on.as_str(),
            r.object_col.as_str(),
            vec![r.object_col.as_str(), r.term_col.as_str(), r.op_col.as_str(), r.num_col.as_str(), r.txt_col.as_str(), r.at_col.as_str()],
        ),
        Repr::Role | Repr::MemberIn(_) => return Err("membership and role-store internals are opaque; inspect the compiled branch check".into()),
    };
    let asked_by = match repr {
        Repr::Composition(ViaComposition { on: Some((column, key)), .. }) => format!("COALESCE(t.{}, t.{})", ident(column), ident(key)),
        Repr::Edge(ViaEdge { on: Some(column), or_key: Some(key), .. }) => format!("COALESCE(t.{}, t.{})", ident(column), ident(key)),
        _ => format!("t.{}", ident(row_col)),
    };
    let fields = columns.iter().map(|col| format!("{}, r.{}", quote_literal(col), ident(col))).collect::<Vec<_>>().join(", ");
    Ok(format!(
        "SELECT jsonb_build_object({fields})::text AS record FROM {} r JOIN {source} t ON r.{} = {asked_by} WHERE t.{pk}::text = $1 ORDER BY record LIMIT 26",
        qualified(schema, table),
        ident(related_col)
    ))
}
