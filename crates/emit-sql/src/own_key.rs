use crate::BORROWED;
use crate::stops::{Shape, shape};
use demesne_syntax::Object;

/// The table and the one column its rows are told apart by, which an index serves.
#[derive(Clone, Copy)]
pub(crate) struct OwnKey<'a> {
    pub(crate) table: &'a str,
    pub(crate) column: &'a str,
}

impl<'a> OwnKey<'a> {
    pub(crate) fn of(obj: &'a Object) -> Self {
        OwnKey { table: &obj.table, column: obj.pk() }
    }
    /// Writes the rule so an index finds its rows, where each of several ways in names them by their key.
    ///
    /// No index answers an `EXISTS` beside an `OR`, so one borrowed way in has the whole table read. Its keys as a
    /// list are looked up, as the others are. A way in by anything else may have no index, and then a long list
    /// would be searched for each row of the table: those rules stay as they are.
    pub(crate) fn looked_up(self, rule: &str) -> String {
        match shape(rule) {
            Shape::Within(inner) => format!("({})", self.looked_up(inner)),
            Shape::All(parts) => parts.into_iter().map(|p| self.looked_up(p)).collect::<Vec<_>>().join(" AND "),
            Shape::Any(ways) if ways.iter().all(|way| self.names_the_row(way)) => ways.into_iter().map(|way| self.listed(way)).collect::<Vec<_>>().join(" OR "),
            Shape::Any(_) | Shape::Atom(_) => rule.to_owned(),
        }
    }

    fn names_the_row(self, way: &str) -> bool {
        match shape(way) {
            Shape::Within(inner) => self.names_the_row(inner),
            Shape::All(parts) => parts.into_iter().any(|p| self.names_the_row(p)),
            Shape::Any(ways) => ways.into_iter().all(|w| self.names_the_row(w)),
            Shape::Atom(atom) => self.borrowed_rule(atom).is_some() || self.given(atom),
        }
    }

    fn listed(self, way: &str) -> String {
        match shape(way) {
            Shape::Within(inner) => format!("({})", self.listed(inner)),
            Shape::All(parts) => parts.into_iter().map(|p| self.listed(p)).collect::<Vec<_>>().join(" AND "),
            Shape::Any(ways) => ways.into_iter().map(|w| self.listed(w)).collect::<Vec<_>>().join(" OR "),
            Shape::Atom(atom) => self.borrowed_rule(atom).map_or_else(
                || atom.to_owned(),
                |rule| {
                    let OwnKey { table, column } = self;
                    format!("{table}.{column} = ANY(ARRAY(SELECT {BORROWED}.key FROM {rule} {BORROWED} WHERE {BORROWED}.key IS NOT NULL))")
                },
            ),
        }
    }

    /// The rule named beside the query that lends the row by its key.
    fn borrowed_rule(self, atom: &str) -> Option<&str> {
        let (rule, by) = atom.strip_prefix("EXISTS (SELECT 1 FROM ")?.split_once(' ')?;
        (by == format!("{BORROWED} WHERE {BORROWED}.key = {}.{})", self.table, self.column)).then_some(rule)
    }

    /// Whether the key is held equal to what the request carries, one value or a list.
    fn given(self, atom: &str) -> bool {
        let unqualified = atom.strip_prefix(self.table).and_then(|rest| rest.strip_prefix('.')).unwrap_or(atom);
        let value = unqualified.strip_prefix(self.column).and_then(|rest| rest.strip_prefix(" = "));
        let given = ["ANY(ARRAY(SELECT ", "(SELECT current_setting(", "(SELECT NULLIF(current_setting("];
        value.is_some_and(|value| given.iter().any(|form| value.starts_with(form)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: OwnKey<'_> = OwnKey { table: "docs", column: "id" };
    const LENT: &str = "EXISTS (SELECT 1 FROM demesne_rule_0 demesne_borrowed WHERE demesne_borrowed.key = docs.id)";
    const LISTED: &str = "docs.id = ANY(ARRAY(SELECT demesne_borrowed.key FROM demesne_rule_0 demesne_borrowed WHERE demesne_borrowed.key IS NOT NULL))";
    const NAMED: &str = "id = ANY(ARRAY(SELECT e FROM x e))";

    #[test]
    fn a_borrowed_way_in_is_a_list_where_every_way_in_names_the_row() {
        for rule in [
            "(NAMED OR LENT)",
            "a = b AND (NAMED OR LENT)",
            "a = b AND ((c = d AND LENT) OR (NAMED))",
            "(LENT OR (NAMED OR (docs.NAMED AND a = b)))",
            "(id = (SELECT current_setting('x', true)) OR LENT)",
        ] {
            let of = |lent: &str| rule.replace("NAMED", NAMED).replace("LENT", lent);
            assert_eq!(KEY.looked_up(&of(LENT)), of(LISTED), "{rule}");
        }
    }

    #[test]
    fn any_other_rule_stays_as_it_is() {
        for rule in [
            "LENT",
            "a = b AND LENT",
            "(owner_id = 'x' OR LENT)",
            "(NAMED OR LENT OR a = b)",
            "(NAMED OR (LENT OR owner_id = 'x'))",
            "(id = owner_id OR LENT)",
            "(NAMED OR (LENT) IS NOT TRUE)",
            "a = b AND ((NAMED OR LENT)) IS NOT TRUE",
            "(NAMED OR NAMED)",
        ] {
            let rule = rule.replace("NAMED", NAMED).replace("LENT", LENT);
            assert_eq!(KEY.looked_up(&rule), rule);
        }
        let by_another = format!("({NAMED} OR {})", LENT.replace("docs.id", "docs.shelf_id"));
        assert_eq!(KEY.looked_up(&by_another), by_another);
    }
}
