use demesne_gocompat::quote;
use demesne_syntax::{Finding, Object, Spec};

use crate::Sql;

fn marked_key(at: usize) -> String {
    format!("demesne_key_{at}_")
}

fn has_several(obj: &Object) -> bool {
    !obj.pk_cols.is_empty()
}

impl Sql<'_> {
    /// Returns a warning for each object whose key is several columns where the SQL takes a column `id` alone in its place.
    ///
    /// The SQL itself says which: the spec is compiled with each such key under a name of its own.
    pub(crate) fn keys_taken_as_one(&self) -> Vec<Finding> {
        if !self.s.objects.iter().any(has_several) {
            return Vec::new();
        }
        let mut marked: Spec = self.s.clone();
        for (at, obj) in marked.objects.iter_mut().enumerate().filter(|(_, obj)| has_several(obj)) {
            obj.pk = Some(marked_key(at));
        }
        let mut sql = String::new();
        if let Err(e) = Sql::new(&marked).write_all_sql(&mut sql) {
            return vec![Finding::unplaced(format!("whether the SQL takes a key of several columns as one could not be looked at: {e}"))];
        }
        let taken = self.s.objects.iter().enumerate().filter(|(at, obj)| has_several(obj) && sql.contains(&marked_key(*at)));
        taken
            .map(|(_, obj)| {
                let why = format!(
                    "object {} has a key of several columns ({}), and the generated SQL finds its row by the column {} alone: that is right only where table {} has such a column and it is unique by itself",
                    quote(&obj.name),
                    obj.pk_cols.join(", "),
                    quote(obj.pk()),
                    quote(&obj.table)
                );
                Finding::at(obj.pos.line, why)
            })
            .collect()
    }
}
