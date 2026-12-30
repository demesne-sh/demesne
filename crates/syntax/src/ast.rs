use demesne_gocompat::quote;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pos {
    pub line: usize,
}

fn or_empty(s: Option<&str>) -> &str {
    s.unwrap_or("")
}

#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub topology: Option<Topology>,
    pub vocabs: Vec<Vocabulary>,
    pub subjects: Vec<Subject>,
    pub objects: Vec<Object>,
    pub procedures: Vec<Procedures>,
    pub ungoverned: Vec<Ungoverned>,
    pub field_scopes: Vec<FieldScopes>,
    pub role_stores: Vec<RoleStore>,
    pub grants: Vec<Grant>,
    pub templates: Vec<Template>,
    pub externals: Vec<External>,
    pub closures: Vec<Closure>,
    pub exclusions: Vec<Exclusion>,
    pub claims: Option<ClaimsAccessor>,
    pub definer_schema: Option<String>,
    pub table_schema: Option<String>,
    pub identifiers: Option<String>,
    pub changelog: Option<Changelog>,
    /// Extensions the spec says its database has.
    pub extensions: Vec<Extension>,
    /// Claims believed only of a caller for whom a permission holds.
    pub proofs: Vec<ClaimProof>,
    /// Claims a second one stands beside wherever a rule keeps a caller out.
    pub barred: Vec<BarredClaim>,
    /// The claim whose values open ways in that the policies keep in functions of their own.
    pub outline: Option<Outline>,
}

impl Spec {
    /// Every relation in the spec with the object that declares it, in declaration order.
    pub fn relations(&self) -> impl Iterator<Item = (&Object, &Relation)> {
        self.objects.iter().flat_map(|o| o.relations.iter().map(move |r| (o, r)))
    }

    /// Every leaf term of every permission, with its object and permission, in declaration order.
    pub fn perm_terms(&self) -> impl Iterator<Item = (&Object, &Perm, &Term)> {
        self.objects.iter().flat_map(|o| o.perm_terms().map(move |(pm, t)| (o, pm, t)))
    }

    #[must_use]
    pub fn id_type(&self) -> &str {
        self.identifiers.as_deref().unwrap_or("text")
    }

    #[must_use]
    pub fn id_cast(&self) -> String {
        match self.id_type() {
            "text" => String::new(),
            t => format!("::{t}"),
        }
    }

    #[must_use]
    pub fn definer_schema(&self) -> &str {
        self.definer_schema.as_deref().unwrap_or("auth")
    }

    #[must_use]
    pub fn table_schema(&self) -> &str {
        self.table_schema.as_deref().unwrap_or("public")
    }

    #[must_use]
    pub fn levels(&self) -> &[Level] {
        self.topology.as_ref().map_or(&[], |t| t.levels.as_slice())
    }

    #[must_use]
    pub fn external_by_name(&self, name: &str) -> Option<&External> {
        self.externals.iter().find(|e| e.name == name)
    }

    /// Returns the `closure` declaration over `table`, when the spec has one.
    #[must_use]
    pub fn closure_by_table(&self, table: &str) -> Option<&Closure> {
        self.closures.iter().find(|c| c.table == table)
    }
}

/// An `extension` declaration: an extension the database has, and the schema its functions are in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub name: String,
    pub schema: Option<String>,
}

impl Extension {
    /// Returns the schema the extension's functions are called in, `public` when none is named.
    #[must_use]
    pub fn schema(&self) -> &str {
        self.schema.as_deref().unwrap_or("public")
    }
}

/// `claim <claim> barred by <second>`: where a rule keeps a caller out, a test of the claim holds where either holds, and
/// where the second isn't said. Where a rule lets one in, the second is never asked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BarredClaim {
    pub claim: String,
    pub second: String,
    pub pos: Pos,
}

/// `prove claim <claim> = "<value>" by <object>-><permission> at claim <at>`: wherever a rule reads that value of the
/// claim, the permission must hold too, on the row of the object that the claim `at` names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimProof {
    pub claim: String,
    pub value: String,
    pub object: String,
    pub verb: String,
    /// The claim that holds the key of the row the permission is asked of.
    pub at: String,
    pub pos: Pos,
}

impl ClaimProof {
    /// Returns the borrow the proof makes of its permission.
    #[must_use]
    pub fn borrow(&self) -> ViaObject {
        ViaObject { object: self.object.clone(), verb: self.verb.clone(), col: self.at.clone(), ..Default::default() }
    }

    /// Renders the test the proof stands behind as a spec writes it.
    #[must_use]
    pub fn display(&self) -> String {
        format!("@claim({}, {})", quote(&self.claim), quote(&self.value))
    }
}

/// `outline claim <claim> except "<value>", ...`: a policy keeps the ways in that only other values of the claim open
/// in a function, which it calls for a caller who carries one of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outline {
    pub claim: String,
    /// The values whose ways in stay in the policy.
    pub except: Vec<String>,
    /// `outline whole claim ...`: the whole of a large rule goes into a function, and the function goes straight to the ways
    /// in the caller's own value opens.
    pub whole: bool,
    pub pos: Pos,
}

/// What becomes of the access changelog when the generated triggers don't keep it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changelog {
    /// `changelog checked`: the application writes each row, and a commit that changes a tracked source without its row is refused.
    Checked,
    /// `changelog announced`: the triggers send each change with `NOTIFY` and no table keeps it.
    Announced,
}

/// Which relation `track owner` records a row's owner through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackOwner {
    /// `track owner`: the object's first relation `via <id> where <kind> = "<value>"`.
    Discriminated,
    /// `track owner via <relation>`: the named `via <column>` relation.
    Relation(String),
}

/// The principal kind the access changelog writes beside an owner's id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind<'a> {
    /// The row's own kind column, from a relation `via <id> where <kind> = "<value>"`.
    Column(&'a str),
    /// The one subject type a relation `via <column>` with no kind column names.
    Subject(&'a str),
}

/// The owner column `track owner` records and the principal kind written beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerChangelog<'a> {
    /// The column that holds the owner's id.
    pub id: &'a str,
    /// Where the owner's principal kind comes from.
    pub kind: OwnerKind<'a>,
}

/// An `exclusion` declaration: a table whose rows keep a principal from what they cover, whatever else admits them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Exclusion {
    pub name: String,
    pub table: String,
    /// The levels whose scope columns an exclusion's row and the row it covers must share.
    pub scoped: Vec<String>,
    /// The columns that say what an exclusion covers: its kind and its id.
    pub scope_cols: (String, String),
    /// The columns that say whom an exclusion names: their kind and their id.
    pub principal_cols: (String, String),
    /// `until <column>`: an exclusion counts while the instant is null or still to come.
    pub until: Option<String>,
    /// `narrowed <column>`: a value an exclusion may hold that the row it covers must hold too.
    pub narrowed: Option<String>,
    /// `kept at …`: where in a tree of organisations each exclusion is kept, and where the caller stands in it.
    pub kept: Option<KeptAt>,
    /// Each access an exclusion can take away, with the boolean column that says it does.
    pub access: Vec<(String, String)>,
    /// The subject whose identity claim is the person judged.
    pub person: String,
    pub kinds: Vec<ExcludedKind>,
    pub pos: Pos,
}

/// `kept at <column> through closure <table> from claim <key> or claim <key> "<value>"` in an exclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeptAt {
    /// The column that says where an exclusion is kept; null is above the whole tree.
    pub col: String,
    /// The closure of the tree.
    pub closure: String,
    /// The claim that says where in the tree the caller stands.
    pub claim: String,
    /// The claim, and its value, by which a caller who stands nowhere in the tree stands above it.
    pub above: (String, String),
}

impl KeptAt {
    #[must_use]
    pub fn new(col: String, closure: String, claim: String, above: (String, String)) -> Self {
        KeptAt { col, closure, claim, above }
    }
}

/// One kind of principal an exclusion may name, and how a person is matched to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedKind {
    pub kind: String,
    pub by: ExcludedBy,
}

/// How a person is matched to the principal an exclusion names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExcludedBy {
    /// `named`: the principal is the person.
    Named,
    /// `held <claim> [by <rolestore>]`: the principal is in the claim's JSON array. A person whose claims carry no such
    /// array is matched by every principal of the kind. The rolestore says who holds one, for a reader listing.
    Held { claim: String, store: Option<String> },
    /// `member via <table>(<person>, <group>) [where …] [through closure <table>]`: a row of the table puts the person in
    /// the principal, or in one beneath it.
    Member { table: String, person_col: String, group_col: String, filter: Option<(String, String)>, closure: Option<String> },
}

/// `unexcluded <exclusion> "<why>"`: who reads the table's rows here without asking the exclusion, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unexcluded {
    pub exclusion: String,
    /// `for <names>`: the object's permissions, projections and the exclusion's accesses it speaks for, every one where empty.
    pub verbs: Vec<String>,
    pub why: String,
    pub pos: Pos,
}

/// `excluded by <exclusion> covers …` in an object: which exclusions cover one of its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExcludedUse {
    pub exclusion: String,
    pub covers: Vec<Covered>,
    /// `spares <column>`: the person the column names is never kept from the row.
    pub spares: Option<String>,
    /// `narrowed <column>`: the row's column an exclusion's own narrowing value must equal.
    pub narrowed: Option<String>,
    /// `within claims`: the exclusions asked are those of the request's own levels, not of the row's.
    pub within_claims: bool,
    /// `scopes for <access> as <name>`: a function that answers which scopes keep the caller out.
    pub scopes: Option<ExcludedScopes>,
    pub pos: Pos,
}

/// `scopes for <access> as <name>`: the function that lists each scope an exclusion keeps the caller out of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedScopes {
    /// What the exclusions it lists take away.
    pub access: String,
    /// The function's name.
    pub name: String,
}

/// One way an exclusion covers a row: a scope kind, and the row's column that holds the scope's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Covered {
    pub kind: String,
    pub col: String,
    /// `through closure <table>`: an exclusion of a node covers what is beneath it too.
    pub closure: Option<String>,
}

/// A `closure` declaration: a transitive-closure table, its edge, and how it is maintained.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Closure {
    pub table: String,
    pub ancestor_col: String,
    pub descendant_col: String,
    pub base: Option<ClosureBase>,
    pub scope_col: Option<String>,
    pub depth_col: Option<String>,
    pub named: Option<String>,
    pub pos: Pos,
}

impl Closure {
    /// Returns the name the closure's generated functions and triggers start with.
    #[must_use]
    pub fn definer_base(&self) -> &str {
        self.named.as_deref().unwrap_or(&self.table)
    }
}

/// The table a declared closure is maintained from: one row per node, naming its parent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosureBase {
    pub table: String,
    pub id_col: String,
    pub parent_col: String,
}

#[derive(Debug, Clone)]
pub struct ClaimsAccessor {
    pub setting: String,
    pub cast: String,
    pub role: Option<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Grant {
    pub name: String,
    pub level: String,
    pub table: Option<String>,
    pub grantee_col: Option<String>,
    pub level_col: Option<String>,
    pub active_col: Option<String>,
    pub expires_col: Option<String>,
    pub id_col: Option<String>,
    pub granted_by_col: Option<String>,
    pub revoked_by_col: Option<String>,
    pub created_at_col: Option<String>,
    pub verbs: Vec<String>,
    pub extra_cols: Vec<String>,
    pub named: Option<String>,
    pub scopes: Vec<GrantScope>,
    pub claim_key: Option<String>,
    pub claim_value: Option<String>,
    pub pos: Pos,
}

impl Grant {
    #[must_use]
    pub fn confers(&self, op: &str) -> bool {
        self.verbs.is_empty() || self.verbs.iter().any(|v| v == op)
    }

    #[must_use]
    pub fn grant_pk(&self) -> &str {
        self.id_col.as_deref().unwrap_or("id")
    }

    #[must_use]
    pub fn definer_base(&self) -> &str {
        self.named.as_deref().unwrap_or_else(|| self.table())
    }

    #[must_use]
    pub fn table(&self) -> &str {
        or_empty(self.table.as_deref())
    }

    #[must_use]
    pub fn grantee_col(&self) -> &str {
        or_empty(self.grantee_col.as_deref())
    }

    #[must_use]
    pub fn level_col(&self) -> &str {
        or_empty(self.level_col.as_deref())
    }

    #[must_use]
    pub fn claim_key(&self) -> &str {
        or_empty(self.claim_key.as_deref())
    }

    #[must_use]
    pub fn claim_value(&self) -> &str {
        or_empty(self.claim_value.as_deref())
    }

    #[must_use]
    pub fn has_scope(&self, level: &str) -> bool {
        self.scopes.iter().any(|s| s.level == level)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantScope {
    pub level: String,
    pub column: String,
    pub missing: String,
}

#[derive(Debug, Clone, Default)]
pub struct GrantUse {
    pub grant: String,
    /// The grants whose reach replaces this one's, in the order written; empty when the use names none.
    pub via: Vec<String>,
    pub bound: Option<String>,
    pub unscoped: bool,
    pub ops: Vec<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct RoleStore {
    pub name: String,
    pub assignments: Option<String>,
    pub kind_col: Option<String>,
    pub kind_val: Option<String>,
    pub subject_col: Option<String>,
    pub scope_cols: Vec<String>,
    pub plane: Option<String>,
    pub role_col: Option<String>,
    pub roles_table: Option<String>,
    pub roles_id: Option<String>,
    pub key_col: Option<String>,
    pub revoked_col: Option<String>,
    pub perms_col: Option<String>,
    /// `held claim <key>`: a claim holding a JSON array of permissions the session's credential carries.
    pub held_claim: Option<String>,
    /// `within claim <key>`: a claim holding a JSON array of the only permissions the session's assignments count for.
    pub within_claim: Option<String>,
    /// `form claim <key> = "<value>" …`: the forms a role's definition has, each picked by a value of one claim.
    pub forms: Vec<RoleForm>,
    /// `absent claim reads "<value>"`: the form a session with no value for the claim takes.
    pub absent_form: Option<String>,
    /// `unversioned <column> …`: tests of a role's row, any of which marks a role that has the base form only.
    pub unversioned: Vec<(String, Option<String>)>,
    /// `active <column> …`: tests of a role's row, all of which a role in force passes.
    pub active: Vec<(String, Option<String>)>,
    pub id_col: Option<String>,
    pub granted_at_col: Option<String>,
    pub granted_by_col: Option<String>,
    pub revoked_by_col: Option<String>,
    pub extra_cols: Vec<String>,
    pub pos: Pos,
}

/// One form of a role's definition, picked by a claim value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleForm {
    pub claim: String,
    pub value: String,
    /// The column holding the form's permissions; `None` for the `base` form.
    pub perms_col: Option<String>,
    /// The column holding the form's name; `None` reads the base key.
    pub key_col: Option<String>,
}

impl RoleStore {
    #[must_use]
    pub fn assignment_pk(&self) -> &str {
        self.id_col.as_deref().unwrap_or("id")
    }
}

#[derive(Debug, Clone, Default)]
pub struct Topology {
    pub levels: Vec<Level>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Level {
    pub name: String,
    pub parents: Vec<String>,
    pub is_virtual: bool,
    pub scope_col: Option<String>,
    pub claim_key: Option<String>,
    pub pos: Pos,
}

impl Level {
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.parents.is_empty()
    }

    #[must_use]
    pub fn scope_column(&self) -> String {
        self.scope_col.clone().unwrap_or_else(|| format!("{}_id", self.name))
    }

    #[must_use]
    pub fn claim_key(&self) -> String {
        self.claim_key.clone().unwrap_or_else(|| format!("{}_id", self.name))
    }
}

#[derive(Debug, Clone, Default)]
pub struct Vocabulary {
    pub name: String,
    pub permissions: Vec<String>,
    pub implications: Vec<Implication>,
    pub presets: Vec<Preset>,
    pub rank: Vec<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Implication {
    pub perm: String,
    pub set: Vec<String>,
    pub star: bool,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Preset {
    pub name: String,
    pub level: Option<String>,
    pub set: Vec<String>,
    pub star: bool,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Subject {
    pub name: String,
    pub anchor: Option<String>,
    pub reach: Option<String>,
    pub identifies: Option<String>,
    pub membership: Option<Membership>,
    pub roles: Option<String>,
    pub roles_none: bool,
    pub reach_grant: Option<String>,
    pub binds: Option<String>,
    pub transient: bool,
    pub transient_set: bool,
    pub pos: Pos,
}

impl Subject {
    #[must_use]
    pub fn anchor(&self) -> &str {
        or_empty(self.anchor.as_deref())
    }

    #[must_use]
    pub fn reach(&self) -> &str {
        or_empty(self.reach.as_deref())
    }

    #[must_use]
    pub fn identifies(&self) -> &str {
        or_empty(self.identifies.as_deref())
    }

    #[must_use]
    pub fn roles(&self) -> &str {
        or_empty(self.roles.as_deref())
    }

    #[must_use]
    pub fn reach_grant(&self) -> &str {
        or_empty(self.reach_grant.as_deref())
    }

    #[must_use]
    pub fn binds(&self) -> &str {
        or_empty(self.binds.as_deref())
    }
}

#[derive(Debug, Clone, Default)]
pub struct Membership {
    pub table: String,
    pub id_col: String,
    pub flag_col: String,
    pub active_col: Option<String>,
    pub active_val: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Template {
    pub name: String,
    pub perms: Vec<Perm>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Gate {
    pub verb: String,
    pub relation: String,
    pub perm: String,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct FieldRule {
    pub name: String,
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub column: Option<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Object {
    pub name: String,
    pub table: String,
    pub pk: Option<String>,
    pub pk_cols: Vec<String>,
    pub level: Option<String>,
    pub scoped: Vec<String>,
    pub scope_wildcards: Vec<String>,
    pub scope_wildcard_verbs: BTreeMap<String, Vec<String>>,
    pub scope_exact: Vec<String>,
    pub reach_uses: Vec<GrantUse>,
    pub admits: Vec<Admit>,
    pub exports: Vec<PermissionExport>,
    pub probes: Vec<Probe>,
    pub nearests: Vec<Nearest>,
    pub projections: Vec<Projection>,
    /// `elements <function> = …`: what a generated column says of the elements a row holds.
    pub elements: Vec<ElementsFn>,
    pub point_checks: Vec<PointCheck>,
    pub markers: Vec<Marker>,
    pub excluded: Vec<ExcludedUse>,
    pub unexcluded: Vec<Unexcluded>,
    /// `lend markers for <operations> to <permission>`: the operations whose markers a named permission also passes.
    pub marker_lends: Vec<MarkerLend>,
    /// `beneath <level>`: the level whose containers the object's rows sit beneath, by the level's column, though the object is scoped only above it.
    pub beneath: Option<Beneath>,
    /// `nested <n>`: how many compositions deep an element is judged at another row of the object.
    pub nested: Option<usize>,
    pub relations: Vec<Relation>,
    pub perms: Vec<Perm>,
    pub requires: Vec<Require>,
    pub gates: Vec<Gate>,
    pub field_principals: Vec<String>,
    pub fields: Vec<FieldRule>,
    pub use_template: Option<String>,
    pub omit: Vec<String>,
    /// `track owner`: the owner the access changelog records, if any.
    pub track_owner: Option<TrackOwner>,
    pub track_visibility: bool,
    pub pos: Pos,
}

impl Object {
    /// Every leaf term of this object's permissions, with its permission, in declaration order.
    pub fn perm_terms(&self) -> impl Iterator<Item = (&Perm, &Term)> {
        self.perms.iter().flat_map(|pm| pm.tree.leaves().into_iter().map(move |t| (pm, t)))
    }

    /// The levels of this object's scope from `level` inwards, whose containment an arm `at <level>` drops: `level` and every
    /// level beneath it. Empty where the object isn't scoped at `level`.
    #[must_use]
    pub fn scope_from(&self, level: &str) -> &[String] {
        self.scoped.iter().position(|l| l == level).map_or(&[], |at| &self.scoped[at..])
    }

    #[must_use]
    pub fn is_level_entity(&self) -> bool {
        self.level.is_some()
    }

    #[must_use]
    pub fn level(&self) -> &str {
        or_empty(self.level.as_deref())
    }

    /// Reports whether the scope column at `level` may be NULL: the level is `wildcard` or `exact`.
    #[must_use]
    pub fn scope_is_wildcard(&self, level: &str) -> bool {
        self.scope_wildcards.iter().any(|w| w == level) || self.scope_is_exact(level)
    }

    /// Reports whether `level` is `exact`: a row belongs to the requests whose claim there is not distinct from its column.
    #[must_use]
    pub fn scope_is_exact(&self, level: &str) -> bool {
        self.scope_exact.iter().any(|w| w == level)
    }

    #[must_use]
    pub fn scope_is_wildcard_for(&self, level: &str, op: &str) -> bool {
        if self.scope_is_exact(level) || !self.scope_is_wildcard(level) {
            return false;
        }
        match self.scope_wildcard_verbs.get(level) {
            Some(verbs) if !verbs.is_empty() => verbs.iter().any(|v| v == op),
            _ => true,
        }
    }

    #[must_use]
    pub fn pk(&self) -> &str {
        self.pk.as_deref().unwrap_or("id")
    }

    #[must_use]
    pub fn point_checkable(&self) -> bool {
        self.pk_cols.is_empty()
    }

    /// Returns each lending of the containers' markers for `op`, in the order written: at most one plain and one at a level.
    pub fn marker_lends_for(&self, op: &str) -> impl Iterator<Item = &MarkerLend> {
        self.marker_lends.iter().filter(move |l| l.ops.iter().any(|o| o == op))
    }

    #[must_use]
    pub fn require_for(&self, verb: &str) -> Option<&Require> {
        self.requires.iter().find(|r| !r.written && r.verb == verb)
    }

    /// Returns the object's `require written update`, asked of each updated row as it is left.
    #[must_use]
    pub fn written_require(&self) -> Option<&Require> {
        self.requires.iter().find(|r| r.written)
    }

    #[must_use]
    pub fn grant_use(&self, grant: &str, op: &str) -> Option<&GrantUse> {
        self.reach_uses.iter().find(|u| u.grant == grant && (u.ops.is_empty() || u.ops.iter().any(|o| o == op)))
    }

    #[must_use]
    pub fn owner_changelog_cols(&self) -> Option<(&str, &str)> {
        self.relations.iter().find_map(|r| match &r.repr {
            Repr::Column(vc) => vc.discrim_col.as_deref().map(|d| (vc.column.as_str(), d)),
            _ => None,
        })
    }

    /// Returns what `track owner` records: the owner column of the relation it names, or of the first relation
    /// `via <id> where <kind> = "<value>"` when it names none, and where the principal kind comes from. The kind is
    /// the relation's kind column where it has one, else its subject type, which it then names alone.
    ///
    /// `None` when the object tracks no owner, or the relation it names cannot say an owner's kind.
    #[must_use]
    pub fn owner_changelog(&self) -> Option<OwnerChangelog<'_>> {
        match self.track_owner.as_ref()? {
            TrackOwner::Discriminated => self.owner_changelog_cols().map(|(id, kind)| OwnerChangelog { id, kind: OwnerKind::Column(kind) }),
            TrackOwner::Relation(name) => {
                let relation = self.relations.iter().find(|r| &r.name == name)?;
                let Repr::Column(vc) = &relation.repr else {
                    return None;
                };
                let kind = match (vc.discrim_col.as_deref(), relation.types.as_slice()) {
                    (Some(col), _) => OwnerKind::Column(col),
                    (None, [subject]) => OwnerKind::Subject(subject),
                    (None, _) => return None,
                };
                Some(OwnerChangelog { id: &vc.column, kind })
            }
        }
    }

    /// Returns the column `track visibility` records: that of the first `mode` term at the top of a permission, else
    /// of the first one inside a `some` term's brackets.
    ///
    /// A `mode` term inside `every` or `none` brackets is not looked at: a declared row's field of the same name would
    /// be the column it reads there.
    #[must_use]
    pub fn mode_changelog_col(&self) -> Option<&str> {
        let first = |leaves: fn(&PermNode) -> Vec<&Term>| self.perms.iter().find_map(|pm| leaves(&pm.tree).into_iter().find_map(Term::mode_col));
        first(PermNode::leaves).or_else(|| first(PermNode::leaves_in_somes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationKind {
    Composition,
    Association,
}

impl RelationKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RelationKind::Composition => "composition",
            RelationKind::Association => "association",
        }
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Relation {
    pub name: String,
    pub types: Vec<String>,
    pub repr: Repr,
    pub kind: Option<RelationKind>,
    pub passed_on: PassedOn,
    pub pos: Pos,
}

/// Whether a relation is asked of a row that is reached from another, by a composition or a borrow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PassedOn {
    /// Asked as the row's own rule asks it.
    #[default]
    Asked,
    /// `never passed on`: it lets a caller in at the row itself, and holds for nobody where the row is reached from another.
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repr {
    Column(ViaColumn),
    Edge(ViaEdge),
    Role,
    Composition(ViaComposition),
    Closure(ViaClosure),
    Group(ViaGroup),
    Object(ViaObject),
    MemberIn(ViaMemberIn),
    Grant(ViaGrant),
    Conditions(ViaConditions),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaColumn {
    pub column: String,
    pub discrim_col: Option<String>,
    pub discrim_val: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaEdge {
    pub table: String,
    pub cols: Vec<String>,
    /// `key <column>`: the edge column that must equal the element a `some` has bound.
    pub key: Option<String>,
    /// `on <column>` on a keyed edge: the row column the edge's object must equal, the primary key when absent.
    pub on: Option<String>,
    /// `on <column> or <key>` on a keyed edge: the object's key, asked where the column is null, or `None` where a null column names nobody.
    pub or_key: Option<String>,
    /// `where <column> = "<value>"` on a keyed edge: a literal the edge must also hold.
    pub filter: Option<(String, String)>,
    /// `slot <column> [from <declared column>]`: the edge column that must equal a column of the declared row an `every` or `none` has bound.
    pub slot: Option<(String, String)>,
}

/// Whether a `every` or `none` scope asks that all declared rows satisfy its expression, or that none does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantifier {
    Every,
    None,
}

/// How many rows an `every` or a `via conditions` asks for before the rows decide.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Counted {
    /// Any number, none included: an `every` or a `via conditions` over no rows holds.
    #[default]
    AnyNumber,
    /// `nonempty`: at least one row is counted. An `every` over no rows fails, and a `via conditions` over no rows
    /// cannot be decided.
    AtLeastOne,
}

/// Where an `every` or `none` scope reads the rows declared for the element a `some` has bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaredSource {
    /// `<table>(<key column>)`: the table's rows whose key column equals the element.
    Table { table: String, key_col: String },
    /// `setting <name>`: the JSON objects the setting `request.<name>` lists under the element, a setting that the caller
    /// sets to a JSON object of arrays.
    Setting(String),
}

/// An `every` or `none` scope inside a `some`: the rows declared for the bound element.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeclaredScope {
    pub quantifier: Quantifier,
    /// How many counted rows an `every` needs: `nonempty` for at least one.
    pub counted: Counted,
    pub var: String,
    pub source: DeclaredSource,
    /// `where <column> = "<value>"`: only declared rows holding the value are counted.
    pub filter: Option<(String, String)>,
    pub body: PermNode,
}

impl DeclaredScope {
    /// The same scope over `body`: its quantifier, source and filter kept.
    #[must_use]
    pub fn with_body(&self, body: PermNode) -> Self {
        Self { body, ..self.clone() }
    }

    /// Returns the table and key column the scope reads its rows from, or `None` for a setting.
    #[must_use]
    pub fn table(&self) -> Option<(&str, &str)> {
        match &self.source {
            DeclaredSource::Table { table, key_col } => Some((table, key_col)),
            DeclaredSource::Setting(_) => None,
        }
    }
}

/// `via conditions`: conditions stored for a row, each compared with a value the caller's claim carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ViaConditions {
    pub table: String,
    pub object_col: String,
    pub term_col: String,
    pub op_col: String,
    pub num_col: String,
    pub txt_col: String,
    pub at_col: String,
    /// The column holding a stored list of text, for `includes`.
    pub list_col: Option<String>,
    /// The latitude and longitude columns, for `within_km`.
    pub point_cols: Option<(String, String)>,
    /// `key <column>`: the conditions belong to the element a `some` has bound.
    pub key: Option<String>,
    /// The row column the conditions are stored against.
    pub on: String,
    /// The claim holding the caller's values, a JSON object keyed by term.
    pub claim: String,
    /// `nonempty`: for a row, or a bound element, that stores no condition the answer is unknown rather than true.
    pub counted: Counted,
    /// `kept`: a second function compares conditions handed to it, for those whose rows are gone.
    pub kept: bool,
}

/// A `some` scope: one element of a row's array column, and the expression that must hold for it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SomeScope {
    pub var: String,
    pub col: String,
    /// `prefix "<text>"`: only elements that start with the text are bound.
    pub prefix: Option<String>,
    /// `held <claim>`: only elements the claim's JSON array also holds are bound.
    pub held: Option<String>,
    /// `clear of <claim>`: only elements the claim's JSON array does not hold
    /// are bound, and none when the claims carry no such array.
    pub clear_of: Option<String>,
    pub body: PermNode,
}

impl SomeScope {
    /// The same scope over `body`: its element, column and bounds kept.
    #[must_use]
    pub fn with_body(&self, body: PermNode) -> Self {
        Self { body, ..self.clone() }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ViaComposition {
    pub table: String,
    pub child_col: String,
    pub parent_col: String,
    pub kind_col: Option<String>,
    pub kind_val: Option<String>,
    /// `slot <column> from <declared column>`: only hops whose column equals the bound declared row's are followed.
    pub slot: Option<(String, String)>,
    /// `on <column> or <key>`: the closure is asked by the column's value, and by the object's key where the column is null, or `None` where
    /// it is asked by the key alone.
    pub on: Option<(String, String)>,
    /// `path <column> along ( <expression> )`: a hop counts only when the expression holds of the rows declared for its path key.
    pub path: Option<CompPath>,
    /// `followed for <operation>`: the one operation the composition is followed for, whichever rule names it, or `None` where it is
    /// followed for the operation of the rule it stands in.
    pub followed_for: Option<String>,
    /// `judged by <permission>`: the predicate that judges the row at the far end and each hop of the path, in place of the permission
    /// that maps the operation the composition is followed for. Reading is judged so only where the composition is asked `without` something.
    pub judged_by: Option<String>,
    /// `asks <permission> for <operation>, …`: what the row at the far end is asked for an operation in place of the object's `require`.
    pub asks: Vec<FarEndAsk>,
    /// `without <name>, …`: the relations and the exclusions of the object that answer no at the row at the far end and at each hop, so
    /// what is kept from a caller there by one alone still bars them here.
    pub without: Vec<String>,
}

impl ViaComposition {
    /// Returns the permission the row at the far end is asked for `op` in place of the object's `require`, or `None` where it is asked the
    /// `require`.
    #[must_use]
    pub fn asked_for(&self, op: &str) -> Option<&str> {
        self.asks.iter().find(|ask| ask.op == op).map(|ask| ask.permission.as_str())
    }

    /// Returns the operation the composition is followed for in a rule for `op`.
    #[must_use]
    pub fn followed_in<'a>(&'a self, op: &'a str) -> &'a str {
        self.followed_for.as_deref().unwrap_or(op)
    }

    /// Whether some rule can follow the composition for `op`.
    #[must_use]
    pub fn may_follow_for(&self, op: &str) -> bool {
        self.followed_in(op) == op
    }
}

/// `<permission> for <operation>` in a composition's `asks`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FarEndAsk {
    pub permission: String,
    pub op: String,
}

/// `path <column> rows <column> less <n> along ( <expression> )` on `via composition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompPath {
    /// The column holding the path key for each operation; one entry with an empty operation serves every operation.
    pub cols: Vec<(String, String)>,
    /// `rows <column> less <n>`: how many rows the closure row says its path has. With another number the path is undecided.
    pub rows: Option<PathRows>,
    pub along: PermNode,
}

/// `rows <column> less <n>` in a composition's `path`: the path has as many rows as the closure row's column says, less `less`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathRows {
    pub col: String,
    pub less: u32,
}

impl CompPath {
    /// Returns the column that holds the path key when the composition is followed for `op`.
    #[must_use]
    pub fn col_for(&self, op: &str) -> Option<&str> {
        self.cols.iter().find(|(o, _)| o.is_empty() || o == op).map(|(_, col)| col.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaClosure {
    pub closure: String,
    pub ancestor_col: String,
    pub descendant_col: String,
    pub base: Option<String>,
    pub base_id: Option<String>,
    pub base_parent: Option<String>,
    pub col: String,
    pub claim: Option<String>,
    /// `from column <col>`: the row's column the closure compares `col` with, where a claim is compared otherwise.
    pub from_column: Option<String>,
    /// `strict`: beside `from column`, a node is neither beneath nor above itself.
    pub strict: bool,
    pub missing: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaGroup {
    pub closure: String,
    pub group_col: String,
    pub member_col: String,
    pub edge: String,
    pub edge_member: String,
    pub edge_group: String,
    pub col: String,
    pub materialized: bool,
    /// `from claim <key> [| <key>]`: the claims the group's members are matched by, each the identity claim of a subject the relation names.
    pub claims: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ViaObject {
    pub object: String,
    /// The borrowed permission's verb, empty where the borrow asks the object's admission instead.
    pub verb: String,
    pub col: String,
    pub op: Option<String>,
    /// `pinned`: the object's containment holds `col` equal to the caller's claim, so the borrow is asked once, at the claim.
    pub pinned: bool,
    /// `asked once at claim <key>`: a policy asks the borrow once a statement for the rows whose `col` holds the claim's value.
    pub asked_at: Option<String>,
    /// `asked together in setting <name>`: a policy asks the borrow once a statement for every row the setting `request.<name>` names.
    pub asked_in: Option<String>,
    /// `admits <op>`: the borrow asks whether the object's policies for the operation admit the row, its admit arms and its `require` included.
    pub admits: Option<String>,
    /// `with the marked`: the borrow asks the relations the object marks `never passed on` too, which answer no without it.
    pub with_the_marked: bool,
}

impl ViaObject {
    #[must_use]
    pub fn function_name(&self) -> String {
        let marked = if self.with_the_marked { "_with_the_marked" } else { "" };
        if let Some(op) = &self.admits {
            return format!("{}_admission_for_{op}{marked}", self.object);
        }
        match &self.op {
            Some(op) => format!("{}_can_{}_for_{op}{marked}", self.object, self.verb),
            None => format!("{}_can_{}{marked}", self.object, self.verb),
        }
    }

    /// The function that answers the borrow for every row the setting names, or `None` where the borrow isn't asked together.
    #[must_use]
    pub fn named_function_name(&self) -> Option<String> {
        self.asked_in.as_ref().map(|setting| format!("{}_named_in_{setting}", self.function_name()))
    }

    /// Renders how a policy asks the borrow once a statement, as a spec writes it, or `None` where it asks it of each row.
    #[must_use]
    pub fn asked(&self) -> Option<String> {
        match (&self.asked_at, &self.asked_in) {
            (Some(key), Some(name)) => Some(format!("asked once at claim {key} and together in setting {name}")),
            (Some(key), None) => Some(format!("asked once at claim {key}")),
            (None, Some(name)) => Some(format!("asked together in setting {name}")),
            (None, None) => None,
        }
    }

    /// Renders what the relation borrows as a spec writes it: `<object>-><verb>` or `<object> admits <op>`, and `with the marked`.
    #[must_use]
    pub fn borrowed(&self) -> String {
        let marked = if self.with_the_marked { " with the marked" } else { "" };
        match &self.admits {
            Some(op) => format!("{} admits {op}{marked}", self.object),
            None => format!("{}->{}{marked}", self.object, self.verb),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaGrant {
    pub table: String,
    pub record_col: String,
    pub kind_col: String,
    pub principal_col: String,
    pub access_col: String,
    pub discrim_col: Option<String>,
    pub discrim_val: Option<String>,
    pub group_kind_val: Option<String>,
    pub group_closure: Option<String>,
    pub group_group_col: Option<String>,
    pub group_member_col: Option<String>,
    pub group_edge: Option<String>,
    pub group_edge_member: Option<String>,
    pub group_edge_group: Option<String>,
    pub admits: Vec<GrantAdmits>,
    /// `role "<kind>" held <claim>`: a grant row of this kind admits each caller whose set claim lists its principal.
    pub role: Option<GrantRole>,
    /// `anyone "<kind>" [at <class>, …]`: a grant row of this kind, with no principal, admits every caller.
    pub anyone: Option<GrantAnyone>,
    /// Each `held "<kind>" by <claim> within <column> from claim <claim>`.
    pub held: Vec<GrantHeld>,
    pub tracked: bool,
    pub is_async: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantAdmits {
    pub access: String,
    pub also: Vec<String>,
}

/// A `via grant` relation's grants to a role: rows of `kind` whose principal is a role the caller holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantRole {
    /// The value of the grant table's kind column that marks a grant to a role.
    pub kind: String,
    /// The caller's claim that lists, as a JSON array, the roles the caller holds.
    pub claim: String,
}

/// A `via grant` relation's grants to anyone: rows of `kind` whose principal is null.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantAnyone {
    /// The value of the grant table's kind column that marks a grant to anyone.
    pub kind: String,
    /// The access classes at which such a grant admits every caller; empty for every class.
    pub at: Vec<String>,
}

/// A `via grant` relation's grants to whoever holds a word: rows of `kind` whose principal is null.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GrantHeld {
    /// The value of the grant table's kind column that marks such a grant, and the word the caller's claim must list.
    pub kind: String,
    /// The caller's claim that lists, as a JSON array, the words the caller holds.
    pub claim: String,
    /// The column of the object the grant is on that says where it is: the grant admits where it is null or is the caller's.
    pub within_col: String,
    /// The claim that says where the caller stands.
    pub within_claim: String,
}

impl ViaGrant {
    /// Whether a grant may name nobody by its principal: one to anyone, or to whoever holds a word.
    #[must_use]
    pub fn may_name_nobody(&self) -> bool {
        self.anyone.is_some() || !self.held.is_empty()
    }

    /// Whether a grant may go to other than a subject or a group: to a role, to anyone, or to whoever holds a word.
    #[must_use]
    pub fn goes_beyond_subjects(&self) -> bool {
        self.role.is_some() || self.may_name_nobody()
    }
}

impl GrantAnyone {
    /// Whether a grant to anyone is asked at the access class `access`.
    #[must_use]
    pub fn admits_at(&self, access: &str) -> bool {
        self.at.is_empty() || self.at.iter().any(|a| a == access)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgSrc {
    Claim(String),
    Col(String),
}

impl ArgSrc {
    #[must_use]
    pub fn claim(&self) -> &str {
        match self {
            ArgSrc::Claim(c) => c,
            ArgSrc::Col(_) => "",
        }
    }

    #[must_use]
    pub fn col(&self) -> &str {
        match self {
            ArgSrc::Col(c) => c,
            ArgSrc::Claim(_) => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViaMemberIn {
    pub level: String,
    pub principal: ArgSrc,
    pub scope: ArgSrc,
    pub reached_by: bool,
    pub reach_member: bool,
}

#[derive(Debug, Clone)]
pub struct Perm {
    pub verb: String,
    pub tree: PermNode,
    pub layers: Vec<String>,
    pub maps: Option<String>,
    pub guard: Option<Guard>,
    pub self_check: Option<String>,
    pub predicate_only: bool,
    /// `anywhere`: the predicate is asked of a row wherever the caller stands.
    pub anywhere: Option<Anywhere>,
    pub blind: bool,
    pub pos: Pos,
}

/// A predicate asked of its level's own row by the roles held there, without holding the row to the caller's place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anywhere {
    /// What a session means that carries no list in the role store's `within claim`.
    pub absent: Option<AbsentList>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbsentList {
    /// `absent refuses`: the predicate is false.
    Refuses,
    /// `absent counts`: nothing narrows the roles.
    Counts,
}

impl Perm {
    #[must_use]
    pub fn expr(&self) -> Vec<&Term> {
        self.tree.leaves()
    }

    #[must_use]
    pub fn layer_tag(&self) -> String {
        format!("@{}", self.layers.join(","))
    }

    #[must_use]
    pub fn maps(&self) -> &str {
        or_empty(self.maps.as_deref())
    }

    #[must_use]
    pub fn has_layer(&self, layer: &str) -> bool {
        self.layers.iter().any(|l| l == layer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermNode {
    Leaf(Term),
    Or(Vec<PermNode>),
    And(Vec<PermNode>),
    Not(Box<PermNode>),
}

impl PermNode {
    /// Renders the expression as it is written in a spec, bracketing a union inside `and` or `not`.
    #[must_use]
    pub fn display(&self) -> String {
        let operand = |n: &PermNode| if matches!(n, PermNode::Or(_)) { format!("({})", n.display()) } else { n.display() };
        match self {
            PermNode::Leaf(t) => t.display(),
            PermNode::Not(k) => format!("not {}", operand(k)),
            PermNode::And(kids) => kids.iter().map(operand).collect::<Vec<_>>().join(" and "),
            PermNode::Or(kids) => kids.iter().map(PermNode::display).collect::<Vec<_>>().join(" + "),
        }
    }

    #[must_use]
    pub fn op(&self) -> &'static str {
        match self {
            PermNode::Leaf(_) => "leaf",
            PermNode::Or(_) => "or",
            PermNode::And(_) => "and",
            PermNode::Not(_) => "not",
        }
    }

    #[must_use]
    pub fn leaves(&self) -> Vec<&Term> {
        let mut out = Vec::new();
        self.collect_leaves(&mut out);
        out
    }

    /// Returns every leaf term, and the leaves inside each `some`, `every` or `none` term's brackets after it.
    #[must_use]
    pub fn leaves_deep(&self) -> Vec<&Term> {
        let mut out = Vec::new();
        for t in self.leaves() {
            out.push(t);
            if let Some(body) = t.bracketed() {
                out.extend(body.leaves_deep());
            }
        }
        out
    }

    fn leaves_in_somes(&self) -> Vec<&Term> {
        let mut out = Vec::new();
        for t in self.leaves() {
            out.push(t);
            if let Some(scope) = t.some_scope() {
                out.extend(scope.body.leaves_in_somes());
            }
        }
        out
    }

    fn collect_leaves<'a>(&'a self, out: &mut Vec<&'a Term>) {
        match self {
            PermNode::Leaf(t) => out.push(t),
            PermNode::Or(kids) | PermNode::And(kids) => kids.iter().for_each(|k| k.collect_leaves(out)),
            PermNode::Not(k) => k.collect_leaves(out),
        }
    }

    #[must_use]
    pub fn kids(&self) -> Vec<&PermNode> {
        match self {
            PermNode::Leaf(_) => Vec::new(),
            PermNode::Or(kids) | PermNode::And(kids) => kids.iter().collect(),
            PermNode::Not(k) => vec![k.as_ref()],
        }
    }

    #[must_use]
    pub fn nil() -> PermNode {
        PermNode::Or(Vec::new())
    }

    #[must_use]
    pub fn is_nil(&self) -> bool {
        matches!(self, PermNode::Or(kids) if kids.is_empty())
    }

    #[must_use]
    pub fn term(&self) -> Option<&Term> {
        match self {
            PermNode::Leaf(t) => Some(t),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct External {
    pub name: String,
    pub arg_types: Vec<String>,
    /// `external predicate <name>(...) stable`: the adopter's function is `STABLE` or `IMMUTABLE`, which the SQL checks where it
    /// is applied, so a rule that calls it can go into a function of its own.
    pub stable: bool,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalArg {
    Col(String),
    Claim(String),
    Lit(String),
}

impl ExternalArg {
    #[must_use]
    pub fn col(&self) -> &str {
        match self {
            ExternalArg::Col(c) => c,
            _ => "",
        }
    }

    #[must_use]
    pub fn claim(&self) -> &str {
        match self {
            ExternalArg::Claim(c) => c,
            _ => "",
        }
    }

    #[must_use]
    pub fn lit(&self) -> &str {
        match self {
            ExternalArg::Lit(l) => l,
            _ => "",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Require {
    /// The permission the clause narrows, or the operation where `written` is set.
    pub verb: String,
    /// `require written <operation>`: asked of the row as the write leaves it, and not of the row it finds.
    pub written: bool,
    pub tree: PermNode,
    pub pos: Pos,
}

impl Require {
    #[must_use]
    pub fn expr(&self) -> Vec<&Term> {
        self.tree.leaves()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOp {
    Eq,
    Ne,
}

impl GuardOp {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            GuardOp::Eq => "=",
            GuardOp::Ne => "<>",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Guard {
    pub col: String,
    pub op: GuardOp,
    pub val: String,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Term {
    pub kind: TermKind,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermKind {
    /// A relation, or a grant relation's access class. `on` holds `on <column> or <key>` after a grant relation: the grants asked are those
    /// of the row the column names, and the row's own where it is null.
    Ref {
        ident: String,
        walk_verb: Option<String>,
        on: Option<(String, String)>,
    },
    Mode {
        col: String,
        val: String,
        scope: Option<String>,
    },
    Grant(String),
    Builtin(Builtin),
}

/// `@session(<relation> [as <subject> | <subject>])`: the relation the session holds, and the subjects whose calls it admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRel {
    pub rel: String,
    pub subjects: Vec<String>,
}

/// What `@required_at` asks of the row a hop names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequiredOf {
    /// The object's whole `require` for the operation.
    Operation(String),
    /// A permission of the object marked `@rls predicate`.
    Permission(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Builtin {
    Session(Option<SessionRel>),
    AppScope(Vec<String>),
    Kind(String),
    Claim {
        key: String,
        val: String,
    },
    SelfCol(String),
    Within {
        level: String,
        nullable: bool,
    },
    External {
        func: String,
        args: Vec<ExternalArg>,
    },
    Holds(String),
    /// `some <name> in <column> … ( <expression> )`.
    Some(Box<SomeScope>),
    /// `@element prefix "<text>"`: the element a `some` has bound starts with the text.
    ElementPrefix(String),
    /// `@element held <claim>`: the element a `some` has bound is one of the claim's JSON array.
    ElementHeld(String),
    /// `@clock(<column> reached)`: the row's instant is not in the future.
    Clock(String),
    /// `every <name> in <table>(<key column>) … ( <expression> )`, or `none …`.
    Declared(Box<DeclaredScope>),
    /// `@slot(<column>, "<value>")`: the declared row an `every` or `none` has bound holds the value.
    Slot {
        col: String,
        val: String,
    },
    /// `@slot(<column> held <claim>)`: the bound declared row's column is one of the claim's JSON array.
    SlotHeld {
        col: String,
        claim: String,
    },
    /// `@holds_at(<record column>, <element column> [slot <column>] [for <operation>])`: the element the bound declared row names holds at
    /// the row it names, with the composition the path is on taken as followed there.
    HoldsAt {
        record: String,
        element: String,
        slot: Option<String>,
        op: Option<String>,
    },
    /// `@holds_at(<record column>, <element column> [slot <column>] given <relation> [for <operation>])`: as [`Builtin::HoldsAt`], with
    /// the composition `<relation>` taken as followed at the row instead of the one the path is on.
    #[non_exhaustive]
    HoldsAtGiven {
        record: String,
        element: String,
        slot: Option<String>,
        given: String,
        op: Option<String>,
    },
    /// `@required_at(<record column> for <operation>)` and `@required_at(<record column>, <permission>)`: the row the bound declared row
    /// names passes the object's `require` for the operation, or the permission.
    #[non_exhaustive]
    RequiredAt {
        record: String,
        asked: RequiredOf,
    },
    /// `@gone(<relation>)`: the composition's table names, for this row, a row that isn't there.
    #[non_exhaustive]
    Gone {
        relation: String,
    },
    /// `@holds(<perm> every <column> at <level>)`: the permission is held at every value an array column names at a level.
    HoldsEvery {
        perm: String,
        col: String,
        level: String,
    },
    Row {
        col: String,
        val: String,
    },
    /// `@row(<column>, null)`: true of a row whose column is NULL.
    RowNull(String),
    /// `@kept(<column>, …)`: true of a written row whose columns hold what the stored row holds.
    Kept(Vec<String>),
    /// `@kept(all except <column>, …)`: true of a written row whose every other column holds what the stored row holds.
    KeptExcept(Vec<String>),
    /// `@listed(<projection>, <column>)`: true of a row whose column holds the key of a row the projection answers.
    Listed {
        projection: String,
        col: String,
    },
    /// `@claim("<key>", null)`: true of a request that carries no value for the claim.
    ClaimAbsent(String),
    /// `@within(<level> exact)`: true when the row's column at the level is not distinct from the request's claim.
    WithinExact(String),
    /// `@nearest(<lookup>, <column> from claim <key>)`: the row's column equals what a `nearest` lookup answers at the node the claim names.
    Nearest {
        lookup: String,
        col: String,
        claim: String,
    },
    /// `@row(<column> holds claim <key>)`: the row's array column has the claim among its elements.
    RowHolds {
        col: String,
        claim: String,
    },
    /// `@row(<column> contains claim <key>)`: the row's text or jsonb column has the claim's value somewhere in its text.
    RowContains {
        col: String,
        claim: String,
    },
    /// `@unexcluded(<exclusion>, "<why>")`: the alternative it stands in does not ask the exclusion, and why.
    Unexcluded {
        exclusion: String,
        why: String,
    },
    /// `@excluded(<exclusion>, <access>)`: an exclusion covering the row takes the access from the caller.
    /// With `, anyone`, from anybody at all, whoever asks.
    Excluded {
        exclusion: String,
        access: String,
        anyone: bool,
    },
    /// `@excluded(<exclusion>, <access>, except beneath)`: as `@excluded`, leaving out the exclusions kept beneath where
    /// the caller stands.
    ExcludedExceptBeneath {
        exclusion: String,
        access: String,
    },
    Other(String),
}

impl Builtin {
    /// Renders the builtin as it is written in a spec, with its arguments.
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Builtin::Session(Some(SessionRel { rel, subjects })) if subjects.is_empty() => format!("@session({rel})"),
            Builtin::Session(Some(SessionRel { rel, subjects })) => format!("@session({rel} as {})", subjects.join(" | ")),
            Builtin::AppScope(rels) if !rels.is_empty() => format!("@app_scope(exclude {})", rels.join(", ")),
            Builtin::Kind(v) => format!("@kind({})", quote(v)),
            Builtin::Claim { key, val } => format!("@claim({}, {})", quote(key), quote(val)),
            Builtin::SelfCol(c) => format!("@self({c})"),
            Builtin::Within { level, nullable: true } => format!("@within({level} nullable)"),
            Builtin::Within { level, nullable: false } => format!("@within({level})"),
            Builtin::Holds(p) => format!("@holds({p})"),
            Builtin::Some(scope) => {
                let prefix = scope.prefix.as_ref().map(|p| format!(" prefix {}", quote(p))).unwrap_or_default();
                let held = scope.held.as_ref().map(|h| format!(" held {h}")).unwrap_or_default();
                let clear = scope.clear_of.as_ref().map(|c| format!(" clear of {c}")).unwrap_or_default();
                format!("some {} in {}{prefix}{held}{clear} ({})", scope.var, scope.col, scope.body.display())
            }
            Builtin::ElementPrefix(p) => format!("@element prefix {}", quote(p)),
            Builtin::ElementHeld(claim) => format!("@element held {claim}"),
            Builtin::Clock(col) => format!("@clock({col} reached)"),
            Builtin::Declared(scope) => {
                let word = match scope.quantifier {
                    Quantifier::Every => "every",
                    Quantifier::None => "none",
                };
                let filter = scope.filter.as_ref().map(|(c, v)| format!(" where {c} = {}", quote(v))).unwrap_or_default();
                let counted = match scope.counted {
                    Counted::AnyNumber => "",
                    Counted::AtLeastOne => " nonempty",
                };
                let source = match &scope.source {
                    DeclaredSource::Table { table, key_col } => format!("{table}({key_col})"),
                    DeclaredSource::Setting(name) => format!("setting {name}"),
                };
                format!("{word} {} in {source}{filter}{counted} ({})", scope.var, scope.body.display())
            }
            Builtin::Slot { col, val } => format!("@slot({col}, {})", quote(val)),
            Builtin::SlotHeld { col, claim } => format!("@slot({col} held {claim})"),
            Builtin::HoldsAt { record, element, slot, op } => {
                let slot = slot.as_ref().map(|slot| format!(" slot {slot}")).unwrap_or_default();
                let op = op.as_ref().map(|op| format!(" for {op}")).unwrap_or_default();
                format!("@holds_at({record}, {element}{slot}{op})")
            }
            Builtin::HoldsAtGiven { record, element, slot, given, op } => {
                let slot = slot.as_ref().map(|slot| format!(" slot {slot}")).unwrap_or_default();
                let op = op.as_ref().map(|op| format!(" for {op}")).unwrap_or_default();
                format!("@holds_at({record}, {element}{slot} given {given}{op})")
            }
            Builtin::Gone { relation } => format!("@gone({relation})"),
            Builtin::RequiredAt { record, asked: RequiredOf::Operation(op) } => format!("@required_at({record} for {op})"),
            Builtin::RequiredAt { record, asked: RequiredOf::Permission(verb) } => format!("@required_at({record}, {verb})"),
            Builtin::HoldsEvery { perm, col, level } => format!("@holds({perm} every {col} at {level})"),
            Builtin::External { func, .. } => format!("@external({func})"),
            Builtin::Row { col, val } => format!("@row({col}, {})", quote(val)),
            Builtin::RowNull(col) => format!("@row({col}, null)"),
            Builtin::Kept(cols) => format!("@kept({})", cols.join(", ")),
            Builtin::KeptExcept(cols) => format!("@kept(all except {})", cols.join(", ")),
            Builtin::Listed { projection, col } => format!("@listed({projection}, {col})"),
            Builtin::RowHolds { col, claim } => format!("@row({col} holds claim {claim})"),
            Builtin::RowContains { col, claim } => format!("@row({col} contains claim {claim})"),
            Builtin::ClaimAbsent(key) => format!("@claim({}, null)", quote(key)),
            Builtin::WithinExact(level) => format!("@within({level} exact)"),
            Builtin::Nearest { lookup, col, claim } => format!("@nearest({lookup}, {col} from claim {claim})"),
            Builtin::Unexcluded { exclusion, why } => format!("@unexcluded({exclusion}, \"{why}\")"),
            Builtin::Excluded { exclusion, access, anyone } => format!("@excluded({exclusion}, {access}{})", if *anyone { ", anyone" } else { "" }),
            Builtin::ExcludedExceptBeneath { exclusion, access } => format!("@excluded({exclusion}, {access}, except beneath)"),
            Builtin::Session(None) | Builtin::AppScope(_) | Builtin::Other(_) => format!("@{}", self.name()),
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Builtin::Session(_) => "session",
            Builtin::AppScope(_) => "app_scope",
            Builtin::Kind(_) => "kind",
            Builtin::Claim { .. } | Builtin::ClaimAbsent(_) => "claim",
            Builtin::SelfCol(_) => "self",
            Builtin::Within { .. } | Builtin::WithinExact(_) => "within",
            Builtin::External { .. } => "external",
            Builtin::Holds(_) => "holds",
            Builtin::Some(_) => "some",
            Builtin::ElementPrefix(_) => "element",
            Builtin::ElementHeld(_) => "element_held",
            Builtin::Clock(_) => "clock",
            Builtin::Declared(_) => "declared",
            Builtin::Slot { .. } => "slot",
            Builtin::SlotHeld { .. } => "slot_held",
            Builtin::HoldsAt { .. } | Builtin::HoldsAtGiven { .. } => "holds_at",
            Builtin::RequiredAt { .. } => "required_at",
            Builtin::Gone { .. } => "gone",
            Builtin::HoldsEvery { .. } => "holds_every",
            Builtin::Row { .. } | Builtin::RowNull(_) => "row",
            Builtin::Kept(_) | Builtin::KeptExcept(_) => "kept",
            Builtin::Listed { .. } => "listed",
            Builtin::Nearest { .. } => "nearest",
            Builtin::Excluded { .. } | Builtin::ExcludedExceptBeneath { .. } => "excluded",
            Builtin::Unexcluded { .. } => "unexcluded",
            Builtin::RowHolds { .. } => "row_holds",
            Builtin::RowContains { .. } => "row_contains",
            Builtin::Other(name) => name,
        }
    }
}

impl Term {
    fn builtin_ref(&self) -> Option<&Builtin> {
        match &self.kind {
            TermKind::Builtin(b) => Some(b),
            _ => None,
        }
    }

    #[must_use]
    pub fn ident(&self) -> &str {
        match &self.kind {
            TermKind::Ref { ident, .. } => ident,
            _ => "",
        }
    }

    /// Returns the column and the key of `<grant relation> on <column> or <key>`.
    #[must_use]
    pub fn asked_on(&self) -> Option<(&str, &str)> {
        match &self.kind {
            TermKind::Ref { on: Some((column, key)), .. } => Some((column, key)),
            _ => None,
        }
    }

    #[must_use]
    pub fn walk_verb(&self) -> &str {
        match &self.kind {
            TermKind::Ref { walk_verb: Some(v), .. } => v,
            _ => "",
        }
    }

    pub fn builtin(&self) -> &str {
        self.builtin_ref().map_or("", Builtin::name)
    }

    #[must_use]
    pub fn session_rel(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Session(Some(r))) => &r.rel,
            _ => "",
        }
    }

    /// Returns the columns a `@kept` term holds to the stored row's, empty for any other term.
    #[must_use]
    pub fn kept_cols(&self) -> &[String] {
        match self.builtin_ref() {
            Some(Builtin::Kept(cols)) => cols,
            _ => &[],
        }
    }

    /// Returns the columns a `@kept(all except …)` term leaves free, empty for any other term.
    #[must_use]
    pub fn kept_except(&self) -> &[String] {
        match self.builtin_ref() {
            Some(Builtin::KeptExcept(cols)) => cols,
            _ => &[],
        }
    }

    /// Returns the projection a `@listed` term asks and the column it looks for, `None` for any other term.
    #[must_use]
    pub fn listed(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::Listed { projection, col }) => Some((projection, col)),
            _ => None,
        }
    }

    /// Returns the subjects `@session(<relation> as …)` names, empty when it names none.
    #[must_use]
    pub fn session_subjects(&self) -> &[String] {
        match self.builtin_ref() {
            Some(Builtin::Session(Some(r))) => &r.subjects,
            _ => &[],
        }
    }

    #[must_use]
    pub fn exclude_rels(&self) -> &[String] {
        match self.builtin_ref() {
            Some(Builtin::AppScope(rels)) => rels,
            _ => &[],
        }
    }

    #[must_use]
    pub fn mode_col(&self) -> Option<&str> {
        match &self.kind {
            TermKind::Mode { col, .. } => Some(col),
            _ => None,
        }
    }

    #[must_use]
    pub fn mode_val(&self) -> &str {
        match &self.kind {
            TermKind::Mode { val, .. } => val,
            _ => "",
        }
    }

    #[must_use]
    pub fn mode_scope(&self) -> &str {
        match &self.kind {
            TermKind::Mode { scope: Some(s), .. } => s,
            _ => "",
        }
    }

    #[must_use]
    pub fn grant_ref(&self) -> &str {
        match &self.kind {
            TermKind::Grant(g) => g,
            _ => "",
        }
    }

    #[must_use]
    pub fn kind_val(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Kind(v)) => v,
            _ => "",
        }
    }

    #[must_use]
    pub fn self_col(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::SelfCol(c)) => c,
            _ => "",
        }
    }

    #[must_use]
    pub fn claim_key(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Claim { key, .. } | Builtin::ClaimAbsent(key)) => key,
            _ => "",
        }
    }

    #[must_use]
    pub fn claim_val(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Claim { val, .. }) => val,
            _ => "",
        }
    }

    #[must_use]
    pub fn row_col(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Row { col, .. } | Builtin::RowNull(col) | Builtin::Clock(col)) => col,
            _ => "",
        }
    }

    #[must_use]
    pub fn row_val(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Row { val, .. }) => val,
            _ => "",
        }
    }

    #[must_use]
    pub fn within_level(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Within { level, .. } | Builtin::WithinExact(level)) => level,
            _ => "",
        }
    }

    /// Reports whether the term is `@within(<level> exact)`.
    #[must_use]
    pub fn within_exact(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::WithinExact(_)))
    }

    /// Reports whether the term is `@row(<column>, null)`.
    #[must_use]
    pub fn row_null(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::RowNull(_)))
    }

    /// Reports whether the term is `@claim("<key>", null)`.
    #[must_use]
    pub fn claim_absent(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::ClaimAbsent(_)))
    }

    #[must_use]
    pub fn within_nullable(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::Within { nullable: true, .. }))
    }

    #[must_use]
    pub fn holds_perm(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Holds(p)) => p,
            _ => "",
        }
    }

    /// Returns the scope of a `some` term.
    #[must_use]
    pub fn some_scope(&self) -> Option<&SomeScope> {
        match self.builtin_ref() {
            Some(Builtin::Some(scope)) => Some(scope),
            _ => None,
        }
    }

    /// Returns the scope of an `every` or `none` term.
    #[must_use]
    pub fn declared_scope(&self) -> Option<&DeclaredScope> {
        match self.builtin_ref() {
            Some(Builtin::Declared(scope)) => Some(scope),
            _ => None,
        }
    }

    /// Returns the column and value of `@slot(<column>, "<value>")`.
    #[must_use]
    pub fn slot_test(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::Slot { col, val }) => Some((col, val)),
            _ => None,
        }
    }

    /// Returns the column and claim of `@slot(<column> held <claim>)`.
    #[must_use]
    pub fn slot_held(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::SlotHeld { col, claim }) => Some((col, claim)),
            _ => None,
        }
    }

    /// Returns the record column, the element column and the operation of `@holds_at(…)`.
    #[must_use]
    pub fn holds_at(&self) -> Option<(&str, &str, Option<&str>)> {
        match self.builtin_ref() {
            Some(Builtin::HoldsAt { record, element, op, .. } | Builtin::HoldsAtGiven { record, element, op, .. }) => Some((record, element, op.as_deref())),
            _ => None,
        }
    }

    /// Returns the column of `@holds_at(… slot <column>)` that says which of the composition's slots a hop follows.
    #[must_use]
    pub fn holds_at_slot(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::HoldsAt { slot, .. } | Builtin::HoldsAtGiven { slot, .. }) => slot.as_deref(),
            _ => None,
        }
    }

    /// Returns the composition relation of `@holds_at(… given <relation>)` that a hop takes as followed at its row.
    #[must_use]
    pub fn holds_at_given(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::HoldsAtGiven { given, .. }) => Some(given),
            _ => None,
        }
    }

    /// Returns the record column of `@required_at(…)` and what it asks of the row.
    #[must_use]
    pub fn required_at(&self) -> Option<(&str, &RequiredOf)> {
        match self.builtin_ref() {
            Some(Builtin::RequiredAt { record, asked }) => Some((record, asked)),
            _ => None,
        }
    }

    /// Returns the composition relation of `@gone(<relation>)`.
    #[must_use]
    pub fn gone(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::Gone { relation }) => Some(relation),
            _ => None,
        }
    }

    /// Returns the expression in the brackets of a `some`, `every` or `none` term.
    #[must_use]
    pub fn bracketed(&self) -> Option<&PermNode> {
        self.some_scope().map(|s| &s.body).or_else(|| self.declared_scope().map(|d| &d.body))
    }

    /// Returns the column of `@clock(<column> reached)`.
    #[must_use]
    pub fn clock_col(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::Clock(col)) => Some(col),
            _ => None,
        }
    }

    /// Returns the text of `@element prefix "<text>"`.
    #[must_use]
    pub fn element_prefix(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::ElementPrefix(p)) => Some(p),
            _ => None,
        }
    }

    /// Returns the claim of `@element held <claim>`.
    #[must_use]
    pub fn element_held(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::ElementHeld(claim)) => Some(claim),
            _ => None,
        }
    }

    /// Returns the permission, array column and level of `@holds(<perm> every <column> at <level>)`.
    #[must_use]
    pub fn holds_every(&self) -> Option<(&str, &str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::HoldsEvery { perm, col, level }) => Some((perm, col, level)),
            _ => None,
        }
    }

    /// Returns the array column and the claim key of `@row(<column> holds claim <key>)`.
    #[must_use]
    pub fn row_holds(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::RowHolds { col, claim }) => Some((col, claim)),
            _ => None,
        }
    }

    /// Returns the column and the claim key of `@row(<column> contains claim <key>)`.
    #[must_use]
    pub fn row_contains(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::RowContains { col, claim }) => Some((col, claim)),
            _ => None,
        }
    }

    /// Returns the exclusion and the reason of an `@unexcluded` term.
    #[must_use]
    pub fn unexcluded(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::Unexcluded { exclusion, why }) => Some((exclusion, why)),
            _ => None,
        }
    }

    /// Reports whether an `@excluded` term asks of anybody rather than of the caller.
    #[must_use]
    pub fn excluded_for_anyone(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::Excluded { anyone: true, .. }))
    }

    /// Reports whether an `@excluded` term leaves out the exclusions kept beneath where the caller stands.
    #[must_use]
    pub fn excluded_except_beneath(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::ExcludedExceptBeneath { .. }))
    }

    /// Returns the exclusion and the access of an `@excluded` term.
    #[must_use]
    pub fn excluded(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::Excluded { exclusion, access, .. } | Builtin::ExcludedExceptBeneath { exclusion, access }) => Some((exclusion, access)),
            _ => None,
        }
    }

    /// Returns the lookup, the row column and the claim key of an `@nearest` term.
    #[must_use]
    pub fn nearest(&self) -> Option<(&str, &str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::Nearest { lookup, col, claim }) => Some((lookup, col, claim)),
            _ => None,
        }
    }

    #[must_use]
    pub fn external_fn(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::External { func, .. }) => func,
            _ => "",
        }
    }

    #[must_use]
    pub fn external_args(&self) -> &[ExternalArg] {
        match self.builtin_ref() {
            Some(Builtin::External { args, .. }) => args,
            _ => &[],
        }
    }

    /// Renders the term as it is written in a spec, with its arguments.
    #[must_use]
    pub fn display(&self) -> String {
        match &self.kind {
            TermKind::Grant(g) => format!("via grant {g}"),
            TermKind::Builtin(b) => b.display(),
            TermKind::Ref { ident, walk_verb: Some(v), .. } => format!("{ident}->{v}"),
            TermKind::Ref { ident, walk_verb: None, on: Some((column, key)) } => format!("{ident} on {column} or {key}"),
            TermKind::Ref { ident, walk_verb: None, on: None } => ident.clone(),
            TermKind::Mode { col, val, scope: None } => format!("mode {col} = {}", quote(val)),
            TermKind::Mode { col, val, scope: Some(s) } => format!("mode {col} = {} for {s}", quote(val)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Admit {
    pub ops: Vec<String>,
    pub tree: PermNode,
    /// `at <level>`: the level the arm's own terms bind, whose containment the arm drops.
    pub at: Option<String>,
    pub pos: Pos,
}

impl Admit {
    #[must_use]
    pub fn perm(&self, op: &str) -> Perm {
        Perm {
            verb: "admit".to_string(),
            tree: self.tree.clone(),
            layers: vec!["rls".to_string()],
            maps: Some(op.to_string()),
            guard: None,
            self_check: None,
            predicate_only: false,
            anywhere: None,
            blind: false,
            pos: self.pos,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PermissionExport {
    pub verb: String,
    pub name: String,
    pub params: Vec<ExportParameter>,
    pub pos: Pos,
}

/// A `marker` on a level's object: rows beneath a marked row are written only by a session whose claim equals the marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub col: String,
    pub claim: String,
    pub ops: Vec<String>,
    /// `through [nearest] closure <table>`: which marked rows above the row's own container confine too.
    pub closure: Option<MarkerClosure>,
    pub pos: Pos,
}

/// The closure a `marker` reads above a row's own container, and which of the marked containers there confine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerClosure {
    /// `through closure <table>`: every marked container above confines.
    Every(String),
    /// `through nearest closure <table>`: the nearest container at or above that carries any of its object's nearest markers decides, and those above it don't confine.
    Nearest(String),
}

impl MarkerClosure {
    /// The closure's table.
    #[must_use]
    pub fn table(&self) -> &str {
        match self {
            Self::Every(table) | Self::Nearest(table) => table,
        }
    }
}

/// `lend markers for <operations> to <permission> [at <level>]`: a row passes its containers' markers for the operations where a predicate-only
/// permission holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MarkerLend {
    /// The operations the markers are lent for.
    pub ops: Vec<String>,
    /// The object's own predicate-only permission that passes the markers.
    pub verb: String,
    /// `at <level>`: the level the permission's own terms bind, whose containment it drops here.
    pub at: Option<String>,
    pub pos: Pos,
}

/// A `beneath` clause: an object scoped only above a level whose rows still name one of the level's containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beneath {
    pub level: String,
    pub pos: Pos,
}

/// A value a `projection` takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenValue {
    pub name: String,
    pub ty: String,
}

impl GivenValue {
    /// Returns the name of the function's parameter that carries the value.
    #[must_use]
    pub fn parameter(&self) -> String {
        format!("p_{}", self.name)
    }
}

/// `through <composition> …`: a projection's rows, taken in order before any far row is judged, and kept where the caller is shown one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Through {
    pub relation: String,
    pub taken: Taken,
}

impl Through {
    /// Returns the name of the function that takes the window of a projection called `name` in the reverse order.
    #[must_use]
    pub fn backwards(&self, name: &str) -> String {
        format!("{name}_back")
    }
}

/// Which of a `through` projection's rows are looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Taken {
    /// `window by <column> <type> [descending], …`: a number of rows the caller gives, from a place in the order or from its start.
    Window { by: Vec<WindowColumn> },
    /// `sample <rows>`: the first rows by the object's key.
    Sample { rows: u32 },
}

/// A column a window's rows are ordered by.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WindowColumn {
    pub column: String,
    pub ty: String,
    pub descending: bool,
}

impl WindowColumn {
    /// Returns the name of the parameter that says where in the column's order a window begins.
    #[must_use]
    pub fn parameter(&self) -> String {
        format!("p_from_{}", self.column)
    }
}

/// How a row must match the values a `projection` takes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Matching {
    /// `<column> = <value>`.
    Equals { col: String, value: String },
    /// `<column> >= <value>`, and `>`, `<=` and `<`: the column stands on that side of the value.
    Compares { col: String, by: Comparison, value: String },
    /// `<column> holds <value>`: the array column has the value among its elements.
    Holds { col: String, value: String },
    /// `<predicate>(<column or value>, …)`: a declared `external predicate` of the row's columns and the values.
    External { func: String, args: Vec<String> },
    /// `<column> starts <value> in <language>`: the `tsvector` column has words that begin with the value's.
    Starts { col: String, value: String, language: TextLanguage },
    /// `<column> near <value>`: the text column has words close to the value, by the trigrams they share.
    Near { col: String, value: String },
    /// `(<test> or <test> …)`: at least one of the tests holds.
    Any(Vec<Matching>),
    /// `through <composition> …`: the row counts where the caller is shown a row its chain reaches.
    Through(Through),
}

impl Matching {
    /// Returns the single tests this one is made of: those of an `or`, or itself.
    #[must_use]
    pub fn tests(&self) -> &[Self] {
        match self {
            Self::Any(tests) => tests,
            _ => std::slice::from_ref(self),
        }
    }
}

/// The side of a value that a column must stand on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    /// `>=`.
    AtLeast,
    /// `>`.
    MoreThan,
    /// `<=`.
    AtMost,
    /// `<`.
    LessThan,
}

impl Comparison {
    /// Returns the sign, the same in a spec and in SQL.
    #[must_use]
    pub const fn sign(self) -> &'static str {
        match self {
            Self::AtLeast => ">=",
            Self::MoreThan => ">",
            Self::AtMost => "<=",
            Self::LessThan => "<",
        }
    }
}

/// The text search configuration a `starts` test reads the value in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TextLanguage {
    /// A value the projection takes.
    Given(String),
    /// A configuration the spec names.
    Named(String),
}

/// A `projection`: named columns of the rows an expression admits, read without the object's own permission.
#[derive(Debug, Clone)]
pub struct Projection {
    pub name: String,
    pub columns: Vec<ExportParameter>,
    /// `given (<value> <type>, …)`: the values the function takes.
    pub given: Vec<GivenValue>,
    /// `where … and …`: how a row must match them, beside the rule that admits it.
    pub matching: Vec<Matching>,
    pub unexcluded: Vec<Unexcluded>,
    /// `keeps one plan`: the connection plans the function's query once, for every caller.
    pub one_plan: bool,
    pub tree: PermNode,
    pub pos: Pos,
}

impl Projection {
    /// Returns the composition the projection's rows are kept through, `None` where it answers every row its rule admits.
    #[must_use]
    pub fn through(&self) -> Option<&Through> {
        self.matching.iter().find_map(|m| if let Matching::Through(through) = m { Some(through) } else { None })
    }

    /// Returns the names of the functions the projection makes.
    #[must_use]
    pub fn functions(&self) -> Vec<String> {
        let back = self.through().filter(|t| matches!(t.taken, Taken::Window { .. })).map(|t| t.backwards(&self.name));
        std::iter::once(self.name.clone()).chain(back).collect()
    }

    /// Returns the projection's expression as the select arm it is compiled as.
    #[must_use]
    pub fn admit(&self) -> Admit {
        Admit { ops: vec!["select".to_string()], tree: self.tree.clone(), at: None, pos: self.pos }
    }
}

/// An `elements` line: an immutable function of an array column's elements, for a generated column to be worked out by.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ElementsFn {
    pub name: String,
    pub col: String,
    /// `prefix "<text>"`: the elements it looks at.
    pub prefix: String,
    /// `except …`: the elements among them it passes over.
    pub except: Vec<ElementsExcept>,
    pub answer: ElementsAnswer,
    pub pos: Pos,
}

/// Which elements an `elements` line passes over.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElementsExcept {
    /// `"<text>"`: that element.
    Element(String),
    /// `prefix "<text>"`: every element that starts with the text.
    Prefix(String),
}

impl ElementsExcept {
    /// Returns the text as the spec writes it.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Element(text) | Self::Prefix(text) => text,
        }
    }
}

/// What an `elements` line answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElementsAnswer {
    /// `joined`: the elements, each once in byte order, with a space between.
    Joined,
    /// `any`: whether there is one.
    Any,
}

/// A `check`: whether the caller passes a predicate-only permission on one row, named by its key.
#[derive(Debug, Clone)]
pub struct PointCheck {
    /// The predicate-only permission it answers.
    pub verb: String,
    /// `for <op>`: the operation the permission is answered for, as a borrow's `for` chooses it.
    pub op: Option<String>,
    pub name: String,
    /// The arguments as written; a valid check takes exactly one, the object's key.
    pub params: Vec<ExportParameter>,
    pub pos: Pos,
}

/// A `nearest` lookup: the value a column holds on the nearest row at or above a node of a closure.
#[derive(Debug, Clone)]
pub struct Nearest {
    pub name: String,
    pub value_col: String,
    pub ty: String,
    pub closure: String,
    pub node_col: String,
    /// `where <column> = "<value>"`: only rows whose column holds the value are counted.
    pub filter: Option<(String, String)>,
    pub pos: Pos,
}

/// What a `probe` answers about the rows that match its parameters inside the caller's containment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProbeAnswer {
    /// Whether any row matches.
    #[default]
    Exists,
    /// How many rows match.
    Count,
    /// The key of a matching row, the least when several match.
    Key,
}

/// A `probe`: a question about rows inside the caller's containment that the caller may be unable to read.
#[derive(Debug, Clone)]
pub struct Probe {
    pub name: String,
    pub params: Vec<ExportParameter>,
    pub answer: ProbeAnswer,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct ExportParameter {
    pub column: String,
    pub ty: String,
    pub name: Option<String>,
}

impl ExportParameter {
    #[must_use]
    pub fn name(&self) -> String {
        self.name.clone().unwrap_or_else(|| format!("p_{}", self.column))
    }
}

#[derive(Debug, Clone)]
pub struct Procedures {
    pub emit_site: String,
    pub entries: Vec<ProcEntry>,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct ProcEntry {
    pub proc_: String,
    pub perm: String,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct Ungoverned {
    pub emit_site: String,
    pub entries: Vec<UngovEntry>,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct UngovEntry {
    pub proc_: String,
    pub reason: String,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct FieldScopes {
    pub site: String,
    pub entries: Vec<FieldScopeEntry>,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct FieldScopeEntry {
    pub field: String,
    pub scope: String,
    pub pos: Pos,
}
