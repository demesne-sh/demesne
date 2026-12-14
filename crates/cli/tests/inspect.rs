use demesne_cli::{Files, inspect, run_pure};
use demesne_gocompat::json::{self, Value};

struct Sources(Vec<(String, String)>);

impl Files for Sources {
    fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        self.0.iter().find(|(p, _)| p == path).map(|(_, s)| s.as_bytes().to_vec()).ok_or_else(|| format!("missing {path}"))
    }
}

#[test]
fn inspection_preserves_boolean_structure_and_the_source_file() {
    let source = include_str!("../../../examples/canonical/boolean.demesne").replace("viewer and member and not banned", "(viewer + member) and not banned");
    let at = source.find("object resource").expect("object");
    let files = Sources(vec![("core.demesne".into(), source[..at].into()), ("objects.demesne".into(), source[at..].into())]);
    let paths: Vec<String> = files.0.iter().map(|(p, _)| p.clone()).collect();
    let output = inspect(&files, &paths).expect("inspect");
    assert_eq!(output, inspect(&files, &paths).expect("inspect again"));
    let value = json::parse(&output).expect("JSON");
    let object = &value.get("objects").and_then(Value::as_array).expect("objects")[0];
    assert_eq!(object.get("source").and_then(|s| s.get("file")).and_then(Value::as_str), Some("objects.demesne"));
    let permission = &object.get("permissions").and_then(Value::as_array).expect("permissions")[0];
    let tree = permission.get("expression").expect("tree");
    assert_eq!(tree.get("op").and_then(Value::as_str), Some("and"));
    let children = tree.get("children").and_then(Value::as_array).expect("children");
    assert_eq!(children.len(), 2, "{tree:?}");
    assert_eq!(children[0].get("op").and_then(Value::as_str), Some("or"));
    assert_eq!(children[0].get("children").and_then(Value::as_array).expect("OR terms").len(), 2);
    assert_eq!(children[1].get("op").and_then(Value::as_str), Some("not"));
    assert!(output.contains("banned"), "{output}");
}

#[test]
fn inspect_is_a_pure_command_and_refuses_invalid_specs_and_formats() {
    let files = Sources(vec![("a.demesne".into(), include_str!("../../../examples/canonical/boolean.demesne").into())]);
    for (args, success) in [
        (vec!["inspect", "a.demesne"], true),
        (vec!["inspect", "a.demesne", "--format", "json"], true),
        (vec!["inspect", "a.demesne", "--format", "yaml"], false),
        (vec!["inspect", "missing.demesne"], false),
        (vec!["inspect"], false),
    ] {
        let args: Vec<String> = args.into_iter().map(String::from).collect();
        let result = run_pure(&args, &files).expect("pure");
        assert_eq!(result.code == 0, success, "{args:?}: {result:?}");
    }
    let invalid = Sources(vec![("a.demesne".into(), "object {".into())]);
    inspect(&invalid, &["a.demesne".into()]).expect_err("invalid spec");
}
