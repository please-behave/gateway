use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::Path,
};

use serde_json::{Map, Value, json};

const ANNOTATIONS: [&str; 7] = [
    "title",
    "description",
    "default",
    "examples",
    "$comment",
    "$defs",
    "$id",
];
const SUBSCHEMAS: [&str; 9] = [
    "$ref",
    "items",
    "additionalProperties",
    "propertyNames",
    "not",
    "if",
    "then",
    "else",
    "contains",
];
const ALTERNATIVES: [&str; 3] = ["allOf", "anyOf", "oneOf"];
const SETS: [&str; 2] = ["enum", "required"];
/// Keywords of which one reads its sibling, so that they must not move into one object.
const COUPLED: [(&str, &str); 2] = [
    ("properties", "additionalProperties"),
    ("additionalProperties", "properties"),
];

pub(crate) struct Schemas(BTreeMap<String, Value>);

impl Schemas {
    pub(crate) fn read(directory: &Path) -> Self {
        Self(
            fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.to_string_lossy().ends_with(".schema.json"))
                .map(|path| {
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    let schema = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                    (name, schema)
                })
                .collect(),
        )
    }

    fn node<'a>(&'a self, document: &'a str, schema: &'a Value) -> Node<'a> {
        Node {
            schemas: self,
            document,
            schema,
        }
    }
}

#[derive(Clone, Copy)]
struct Node<'a> {
    schemas: &'a Schemas,
    document: &'a str,
    schema: &'a Value,
}

type Keywords<'a> = BTreeMap<&'a str, Node<'a>>;

impl<'a> Node<'a> {
    fn child(self, schema: &'a Value) -> Self {
        Self { schema, ..self }
    }

    fn target(self, reference: &'a str) -> Self {
        let (file, pointer) = reference.split_once('#').unwrap_or((reference, ""));
        let document = if file.is_empty() { self.document } else { file };
        let schema = self
            .schemas
            .0
            .get(document)
            .and_then(|root| root.pointer(pointer))
            .unwrap_or_else(|| panic!("{}: cannot resolve {reference}", self.document));
        self.schemas.node(document, schema)
    }

    /// The validation keywords of this schema, with those of a referenced schema beside them
    /// unless that would change their meaning. Then the reference stays a keyword of its own.
    fn keywords(self) -> Option<Keywords<'a>> {
        let object = self.schema.as_object()?;
        let mut keywords: Keywords<'a> = object
            .iter()
            .filter(|(key, _)| !ANNOTATIONS.contains(&key.as_str()) && *key != "$ref")
            .map(|(key, value)| (key.as_str(), self.child(value)))
            .collect();
        if let Some(reference) = object.get("$ref") {
            let target = self.target(reference.as_str().unwrap());
            let referenced = target.keywords()?;
            let separate = referenced.iter().any(|(key, value)| {
                keywords
                    .get(key)
                    .is_some_and(|own| own.schema != value.schema)
            }) || COUPLED
                .iter()
                .any(|(own, other)| keywords.contains_key(own) && referenced.contains_key(other));
            if separate {
                keywords.insert("$ref", target);
            } else {
                keywords.extend(referenced);
            }
        }
        Some(keywords)
    }

    /// The schema with every reference replaced by what it names, so that definition names
    /// do not count and a change behind a reference shows.
    fn resolved(self, open: &mut Vec<*const Value>) -> Value {
        if open.contains(&std::ptr::from_ref(self.schema)) {
            return json!("recursion");
        }
        open.push(std::ptr::from_ref(self.schema));
        let value = if let Some(keywords) = self.keywords() {
            Value::Object(
                keywords
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value.resolved_keyword(key, open)))
                    .collect::<Map<_, _>>(),
            )
        } else {
            self.schema.clone()
        };
        open.pop();
        value
    }

    fn resolved_keyword(self, keyword: &str, open: &mut Vec<*const Value>) -> Value {
        match (keyword, self.schema) {
            ("properties", Value::Object(properties)) => properties
                .iter()
                .map(|(name, schema)| (name.clone(), self.child(schema).resolved(open)))
                .collect::<Map<_, _>>()
                .into(),
            (_, Value::Array(items)) if ALTERNATIVES.contains(&keyword) => items
                .iter()
                .map(|schema| self.child(schema).resolved(open))
                .collect(),
            (_, Value::Object(_)) if SUBSCHEMAS.contains(&keyword) => self.resolved(open),
            _ => self.schema.clone(),
        }
    }
}

pub(crate) struct Difference {
    pub(crate) schema: String,
    pub(crate) location: String,
    pub(crate) gateway: Option<String>,
    pub(crate) ledger: Option<String>,
}

impl fmt::Display for Difference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {}: gateway {}, ledger {}",
            self.schema,
            self.location,
            self.gateway.as_deref().unwrap_or("absent"),
            self.ledger.as_deref().unwrap_or("absent"),
        )
    }
}

struct Comparison {
    schema: String,
    open: BTreeSet<(*const Value, *const Value)>,
    differences: Vec<Difference>,
}

impl Comparison {
    fn report(&mut self, location: String, gateway: Option<Value>, ledger: Option<Value>) {
        self.differences.push(Difference {
            schema: self.schema.clone(),
            location,
            gateway: gateway.map(|value| value.to_string()),
            ledger: ledger.map(|value| value.to_string()),
        });
    }

    fn schemas(&mut self, location: &str, gateway: Node<'_>, ledger: Node<'_>) {
        let pair = (
            std::ptr::from_ref(gateway.schema),
            std::ptr::from_ref(ledger.schema),
        );
        if !self.open.insert(pair) {
            return;
        }
        if let (Some(mut ours), Some(mut theirs)) = (gateway.keywords(), ledger.keywords()) {
            let keywords: BTreeSet<&str> = ours.keys().chain(theirs.keys()).copied().collect();
            for keyword in keywords {
                let location = format!("{location}/{keyword}");
                self.keyword(
                    location,
                    keyword,
                    ours.remove(keyword),
                    theirs.remove(keyword),
                );
            }
        } else if gateway.schema != ledger.schema {
            self.report(
                location.to_owned(),
                Some(gateway.schema.clone()),
                Some(ledger.schema.clone()),
            );
        }
        self.open.remove(&pair);
    }

    fn keyword(
        &mut self,
        location: String,
        keyword: &str,
        gateway: Option<Node<'_>>,
        ledger: Option<Node<'_>>,
    ) {
        if let (Some(ours), Some(theirs)) = (gateway, ledger) {
            match (ours.schema, theirs.schema) {
                (Value::Object(a), Value::Object(b)) if keyword == "properties" => {
                    let names: BTreeSet<_> = a.keys().chain(b.keys()).collect();
                    for name in names {
                        let location = format!("{location}/{name}");
                        match (a.get(name), b.get(name)) {
                            (Some(a), Some(b)) => {
                                self.schemas(&location, ours.child(a), theirs.child(b));
                            }
                            (a, b) => self.report(
                                location,
                                a.map(|a| ours.child(a).resolved(&mut Vec::new())),
                                b.map(|b| theirs.child(b).resolved(&mut Vec::new())),
                            ),
                        }
                    }
                    return;
                }
                (Value::Object(_), Value::Object(_)) if SUBSCHEMAS.contains(&keyword) => {
                    return self.schemas(&location, ours, theirs);
                }
                (Value::Array(a), Value::Array(b))
                    if ALTERNATIVES.contains(&keyword) && a.len() == b.len() =>
                {
                    for (index, (a, b)) in a.iter().zip(b).enumerate() {
                        let location = format!("{location}/{index}");
                        self.schemas(&location, ours.child(a), theirs.child(b));
                    }
                    return;
                }
                (Value::Array(a), Value::Array(b)) if SETS.contains(&keyword) => {
                    for value in a.iter().filter(|value| !b.contains(value)) {
                        self.report(element(&location, value), Some(value.clone()), None);
                    }
                    for value in b.iter().filter(|value| !a.contains(value)) {
                        self.report(element(&location, value), None, Some(value.clone()));
                    }
                    return;
                }
                (a, b) if a == b => return,
                _ => {}
            }
        }
        let resolved = |node: Node<'_>| node.resolved_keyword(keyword, &mut Vec::new());
        self.report(location, gateway.map(resolved), ledger.map(resolved));
    }
}

fn element(location: &str, value: &Value) -> String {
    let name = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    format!("{location}/{name}")
}

/// Differences of every gateway schema to the ledger schema of the same name. The gateway
/// accepts an attestation as the bare document that the ledger receives inside its envelope.
pub(crate) fn compare(mut gateway: Schemas, ledger: &Schemas) -> Vec<Difference> {
    wrap(&mut gateway, "attestation.schema.json", "attestation");
    let mut differences = Vec::new();
    for (name, schema) in &gateway.0 {
        let theirs = ledger
            .0
            .get(name)
            .unwrap_or_else(|| panic!("the ledger has no ingest schema {name}"));
        let mut comparison = Comparison {
            schema: name.trim_end_matches(".schema.json").to_owned(),
            open: BTreeSet::new(),
            differences: Vec::new(),
        };
        comparison.schemas("", gateway.node(name, schema), ledger.node(name, theirs));
        differences.append(&mut comparison.differences);
    }
    differences
}

fn wrap(schemas: &mut Schemas, name: &str, property: &str) {
    let mut document = schemas.0.remove(name).unwrap();
    let fields = document.as_object_mut().unwrap();
    let (dialect, definitions) = (fields.remove("$schema"), fields.remove("$defs"));
    let envelope = json!({
        "$schema": dialect,
        "$defs": definitions,
        "type": "object",
        "additionalProperties": false,
        "required": [property],
        "properties": { property: document },
    });
    schemas.0.insert(name.to_owned(), envelope);
}
