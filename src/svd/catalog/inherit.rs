use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};

use super::{Node, number};

// Index declarations, not expanded subtrees. Inherited children retain their
// declaration scope, so their own unqualified references still resolve there.
type Id = *const Node;

#[derive(Clone, Copy)]
struct Target<'a> {
    node: &'a Node,
    // Some(0) is still a scalar instance, not the array template.
    displacement: Option<u64>,
}

impl<'a> Target<'a> {
    fn declaration(node: &'a Node) -> Self {
        Self {
            node,
            displacement: None,
        }
    }
}

fn location(tag: &str) -> &'static str {
    match tag {
        "peripheral" => "baseAddress",
        "field" => "bitOffset",
        _ => "addressOffset",
    }
}

#[derive(Default)]
struct Resolver<'a> {
    scope: HashMap<Id, Id>,
    named: HashMap<(Id, &'a str), Vec<&'a Node>>,
    enums: HashMap<&'a str, Vec<&'a Node>>,
    owners: HashMap<Id, &'a Node>,
    arrays: HashMap<Id, Vec<(&'a str, &'a str, &'a Node)>>,
    bases: HashMap<Id, Option<Target<'a>>>,
    warnings: BTreeMap<String, usize>,
    resolving: HashSet<Id>,
    work: usize,
    bytes: usize,
    nodes: usize,
}

fn entity(tag: &str) -> bool {
    matches!(
        tag,
        "peripheral" | "cluster" | "register" | "field" | "enumeratedValues"
    )
}

// A supplied collection replaces that entire inherited collection. Cluster
// members are one sequence even though XML uses two different element names.
fn group<'a>(parent: &str, tag: &'a str) -> &'a str {
    if parent == "cluster" && matches!(tag, "register" | "cluster") {
        "cluster/register members"
    } else {
        tag
    }
}

fn normalize_register(n: &mut Node, warnings: &mut BTreeMap<String, usize>) -> Result<()> {
    if n.children.iter().any(|c| c.tag == "field") {
        ensure!(
            n.one("fields")?.is_none(),
            "mixed direct and grouped register fields"
        );
        let fields = n.children.extract_if(.., |c| c.tag == "field").collect();
        n.children.push(Node {
            tag: "fields".into(),
            derived_from: None,
            text: String::new(),
            children: fields,
        });
        super::warn(warnings, "register_fields_ungrouped");
    }
    if let Some(range) = n.one("range")? {
        ensure!(
            n.one("writeConstraint")?.is_none(),
            "conflicting register write constraints"
        );
        range.accepts(&["minimum", "maximum"])?;
        let low = number(range.required("minimum")?)?;
        let high = number(range.required("maximum")?)?;
        ensure!(low <= high, "reversed register write constraint range");
        let index = n.children.iter().position(|c| c.tag == "range").unwrap();
        let range = n.children.swap_remove(index);
        n.children.push(Node {
            tag: "writeConstraint".into(),
            derived_from: None,
            text: String::new(),
            children: vec![range],
        });
        super::warn(warnings, "register_range_ungrouped");
    }
    // No field bit range exists to which a register-level enum could apply.
    // Only discard label metadata, not arbitrary malformed subtrees.
    for group in n.children.iter().filter(|c| c.tag == "enumeratedValues") {
        group.accepts(&["name", "usage", "headerEnumName", "enumeratedValue"])?;
        for child in &group.children {
            if child.tag == "enumeratedValue" {
                child.accepts(&["name", "description", "value", "isDefault"])?;
                ensure!(
                    child.children.iter().all(|c| c.children.is_empty()),
                    "unexpected nested enum metadata"
                );
            } else {
                ensure!(child.children.is_empty(), "unexpected nested enum metadata");
            }
        }
        super::warn(warnings, "enum_outside_field");
    }
    n.children.retain(|c| c.tag != "enumeratedValues");
    Ok(())
}

fn normalize(n: &mut Node, warnings: &mut BTreeMap<String, usize>) -> Result<()> {
    if n.tag == "register" {
        normalize_register(n, warnings)?;
    }
    if n.tag == "field" {
        let bounds = match (n.get("bitRange")?, n.number("lsb")?, n.number("msb")?) {
            (None, None, None) => None,
            (None, Some(low), Some(high)) => Some((low, high)),
            (Some(range), None, None) => {
                let (high, low) = range
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.split_once(':'))
                    .context("expected bitRange [msb:lsb]")?;
                Some((number(low)?, number(high)?))
            }
            _ => bail!("incomplete or conflicting field position"),
        };
        if let Some((low, high)) = bounds {
            ensure!(
                n.one("bitOffset")?.is_none() && n.one("bitWidth")?.is_none(),
                "conflicting field position"
            );
            let width = high
                .checked_sub(low)
                .and_then(|w| w.checked_add(1))
                .context("invalid field bounds")?;
            n.children
                .retain(|c| !matches!(c.tag.as_str(), "bitRange" | "lsb" | "msb"));
            for (tag, value) in [("bitOffset", low), ("bitWidth", width)] {
                n.children.push(Node {
                    tag: tag.into(),
                    derived_from: None,
                    text: value.to_string(),
                    children: Vec::new(),
                });
            }
        }
    }
    for child in &mut n.children {
        normalize(child, warnings)?;
    }
    Ok(())
}

impl<'a> Resolver<'a> {
    fn spend(&mut self, work: usize) -> Result<()> {
        self.work = self
            .work
            .checked_sub(work)
            .context("excessive SVD inheritance expansion")?;
        Ok(())
    }

    fn index(&mut self, n: &'a Node, parent: Id) -> Result<()> {
        let owner = if entity(&n.tag) {
            self.scope.insert(n, parent);
            self.owners.insert(n, n);
            if let Some(name) = n.get("name")? {
                self.named.entry((parent, name)).or_default().push(n);
                if let Some((prefix, suffix)) = name.split_once("%s") {
                    self.arrays
                        .entry(parent)
                        .or_default()
                        .push((prefix, suffix, n));
                }
                if n.tag == "enumeratedValues" {
                    self.enums.entry(name).or_default().push(n);
                }
            } else {
                ensure!(n.tag == "enumeratedValues", "missing name in <{}>", n.tag);
            }
            n as Id
        } else {
            parent
        };
        for child in &n.children {
            self.index(child, owner)?;
        }
        Ok(())
    }

    fn dimension(
        &mut self,
        mut node: &'a Node,
        tag: &str,
        depth: usize,
    ) -> Result<Option<&'a str>> {
        for _ in 0..64 {
            self.spend(node.children.len() + 1)?;
            if let Some(value) = node.get(tag)? {
                return Ok(Some(value));
            }
            let Some(base) = self.base(node, depth + 1)? else {
                return Ok(None);
            };
            if base.displacement.is_some() {
                return Ok(None);
            }
            node = base.node;
        }
        bail!("cyclic or excessive dimension inheritance")
    }

    fn child(
        &mut self,
        mut scope: Id,
        name: &str,
        kind: Option<&str>,
        depth: usize,
    ) -> Result<Option<Target<'a>>> {
        for _ in 0..64 {
            self.spend(1)?;
            let mut found = None;
            if let Some(nodes) = self.named.get(&(scope, name)) {
                let mut matches = nodes
                    .iter()
                    .copied()
                    .filter(|n| kind.is_none_or(|k| n.tag == k));
                let first = matches.next();
                ensure!(
                    matches.next().is_none(),
                    "ambiguous derivedFrom path component {name}"
                );
                found = first.map(Target::declaration);
            }
            if !name.contains("%s") {
                let count = self.arrays.get(&scope).map_or(0, Vec::len);
                self.spend(count)?;
                for i in 0..count {
                    let (prefix, suffix, node) = self.arrays[&scope][i];
                    if kind.is_some_and(|k| node.tag != k) {
                        continue;
                    }
                    let Some(label) = name
                        .strip_prefix(prefix)
                        .and_then(|s| s.strip_suffix(suffix))
                    else {
                        continue;
                    };
                    if label.is_empty() {
                        continue;
                    }
                    let Some(dim) = self.dimension(node, "dim", depth)? else {
                        continue;
                    };
                    let index = self.dimension(node, "dimIndex", depth)?;
                    self.spend(index.map_or(0, str::len))?;
                    let Some(position) = super::expand::member_index(number(dim)?, index, label)?
                    else {
                        continue;
                    };
                    let stride = number(
                        self.dimension(node, "dimIncrement", depth)?
                            .context("missing dimIncrement")?,
                    )?;
                    let delta = position
                        .checked_mul(stride)
                        .context("inherited member stride overflow")?;
                    ensure!(found.is_none(), "ambiguous derivedFrom array member {name}");
                    found = Some(Target {
                        node,
                        displacement: Some(delta),
                    });
                }
            }
            if found.is_some() {
                return Ok(found);
            }
            let Some(owner) = self.owners.get(&scope).copied() else {
                break;
            };
            let collection = match owner.tag.as_str() {
                "peripheral" => "registers",
                "cluster" => "cluster/register members",
                "register" => "fields",
                "field" => "enumeratedValues",
                _ => break,
            };
            self.spend(owner.children.len())?;
            if owner
                .children
                .iter()
                .any(|c| group(&owner.tag, &c.tag) == collection)
            {
                break;
            }
            let Some(base) = self.base(owner, depth + 1)? else {
                break;
            };
            scope = base.node;
        }
        Ok(None)
    }

    fn base(&mut self, n: &'a Node, depth: usize) -> Result<Option<Target<'a>>> {
        let Some(reference) = n.derived_from.as_deref() else {
            return Ok(None);
        };
        if let Some(&base) = self.bases.get(&(n as Id)) {
            return Ok(base);
        }
        ensure!(
            depth < 64 && self.resolving.insert(n),
            "cyclic or excessive derivedFrom at {reference}"
        );
        ensure!(
            n.tag != "enumeratedValues" || n.children.is_empty(),
            "derived enumeratedValues cannot override the referenced enumeration"
        );
        ensure!(
            !reference.split('.').any(str::is_empty),
            "empty component in derivedFrom {reference}"
        );
        let mut parts = reference.split('.').peekable();
        let local = !reference.contains('.');
        let mut scope = if local {
            self.scope[&(n as Id)]
        } else {
            std::ptr::null()
        };
        let mut target = None;
        let is_enum = n.tag == "enumeratedValues";
        // An unqualified enum name must identify one declaration throughout
        // the description, even if one of several matches is in this field.
        if !is_enum || !local {
            while let Some(part) = parts.next() {
                target = self.child(
                    scope,
                    part,
                    parts.peek().is_none().then_some(n.tag.as_str()),
                    depth,
                )?;
                let Some(next) = target else { break };
                scope = next.node;
            }
        }
        // Unlike other SVD references, enum set names may also be qualified
        // with just enough trailing path components to identify a unique set.
        if target.is_none() && is_enum {
            let last = reference.rsplit('.').next().unwrap();
            if let Some(candidates) = self.enums.get(last) {
                let cost = candidates
                    .len()
                    .saturating_mul(reference.split('.').count());
                self.work = self
                    .work
                    .checked_sub(cost)
                    .context("excessive SVD enum lookup")?;
                for &candidate in candidates {
                    let mut ancestor = Some(candidate);
                    let mut matched = true;
                    for component in reference.rsplit('.') {
                        let Some(a) = ancestor else {
                            matched = false;
                            break;
                        };
                        if a.get("name")? != Some(component) {
                            matched = false;
                            break;
                        }
                        ancestor = self.owners.get(&self.scope[&(a as Id)]).copied();
                    }
                    if matched {
                        if target.is_some() {
                            super::warn(&mut self.warnings, "enum_reference_ambiguous");
                            self.bases.insert(n, None);
                            self.resolving.remove(&(n as Id));
                            return Ok(None);
                        }
                        target = Some(Target::declaration(candidate));
                    }
                }
            }
        }
        if target.is_none() {
            ensure!(is_enum, "unresolved {} derivedFrom {reference}", n.tag);
            super::warn(&mut self.warnings, "enum_reference_missing");
        }
        self.bases.insert(n, target);
        self.resolving.remove(&(n as Id));
        Ok(target)
    }

    fn render(&mut self, n: &'a Node, depth: usize) -> Result<Node> {
        ensure!(depth < 64, "cyclic or excessive inherited SVD nesting");
        self.nodes = self
            .nodes
            .checked_sub(1)
            .context("excessive inherited SVD node count")?;
        self.bytes = self
            .bytes
            .checked_sub(n.text.len() + n.tag.len())
            .context("excessive inherited SVD text")?;
        let mut children = Vec::new();
        if n.derived_from.is_none() {
            for child in &n.children {
                children.push(self.render(child, depth + 1)?);
            }
        } else {
            let mut seen = HashSet::new();
            let mut overridden = HashSet::new();
            let mut current = Some(n);
            let mut shift = 0u64;
            let position = location(&n.tag);
            while let Some(node) = current {
                ensure!(
                    seen.len() < 64 && seen.insert(node as Id),
                    "cyclic or excessive {} derivedFrom",
                    n.tag
                );
                ensure!(
                    node.text.trim().is_empty(),
                    "unexpected text in derived <{}>",
                    n.tag
                );
                self.spend(node.children.len() + 1)?;
                for child in &node.children {
                    if !overridden.contains(group(&node.tag, &child.tag)) {
                        let mut rendered = self.render(child, depth + 1)?;
                        if shift != 0 && child.tag == position {
                            rendered.text = number(rendered.text.trim())?
                                .checked_add(shift)
                                .context("inherited member offset overflow")?
                                .to_string();
                        }
                        children.push(rendered);
                    }
                }
                overridden.extend(node.children.iter().map(|c| group(&node.tag, &c.tag)));
                let base = self.base(node, 0)?;
                if let Some(delta) = base.and_then(|target| target.displacement) {
                    overridden.extend([
                        "dim",
                        "dimIncrement",
                        "dimIndex",
                        "dimName",
                        "dimArrayIndex",
                    ]);
                    if !overridden.contains(position) {
                        shift = shift
                            .checked_add(delta)
                            .context("inherited member offset overflow")?;
                    }
                }
                current = base.map(|target| target.node);
            }
        }
        Ok(Node {
            tag: n.tag.clone(),
            text: n.text.clone(),
            derived_from: None,
            children,
        })
    }
}

pub(super) fn resolve(mut root: Node, warnings: &mut BTreeMap<String, usize>) -> Result<Node> {
    normalize(&mut root, warnings)?;
    let mut resolver = Resolver {
        work: 8_000_000,
        nodes: 1_000_000,
        bytes: 128 << 20,
        ..Resolver::default()
    };
    resolver.index(&root, std::ptr::null())?;
    let tree = resolver.render(&root, 0)?;
    for (code, count) in resolver.warnings {
        *warnings.entry(code).or_default() += count;
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::super::Catalog;
    use serde_json::json;

    #[test]
    fn collection_override_replaces_instead_of_extending() {
        let xml = r#"<device><size>16</size><peripherals>
          <peripheral><name>P</name><baseAddress>0</baseAddress><registers>
          <register><name>R</name><addressOffset>0</addressOffset><fields>
          <field><name>A</name><bitOffset>0</bitOffset></field></fields></register>
          </registers></peripheral>
          <peripheral derivedFrom="P"><name>Q</name><baseAddress>16</baseAddress><registers>
          <register derivedFrom="P.R"><name>S</name><addressOffset>4</addressOffset><fields>
          <field><name>B</name><bitOffset>3</bitOffset></field></fields></register>
          </registers></peripheral></peripherals></device>"#;
        let catalog = Catalog::parse(xml.as_bytes()).unwrap();
        let row = catalog.interpret(Some(20), 16, "write", Some(8), None, "");
        assert_eq!(row["alias"], "Q.S");
        assert_eq!(row["fields"], json!(["B[3]=1"]));
        assert!(catalog.interpret(Some(16), 16, "read", None, None, "")["alias"].is_null());
    }

    #[test]
    fn concrete_members_inherit_scalar_positions_before_overrides() {
        let xml = r#"<device><size>16</size><peripherals>
          <peripheral><name>Q</name><baseAddress>64</baseAddress><registers>
          <register derivedFrom="P.PinBlue"><name>SCALAR</name></register>
          <register derivedFrom="P.PinRed"><dim>2</dim><dimIncrement>2</dimIncrement>
          <name>Other%s</name><addressOffset>12</addressOffset></register>
          <register><name>FLAGS</name><addressOffset>0</addressOffset><fields>
          <field derivedFrom="P.PinBlue.F2"><name>LAST</name></field>
          </fields></register>
          </registers></peripheral>
          <peripheral><name>P</name><baseAddress>0</baseAddress><registers>
          <register derivedFrom="Source"><dim>2</dim><dimIncrement>4</dimIncrement>
          <dimIndex>Red,Blue</dimIndex><name>Pin%s</name><addressOffset>2</addressOffset></register>
          <register><name>Source</name><addressOffset>24</addressOffset><fields>
          <field><dim>2</dim><dimIncrement>3</dimIncrement><dimIndex>1-2</dimIndex>
          <name>F%s</name><bitOffset>2</bitOffset></field>
          </fields></register></registers></peripheral></peripherals></device>"#;
        let catalog = Catalog::parse(xml.as_bytes()).unwrap();
        for (addr, name) in [(70, "Q.SCALAR"), (76, "Q.Other0"), (78, "Q.Other1")] {
            let row = catalog.interpret(Some(addr), 16, "write", Some(32), None, "");
            assert_eq!(row["alias"], name);
            assert_eq!(row["fields"], json!(["F1[2]=0", "F2[5]=1"]));
        }
        let row = catalog.interpret(Some(64), 16, "write", Some(32), None, "");
        assert_eq!(row["fields"], json!(["LAST[5]=1"]));

        for invalid in [
            xml.replace("P.PinBlue", "P.PinGreen"),
            xml.replace("Red,Blue", "Blue,Blue"),
            xml.replace("<name>Source</name>", "<name>PinBlue</name>")
                .replace("derivedFrom=\"Source\"", "derivedFrom=\"PinBlue\""),
        ] {
            assert!(Catalog::parse(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn direct_fields_replace_inherited_fields_before_lookup() {
        let xml = r#"<device><size>8</size><peripherals><peripheral><name>P</name>
          <baseAddress>0</baseAddress><registers><register><name>R</name><addressOffset>1</addressOffset>
          <fields><field><name>A</name><bitOffset>0</bitOffset></field></fields></register>
          <register derivedFrom="R"><name>S</name><addressOffset>2</addressOffset>
          <field><name>B</name><bitRange>[3:2]</bitRange></field>
          <range><minimum>0</minimum><maximum>15</maximum></range></register>
          </registers></peripheral></peripherals></device>"#;
        let catalog = Catalog::parse(xml.as_bytes()).unwrap();
        let row = catalog.interpret(Some(2), 8, "write", Some(12), None, "");
        assert_eq!(row["fields"], json!(["B[3:2]=3"]));
        assert!(catalog.warnings.contains_key("register_fields_ungrouped"));
        assert!(catalog.warnings.contains_key("register_range_ungrouped"));
        let mixed = xml.replace("<field><name>B", "<fields/><field><name>B");
        assert!(Catalog::parse(mixed.as_bytes()).is_err());
    }

    #[test]
    fn optional_enum_failures_preserve_hardware_without_guessing_labels() {
        let xml = r#"<device><size>8</size><peripherals><peripheral><name>P</name>
          <baseAddress>64</baseAddress><registers><register><name>R</name><addressOffset>2</addressOffset>
          <enumeratedValues derivedFrom="R"/><fields>
          <field><name>A</name><bitOffset>0</bitOffset><enumeratedValues><name>State</name>
          <enumeratedValue><name>ON</name><value>1</value></enumeratedValue></enumeratedValues></field>
          <field><name>B</name><bitOffset>1</bitOffset><enumeratedValues><name>State</name>
          <enumeratedValue><name>OFF</name><value>1</value></enumeratedValue></enumeratedValues></field>
          <field><name>C</name><bitOffset>2</bitOffset><enumeratedValues derivedFrom="State"/></field>
          <field><name>D</name><bitOffset>3</bitOffset><enumeratedValues derivedFrom="Z.State"/></field>
          <field><name>E</name><bitOffset>4</bitOffset><enumeratedValues derivedFrom="B.State"/></field>
          </fields></register></registers></peripheral></peripherals></device>"#;
        let catalog = Catalog::parse(xml.as_bytes()).unwrap();
        let row = catalog.interpret(Some(66), 8, "write", Some(31), None, "");
        assert_eq!(row["alias"], "P.R");
        assert_eq!(
            row["fields"],
            json!([
                "A[0]=1 (ON)",
                "B[1]=1 (OFF)",
                "C[2]=1",
                "D[3]=1",
                "E[4]=1 (OFF)"
            ])
        );
        for code in [
            "enum_outside_field",
            "enum_reference_missing",
            "enum_reference_ambiguous",
        ] {
            assert!(catalog.warnings.contains_key(code));
        }
    }

    #[test]
    fn qualified_forward_reference_to_inherited_register_and_enum() {
        let xml = r#"<device><size>16</size><peripherals>
          <peripheral><name>USER</name><baseAddress>64</baseAddress><registers>
          <register derivedFrom="COPY.R"><name>ALIAS</name><addressOffset>6</addressOffset></register>
          </registers></peripheral>
          <peripheral derivedFrom="BASE"><name>COPY</name><baseAddress>32</baseAddress></peripheral>
          <peripheral><name>BASE</name><baseAddress>0</baseAddress><registers>
          <register><name>R</name><addressOffset>2</addressOffset><fields>
          <field><name>A</name><bitOffset>0</bitOffset><enumeratedValues><name>Flags</name>
          <enumeratedValue><name>ON</name><value>1</value></enumeratedValue></enumeratedValues></field>
          <field><name>B</name><bitOffset>1</bitOffset><enumeratedValues derivedFrom="A.Flags"/></field>
          </fields></register></registers></peripheral></peripherals></device>"#;
        let catalog = Catalog::parse(xml.as_bytes()).unwrap();
        for (addr, alias) in [(2, "BASE.R"), (34, "COPY.R"), (70, "USER.ALIAS")] {
            let row = catalog.interpret(Some(addr), 16, "write", Some(3), None, "");
            assert_eq!(row["alias"], alias);
            assert_eq!(row["fields"], json!(["A[0]=1 (ON)", "B[1]=1 (ON)"]));
        }
        let cycle = xml.replace("derivedFrom=\"COPY.R\"", "derivedFrom=\"USER.ALIAS\"");
        assert!(Catalog::parse(cycle.as_bytes()).is_err());
    }
}
