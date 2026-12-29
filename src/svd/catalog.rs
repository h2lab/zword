use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use quick_xml::{Reader, events::Event};
use serde_json::{Value, json};

// A depth bound also bounds recursive drop of the temporary XML tree. All addresses
// are byte addresses; all span ends below are exclusive.
struct Node {
    tag: String,
    derived_from: Option<String>,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::from_reader(bytes);
        reader.config_mut().expand_empty_elements = true;
        let mut stack = Vec::<Self>::new();
        let mut root = None;
        loop {
            match reader.read_event()? {
                Event::Start(start) => {
                    ensure!(stack.len() < 64, "excessive SVD nesting");
                    let tag = std::str::from_utf8(start.name().as_ref())?.to_owned();
                    let mut derived_from = None;
                    for attr in start.attributes() {
                        let attr = attr?;
                        let key = std::str::from_utf8(attr.key.as_ref())?;
                        if tag == "field" && key == "derivedFrom" {
                            derived_from = Some(
                                quick_xml::escape::unescape(std::str::from_utf8(
                                    attr.value.as_ref(),
                                )?)?
                                .into_owned(),
                            );
                        } else {
                            ensure!(
                                tag == "device"
                                    && matches!(
                                        key,
                                        "schemaVersion"
                                            | "xmlns:xsi"
                                            | "xsi:noNamespaceSchemaLocation"
                                    ),
                                "unsupported SVD <{tag}> attribute {key}"
                            );
                        }
                    }
                    stack.push(Node {
                        tag,
                        derived_from,
                        text: String::new(),
                        children: Vec::new(),
                    });
                }
                Event::End(_) => {
                    let node = stack.pop().context("unmatched SVD end tag")?;
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else {
                        ensure!(root.replace(node).is_none(), "multiple SVD roots");
                    }
                }
                Event::Text(text) => {
                    let s = std::str::from_utf8(text.as_ref())?;
                    if let Some(n) = stack.last_mut() {
                        n.text.push_str(s);
                    } else {
                        ensure!(s.trim().is_empty(), "text outside SVD root");
                    }
                }
                Event::CData(text) => stack
                    .last_mut()
                    .context("CDATA outside SVD root")?
                    .text
                    .push_str(std::str::from_utf8(text.as_ref())?),
                Event::GeneralRef(reference) => {
                    let entity = format!("&{};", std::str::from_utf8(reference.as_ref())?);
                    stack
                        .last_mut()
                        .context("reference outside SVD root")?
                        .text
                        .push_str(&quick_xml::escape::unescape(&entity)?);
                }
                Event::Decl(_) | Event::Comment(_) => (),
                Event::Eof => break,
                _ => bail!("unsupported SVD XML construct"),
            }
        }
        ensure!(stack.is_empty(), "unterminated SVD element");
        root.context("missing SVD root")
    }

    fn accepts(&self, names: &[&str]) -> Result<()> {
        ensure!(
            self.text.trim().is_empty(),
            "unexpected text in <{}>",
            self.tag
        );
        for child in &self.children {
            ensure!(
                names.contains(&child.tag.as_str()),
                "unsupported <{}> in <{}>",
                child.tag,
                self.tag
            );
        }
        Ok(())
    }

    fn one(&self, tag: &str) -> Result<Option<&Node>> {
        let mut it = self.children.iter().filter(|n| n.tag == tag);
        let first = it.next();
        ensure!(it.next().is_none(), "duplicate <{tag}> in <{}>", self.tag);
        Ok(first)
    }

    fn get(&self, tag: &str) -> Result<Option<&str>> {
        self.one(tag)?
            .map(|n| {
                ensure!(
                    n.children.is_empty() && !n.text.trim().is_empty(),
                    "expected text in <{tag}>"
                );
                Ok(n.text.trim())
            })
            .transpose()
    }

    fn required(&self, tag: &str) -> Result<&str> {
        self.get(tag)?
            .with_context(|| format!("missing <{tag}> in <{}>", self.tag))
    }

    fn number(&self, tag: &str) -> Result<Option<u64>> {
        self.get(tag)?
            .map(number)
            .transpose()
            .with_context(|| format!("invalid <{tag}>"))
    }
}

fn number(text: &str) -> Result<u64> {
    let (digits, radix) =
        if let Some(s) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (s, 16)
        } else if let Some(s) = text
            .strip_prefix("0b")
            .or_else(|| text.strip_prefix("0B"))
            .or_else(|| text.strip_prefix('#'))
        {
            (s, 2)
        } else {
            (text, 10)
        };
    ensure!(
        !digits.is_empty() && digits.bytes().all(|b| (b as char).is_digit(radix)),
        "invalid unsigned integer {text}"
    );
    Ok(u64::from_str_radix(digits, radix)?)
}

#[derive(Clone, Copy)]
struct Access {
    read: bool,
    write: bool,
}

impl Access {
    fn at(self, node: &Node) -> Result<Self> {
        Ok(match node.get("access")? {
            None => self,
            Some("read-only") => Self {
                read: true,
                write: false,
            },
            Some("write-only" | "writeOnce") => Self {
                read: false,
                write: true,
            },
            Some("read-write" | "read-writeOnce") => Self {
                read: true,
                write: true,
            },
            Some(access) => bail!("unknown SVD access {access}"),
        })
    }
}

struct Field {
    name: String,
    start: u32,
    width: u32,
    access: Access,
    write_labels: BTreeMap<u64, BTreeSet<String>>,
}

fn span(start: u32, width: u32) -> String {
    if width == 1 {
        format!("[{start}]")
    } else {
        format!("[{}:{start}]", start + (width - 1))
    }
}

type FieldKey<'a> = (&'a str, &'a str, &'a str);
type FieldIndex<'a> = BTreeMap<FieldKey<'a>, &'a Node>;

impl Field {
    fn parse<'a>(
        key: FieldKey<'a>,
        index: &FieldIndex<'a>,
        bits: u32,
        mut access: Access,
    ) -> Result<Self> {
        let name = key.2.to_owned();
        let mut current = key;
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        loop {
            ensure!(
                visited.insert(current),
                "cyclic field derivedFrom at {}.{}.{}",
                current.0,
                current.1,
                current.2
            );
            let n = *index.get(&current).with_context(|| {
                format!(
                    "unresolved field derivedFrom {}.{}.{}",
                    current.0, current.1, current.2
                )
            })?;
            chain.push(n);
            let Some(reference) = n.derived_from.as_deref() else {
                break;
            };
            let mut parts = reference.split('.');
            current = match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(f), None, None, None) => (current.0, current.1, f),
                (Some(p), Some(r), Some(f), None) => (p, r, f),
                _ => bail!("unsupported field derivedFrom {reference}"),
            };
        }
        let bounds = |low: u64, high: u64| -> Result<(u64, u64)> {
            ensure!(high >= low, "invalid bit range for {name}");
            Ok((
                low,
                (high - low)
                    .checked_add(1)
                    .context("field width overflow")?,
            ))
        };
        let mut position: Option<(u64, u64)> = None;
        let mut enums = None;
        for n in chain.into_iter().rev() {
            n.accepts(&[
                "name",
                "description",
                "bitOffset",
                "bitWidth",
                "lsb",
                "msb",
                "bitRange",
                "access",
                "enumeratedValues",
                "modifiedWriteValues",
                "readAction",
                "writeConstraint",
            ])?;
            access = access.at(n)?;
            if n.children.iter().any(|g| g.tag == "enumeratedValues") {
                enums = Some(n);
            }
            position = match (
                n.number("bitOffset")?,
                n.number("bitWidth")?,
                n.number("lsb")?,
                n.number("msb")?,
                n.get("bitRange")?,
            ) {
                (None, None, None, None, None) => position,
                (Some(start), width, None, None, None) => {
                    Some((start, width.or(position.map(|(_, w)| w)).unwrap_or(1)))
                }
                (None, Some(width), None, None, None) => Some((
                    position.context("bitWidth without inherited bitOffset")?.0,
                    width,
                )),
                (None, None, Some(low), Some(high), None) => Some(bounds(low, high)?),
                (None, None, None, None, Some(range)) => {
                    let (high, low) = range
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .and_then(|s| s.split_once(':'))
                        .context("expected bitRange [msb:lsb]")?;
                    Some(bounds(number(low)?, number(high)?)?)
                }
                _ => bail!("incomplete or conflicting field position for {name}"),
            };
        }
        let (start, width) = position.context("missing field position")?;
        ensure!(
            start < u64::from(bits) && width > 0 && width <= u64::from(bits) - start,
            "field {name} extends outside register"
        );
        let mut write_labels = BTreeMap::<_, BTreeSet<_>>::new();
        for group in enums
            .into_iter()
            .flat_map(|n| &n.children)
            .filter(|g| g.tag == "enumeratedValues")
        {
            group.accepts(&["name", "usage", "headerEnumName", "enumeratedValue"])?;
            let write = match group.get("usage")? {
                None | Some("read-write" | "write") => true,
                Some("read") => false,
                Some(other) => bail!("unknown enumeratedValues usage {other}"),
            };
            for item in group.children.iter().filter(|c| c.tag == "enumeratedValue") {
                item.accepts(&["name", "description", "value", "isDefault"])?;
                let label = item.required("name")?;
                match item.get("isDefault")? {
                    Some("true" | "1") => {
                        ensure!(
                            item.get("value")?.is_none(),
                            "default enum with explicit value"
                        );
                        continue;
                    }
                    None | Some("false" | "0") => (),
                    Some(other) => bail!("invalid enum isDefault {other}"),
                }
                let text = item.required("value")?;
                let pattern = text
                    .strip_prefix('#')
                    .or_else(|| text.strip_prefix("0b"))
                    .or_else(|| text.strip_prefix("0B"));
                if let Some(p) = pattern.filter(|p| p.contains(['x', 'X'])) {
                    ensure!(
                        p.len() <= width as usize
                            && p.bytes().all(|b| matches!(b, b'0' | b'1' | b'x' | b'X')),
                        "invalid wildcard enum {text}"
                    );
                    continue; // Only exact, direction-compatible values are evidence for labels.
                }
                let v = number(text)?;
                ensure!(
                    width == 64 || v < 1u64 << width,
                    "enum {label} exceeds field width"
                );
                if write {
                    write_labels.entry(v).or_default().insert(label.to_owned());
                }
            }
        }
        Ok(Self {
            name,
            start: start as u32,
            width: width as u32,
            access,
            write_labels,
        })
    }
}

struct Register {
    name: String,
    bits: u32,
    access: Access,
    fields: Vec<Field>,
}

pub struct Catalog {
    registers: BTreeMap<u64, Vec<Register>>,
    ranges: Vec<(u64, u64)>,
}

fn size(n: &Node, inherited: Option<u32>) -> Result<Option<u32>> {
    match n.number("size")? {
        None => Ok(inherited),
        Some(v) => {
            ensure!(
                v > 0 && v <= 64 && v % 8 == 0,
                "unsupported register size {v}: expected 8..64 bits in whole bytes"
            );
            Ok(Some(v as u32))
        }
    }
}

impl Catalog {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let root = Node::parse(bytes)?;
        ensure!(root.tag == "device", "expected <device> root");
        root.accepts(&[
            "vendor",
            "vendorID",
            "name",
            "series",
            "version",
            "description",
            "licenseText",
            "cpu",
            "headerSystemFilename",
            "headerDefinitionsPrefix",
            "addressUnitBits",
            "width",
            "size",
            "access",
            "resetValue",
            "resetMask",
            "peripherals",
        ])?;
        ensure!(
            root.number("addressUnitBits")?.unwrap_or(8) == 8,
            "only byte-addressed SVDs supported"
        );
        let default_size = size(&root, None)?;
        let access = Access {
            read: true,
            write: true,
        }
        .at(&root)?;
        let ps = root.one("peripherals")?.context("missing peripherals")?;
        ps.accepts(&["peripheral"])?;
        // References may point forward and across registers. Index before interpreting
        // any layout; ambiguous paths must never be resolved by declaration order.
        let mut field_index = FieldIndex::new();
        for peripheral in &ps.children {
            let port = peripheral.required("name")?;
            if let Some(regs) = peripheral.one("registers")? {
                for reg in regs.children.iter().filter(|c| c.tag == "register") {
                    let register = reg.required("name")?;
                    if let Some(fields) = reg.one("fields")? {
                        for field in &fields.children {
                            let name = field.required("name")?;
                            ensure!(
                                field_index.insert((port, register, name), field).is_none(),
                                "ambiguous field derivedFrom path {port}.{register}.{name}"
                            );
                        }
                    }
                }
            }
        }
        let mut registers = BTreeMap::<_, Vec<Register>>::new();
        let mut ranges = Vec::new();
        let mut names = BTreeSet::new();
        for p in &ps.children {
            p.accepts(&[
                "name",
                "version",
                "description",
                "alternatePeripheral",
                "groupName",
                "headerStructName",
                "baseAddress",
                "size",
                "access",
                "resetValue",
                "resetMask",
                "addressBlock",
                "interrupt",
                "registers",
            ])?;
            let port = p.required("name")?;
            ensure!(names.insert(port), "duplicate peripheral {port}");
            let base = number(p.required("baseAddress")?)?;
            let mut end = base;
            for block in p.children.iter().filter(|c| c.tag == "addressBlock") {
                block.accepts(&["offset", "size", "usage", "protection"])?;
                let offset = number(block.required("offset")?)?;
                let length = number(block.required("size")?)?;
                ensure!(length != 0, "empty addressBlock in {port}");
                end = end.max(
                    base.checked_add(offset)
                        .and_then(|b| b.checked_add(length))
                        .context("addressBlock overflow")?,
                );
            }
            let default_size = size(p, default_size)?;
            let access = access.at(p)?;
            if let Some(regs) = p.one("registers")? {
                regs.accepts(&["register"])?;
                let mut reg_names = BTreeSet::new();
                for reg in &regs.children {
                    reg.accepts(&[
                        "name",
                        "displayName",
                        "description",
                        "alternateGroup",
                        "alternateRegister",
                        "addressOffset",
                        "size",
                        "access",
                        "resetValue",
                        "resetMask",
                        "dataType",
                        "fields",
                        "modifiedWriteValues",
                        "readAction",
                        "writeConstraint",
                    ])?;
                    let name = reg.required("name")?;
                    ensure!(reg_names.insert(name), "duplicate register {port}.{name}");
                    let bits = size(reg, default_size)?
                        .with_context(|| format!("missing size for {port}.{name}"))?;
                    let addr = base
                        .checked_add(number(reg.required("addressOffset")?)?)
                        .context("register address overflow")?;
                    end = end.max(
                        addr.checked_add(u64::from(bits / 8))
                            .context("register span overflow")?,
                    );
                    let access = access.at(reg)?;
                    let mut fields = Vec::new();
                    if let Some(fs) = reg.one("fields")? {
                        fs.accepts(&["field"])?;
                        for f in &fs.children {
                            fields.push(
                                Field::parse(
                                    (port, name, f.required("name")?),
                                    &field_index,
                                    bits,
                                    access,
                                )
                                .with_context(|| format!("fields of {port}.{name}"))?,
                            );
                        }
                    }
                    registers.entry(addr).or_default().push(Register {
                        name: format!("{port}.{name}"),
                        bits,
                        access,
                        fields,
                    });
                }
            }
            if end > base {
                ranges.push((base, end));
            }
        }
        for regs in registers.values_mut() {
            regs.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(Self { registers, ranges })
    }

    pub fn is_peripheral_word(&self, address: u64) -> bool {
        self.ranges
            .iter()
            .any(|&(start, end)| start <= address.saturating_add(3) && address < end)
    }

    pub fn interpret(
        &self,
        address: Option<u64>,
        width_bits: u32,
        direction: &str,
        value: Option<u64>,
        slice: Option<(u32, u32)>,
        digest: &str,
    ) -> Value {
        let regs = address
            .and_then(|a| self.registers.get(&a))
            .map_or(&[][..], Vec::as_slice);
        let mut winner = None;
        let status = if address.is_none() {
            "unknown_target"
        } else if regs.is_empty() {
            "unmapped_address"
        } else if width_bits == 0 {
            "unknown_width"
        } else if !matches!(direction, "read" | "write") {
            "unknown_direction"
        } else {
            let mut status = "width_mismatch";
            for r in regs.iter().filter(|r| r.bits == width_bits) {
                if if direction == "write" {
                    r.access.write
                } else {
                    r.access.read
                } {
                    if winner.replace(r).is_some() {
                        winner = None;
                        status = "ambiguous";
                        break;
                    }
                    status = "resolved";
                } else if winner.is_none() {
                    status = "access_mismatch";
                }
            }
            status
        };
        let mut fields = Vec::new();
        if let Some(r) = winner {
            if direction == "write" {
                if let Some(v) = value {
                    for f in r.fields.iter().filter(|f| f.access.write) {
                        let n = (v >> f.start) & (u64::MAX >> (64 - f.width));
                        let mut label = format!("{}{}={n}", f.name, span(f.start, f.width));
                        if let Some(labels) = f.write_labels.get(&n).filter(|s| s.len() == 1) {
                            label.push_str(&format!(" ({})", labels.first().unwrap()));
                        }
                        fields.push(label);
                    }
                }
            } else if let Some((start, width)) =
                slice.filter(|&(s, w)| s < r.bits && w > 0 && w <= r.bits - s)
            {
                let mut exact = r
                    .fields
                    .iter()
                    .filter(|f| f.access.read && (f.start, f.width) == (start, width));
                let first = exact.next();
                let name = first
                    .filter(|_| exact.next().is_none())
                    .map_or("", |f| f.name.as_str());
                fields.push(format!("{name}{}", span(start, width)));
            }
        }
        json!({"sha256":digest, "status":status, "alias":winner.map(|r| &r.name), "candidates":regs.iter().map(|r| &r.name).collect::<Vec<_>>(), "fields":fields})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(regs: &str) -> String {
        format!(
            "<device><size>16</size><peripherals><peripheral><name>P</name><baseAddress>0x10</baseAddress><registers>{regs}</registers></peripheral></peripherals></device>"
        )
    }

    #[test]
    fn permissions_and_enum_usage_are_independent() {
        let xml = device(
            r#"<register><name>R</name><addressOffset>4</addressOffset><access>read-only</access></register>
          <register><name>W</name><addressOffset>4</addressOffset><access>write-only</access><fields><field><name>CMD</name><bitRange>[5:4]</bitRange>
          <enumeratedValues><usage>read</usage><enumeratedValue><name>READY</name><value>3</value></enumeratedValue></enumeratedValues>
          <enumeratedValues><usage>write</usage><enumeratedValue><name>GO</name><value>#11</value></enumeratedValue><enumeratedValue><name>GROUP</name><value>#1x</value></enumeratedValue></enumeratedValues>
          </field></fields></register>"#,
        );
        let cat = Catalog::parse(xml.as_bytes()).unwrap();
        let row = cat.interpret(Some(20), 16, "write", Some(0x30), None, "test");
        assert_eq!(
            row,
            json!({"sha256":"test","status":"resolved","alias":"P.W","candidates":["P.R","P.W"],"fields":["CMD[5:4]=3 (GO)"]})
        );
        assert_eq!(
            cat.interpret(Some(20), 16, "read", None, Some((4, 2)), "")["fields"],
            json!(["[5:4]"])
        );
        assert!(cat.is_peripheral_word(13));
        assert!(!cat.is_peripheral_word(12));
        assert!(!cat.is_peripheral_word(22));
    }

    #[test]
    fn qualified_forward_reference_and_local_overrides() {
        let xml = device(
            r#"<register><name>STATUS</name><addressOffset>0</addressOffset><access>read-only</access><fields>
          <field derivedFrom="P.COMMAND.MODE"><name>STATE</name></field>
          <field derivedFrom="STATE"><name>ALSO_STATE</name></field>
          <field derivedFrom="STATE"><name>UPPER</name><bitOffset>8</bitOffset></field>
          </fields></register><register><name>COMMAND</name><addressOffset>0</addressOffset><access>write-only</access><fields>
          <field><name>MODE</name><bitRange>[5:4]</bitRange><enumeratedValues><usage>write</usage><enumeratedValue><name>GO</name><value>3</value></enumeratedValue></enumeratedValues></field>
          <field derivedFrom="MODE"><name>COPY</name><bitOffset>0</bitOffset></field>
          <field derivedFrom="COPY"><name>ACTION</name><msb>10</msb><lsb>8</lsb><enumeratedValues><enumeratedValue><name>CLEAR</name><value>#011</value></enumeratedValue></enumeratedValues></field>
          </fields></register>"#,
        );
        let cat = Catalog::parse(xml.as_bytes()).unwrap();
        assert_eq!(
            cat.interpret(Some(16), 16, "write", Some(0x323), None, "")["fields"],
            json!(["MODE[5:4]=2", "COPY[1:0]=3 (GO)", "ACTION[10:8]=3 (CLEAR)"])
        );
        for (start, width, expected) in [(4, 2, "[5:4]"), (8, 2, "UPPER[9:8]"), (8, 1, "[8]")] {
            assert_eq!(
                cat.interpret(Some(16), 16, "read", None, Some((start, width)), "")["fields"],
                json!([expected])
            );
        }
        let cycle = xml.replace("P.COMMAND.MODE", "ALSO_STATE");
        assert!(Catalog::parse(cycle.as_bytes()).is_err());
    }

    #[test]
    fn rejects_incomplete_layout_instead_of_guessing() {
        for fragment in [
            "<field derivedFrom='MODE'><name>COPY</name></field>",
            "<field><name>X</name><lsb>0</lsb><msb>16</msb></field>",
        ] {
            let xml = device(&format!(
                "<register><name>R</name><addressOffset>0</addressOffset><fields>{fragment}</fields></register>"
            ));
            assert!(Catalog::parse(xml.as_bytes()).is_err());
        }
        let xml = device(
            "<register><name>R</name><addressOffset>0xffffffffffffffff</addressOffset></register>",
        );
        assert!(Catalog::parse(xml.as_bytes()).is_err());
    }
}
